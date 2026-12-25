package tui

import (
	"io"
	"strconv"
	"strings"
	"unicode"
)

// Style of a piece of text. The terminal's own colours stay, light or dark:
// 1Key adds its orange, bold and a quieter gray.
type Style int

// The styles.
const (
	Plain Style = iota
	Strong
	Quiet
	Orange
	OrangeStrong
	Marked // hidden or chosen: dark on orange
)

// Span is text in one style.
type Span struct {
	Text  string
	Style Style
}

// Line is one row of the screen.
type Line []Span

// Say is a Line in one style.
func Say(s Style, text string) Line { return Line{{text, s}} }

func (t *Term) code(s Style) string {
	orange, on := "33", "30;43"
	switch {
	case t.colors == 0:
		orange, on = "1", "7"
	case t.colors == 256:
		orange, on = "38;5;202", "38;5;235;48;5;202"
	case t.colors > 256:
		orange, on = "38;2;235;94;40", "38;2;37;36;34;48;2;235;94;40"
	}
	quiet := "2"
	switch {
	case t.colors == 256:
		quiet = "38;5;245"
	case t.colors > 256:
		quiet = "38;2;138;133;124" // reads on black and on white
	}
	return map[Style]string{Plain: "0", Strong: "0;1", Quiet: "0;" + quiet, Orange: "0;" + orange, OrangeStrong: "0;1;" + orange, Marked: "0;1;" + on}[s]
}

// Clean takes out everything that is not visible text: control characters,
// which could move the cursor or change the clipboard, and characters that turn
// the direction of what follows or cannot be seen.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || unicode.Is(unicode.Zs, r):
			return ' '
		case !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// wide lists the ranges that take two columns in a terminal.
var wide = [][2]rune{{0x1100, 0x115f}, {0x2e80, 0x303e}, {0x3041, 0x33ff}, {0x3400, 0x4dbf}, {0x4e00, 0x9fff}, {0xa000, 0xa4cf}, {0xac00, 0xd7a3},
	{0xf900, 0xfaff}, {0xfe30, 0xfe6f}, {0xff00, 0xff60}, {0xffe0, 0xffe6}, {0x1f300, 0x1f64f}, {0x1f680, 0x1f6ff}, {0x1f900, 0x1f9ff}, {0x20000, 0x3fffd}}

func runeWidth(r rune) int {
	if r < 0x300 {
		return 1
	}
	if unicode.In(r, unicode.Mn, unicode.Me) {
		return 0
	}
	for _, w := range wide {
		if r >= w[0] && r <= w[1] {
			return 2
		}
	}
	return 1
}

// Width is the number of columns s takes.
func Width(s string) (n int) {
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

// Cut shortens s to n columns.
func Cut(s string, n int) string {
	if Width(s) <= n {
		return s
	}
	used := 0
	for i, r := range s {
		if used += runeWidth(r); used > n-1 {
			return s[:i] + "…"
		}
	}
	return s
}

// Wrap breaks s into lines of at most n columns, at spaces where it can.
// Nothing is left out.
func Wrap(s string, n int) []string {
	n = max(n, 8)
	var out []string
	line, used := "", 0
	flush := func() { out, line, used = append(out, line), "", 0 }
	for _, w := range strings.Fields(s) {
		for {
			ww := Width(w)
			if used > 0 && used+1+ww <= n {
				line, used = line+" "+w, used+1+ww
				break
			}
			if used > 0 {
				flush()
			}
			if ww <= n {
				line, used = w, ww
				break
			}
			at, k := 0, 0
			for i, r := range w { // a word longer than the line
				if k += runeWidth(r); k > n {
					at = i
					break
				}
			}
			out, w = append(out, w[:at]), w[at:]
		}
	}
	if used > 0 || len(out) == 0 {
		flush()
	}
	return out
}

// Draw shows lines from the top left and clears the rest. The cursor is put at
// column x of line y, or hidden if y is negative. Only the first rows of the
// screen's height are shown.
func (t *Term) Draw(lines []Line, x, y int) {
	cols, rows := t.Size()
	var b strings.Builder
	b.WriteString("\x1b[?2026h\x1b[?25l\x1b[H") // shown at once, where the terminal can
	for i := 0; i < min(len(lines), rows); i++ {
		if i > 0 {
			b.WriteString("\r\n")
		}
		left := cols - 1 // the last column makes some terminals wrap
		for _, s := range lines[i] {
			text := Cut(Clean(s.Text), left)
			if left -= Width(text); text != "" {
				b.WriteString("\x1b[" + t.code(s.Style) + "m" + text)
			}
			if left <= 0 {
				break
			}
		}
		b.WriteString("\x1b[0m\x1b[K")
	}
	b.WriteString("\x1b[J")
	if y >= 0 && y < rows {
		b.WriteString("\x1b[" + strconv.Itoa(y+1) + ";" + strconv.Itoa(min(x, cols-1)+1) + "H\x1b[?25h")
	}
	b.WriteString("\x1b[?2026l")
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := b.String(); s != t.last {
		t.last = s
		_, _ = io.WriteString(t.out, s)
	}
}
