// Package ptytest runs a program in a pseudo terminal and says what a person
// would see on it. Only tests use it.
package ptytest

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type cell struct {
	r     rune
	style string // the last SGR codes, as written
}

// Screen is a small terminal: enough for what 1Key and the Windows console write.
type Screen struct {
	mu         sync.Mutex
	cols, rows int
	x, y       int
	style      string
	cells      [][]cell
	rest       []byte
	raw        strings.Builder
	Bells      int
	Alt        bool // the second screen is shown
}

// NewScreen returns an empty screen.
func NewScreen(cols, rows int) *Screen {
	s := &Screen{cols: cols, rows: rows}
	s.clear()
	return s
}

func (s *Screen) clear() {
	s.cells = make([][]cell, s.rows)
	for i := range s.cells {
		s.cells[i] = make([]cell, s.cols)
	}
}

// Write takes what the program writes.
func (s *Screen) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw.Write(b)
	s.rest = append(s.rest, b...)
	for len(s.rest) > 0 {
		n := s.take(s.rest)
		if n == 0 {
			break
		}
		s.rest = s.rest[n:]
	}
	return len(b), nil
}

func (s *Screen) take(b []byte) int {
	switch c := b[0]; {
	case c == 0x1b:
		if len(b) < 2 {
			return 0
		}
		switch b[1] {
		case '[':
			for i := 2; i < len(b); i++ {
				if b[i] >= 0x40 && b[i] <= 0x7e {
					s.csi(string(b[2:i]), b[i])
					return i + 1
				}
			}
			return 0
		case ']':
			for i := 2; i < len(b); i++ {
				if b[i] == 7 {
					return i + 1
				}
				if b[i] == 0x1b && i+1 < len(b) && b[i+1] == '\\' {
					return i + 2
				}
			}
			return 0
		}
		return 2
	case c == '\r':
		s.x = 0
	case c == '\n':
		s.line()
	case c == '\b':
		s.x = max(0, s.x-1)
	case c == 7:
		s.Bells++
	case c < 0x20:
	default:
		if !utf8.FullRune(b) {
			return 0
		}
		r, n := utf8.DecodeRune(b)
		if s.x >= s.cols {
			s.x = 0
			s.line()
		}
		s.cells[s.y][s.x] = cell{r, s.style}
		s.x++
		return n
	}
	return 1
}

func (s *Screen) line() {
	if s.y++; s.y >= s.rows {
		s.y = s.rows - 1
		s.cells = append(s.cells[1:], make([]cell, s.cols))
	}
}

func (s *Screen) csi(args string, cmd byte) {
	if strings.HasPrefix(args, "?") {
		if args == "?1049" {
			s.Alt = cmd == 'h'
			s.clear()
		}
		return
	}
	var ns []int
	for _, a := range strings.Split(args, ";") {
		n, _ := strconv.Atoi(a)
		ns = append(ns, n)
	}
	at := func(i, none int) int {
		if i < len(ns) && ns[i] > 0 {
			return ns[i]
		}
		return none
	}
	wipe := func(y, from, to int) {
		for x := max(0, from); x < min(to, s.cols); x++ {
			s.cells[y][x] = cell{}
		}
	}
	switch cmd {
	case 'H', 'f':
		s.y, s.x = min(at(0, 1), s.rows)-1, min(at(1, 1), s.cols)-1
	case 'A':
		s.y = max(0, s.y-at(0, 1))
	case 'B':
		s.y = min(s.rows-1, s.y+at(0, 1))
	case 'C':
		s.x = min(s.cols-1, s.x+at(0, 1))
	case 'D':
		s.x = max(0, s.x-at(0, 1))
	case 'G':
		s.x = min(at(0, 1), s.cols) - 1
	case 'd':
		s.y = min(at(0, 1), s.rows) - 1
	case 'X':
		wipe(s.y, s.x, s.x+at(0, 1))
	case 'K':
		switch ns[0] {
		case 0:
			wipe(s.y, s.x, s.cols)
		case 1:
			wipe(s.y, 0, s.x+1)
		case 2:
			wipe(s.y, 0, s.cols)
		}
	case 'J':
		if ns[0] == 2 {
			s.clear()
			return
		}
		wipe(s.y, s.x, s.cols)
		for y := s.y + 1; y < s.rows; y++ {
			wipe(y, 0, s.cols)
		}
	case 'm':
		if args == "" || args == "0" {
			s.style = ""
		} else if strings.HasPrefix(args, "0;") {
			s.style = args[2:]
		} else {
			s.style += ";" + args
		}
	}
}

// Text is what can be read on the screen now.
func (s *Screen) Text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for _, l := range s.cells {
		var line strings.Builder
		for _, c := range l {
			if c.r == 0 {
				c.r = ' '
			}
			line.WriteRune(c.r)
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return b.String()
}

// Raw is everything that was ever written.
func (s *Screen) Raw() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.raw.String()
}

// Wait returns once the screen shows all of want, or an error with the screen.
func (s *Screen) Wait(within time.Duration, want ...string) error {
	for end := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
		now, missing := s.Text(), ""
		for _, w := range want {
			if !strings.Contains(now, w) {
				missing = w
			}
		}
		if missing == "" {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the screen never showed %q:\n%s", missing, now)
		}
	}
}

// HTML is the screen with its colours, for pictures.
func (s *Screen) HTML() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for _, l := range s.cells {
		was := ""
		end := len(l)
		for end > 0 && (l[end-1].r == 0 || l[end-1].r == ' ') && l[end-1].style == "" {
			end--
		}
		for _, c := range l[:end] {
			if c.style != was {
				if was != "" {
					b.WriteString("</b>")
				}
				if c.style != "" {
					b.WriteString(`<b style="` + css(c.style) + `">`)
				}
				was = c.style
			}
			if c.r == 0 {
				c.r = ' '
			}
			b.WriteString(html.EscapeString(string(c.r)))
		}
		if was != "" {
			b.WriteString("</b>")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func css(style string) string {
	ps := strings.Split(strings.Trim(style, ";"), ";")
	weight, out := "400", ""
	for i := 0; i < len(ps); i++ {
		switch ps[i] {
		case "1":
			weight = "700"
		case "22":
			weight = "400"
		case "38", "48":
			if i+4 < len(ps) && ps[i+1] == "2" {
				out += map[string]string{"38": "color", "48": "background"}[ps[i]] + ":rgb(" + strings.Join(ps[i+2:i+5], ",") + ");"
				i += 4
			}
		}
	}
	return out + "font-weight:" + weight
}
