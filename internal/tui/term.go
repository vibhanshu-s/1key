package tui

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Term is a terminal under 1Key's control between Open and Close.
type Term struct {
	Keys chan Key

	out     io.Writer
	size    func() (cols, rows int)
	restore func()
	colors  int // 0: none, 16, 256, or 1<<24
	once    sync.Once
	mu      sync.Mutex
	last    string
	title   string
}

// ErrNoTerminal: input or output is not a terminal that can show the menu.
var ErrNoTerminal = errors.New("this is not a terminal that can show 1Key's menu")

const (
	enter = "\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[H\x1b[2J" // second screen, marked pastes, no cursor
	leave = "\x1b[0m\x1b[?2004l\x1b[?25h\x1b[2J\x1b[?1049l"
)

// Open takes over the terminal. Close gives it back.
func Open(in, out *os.File) (*Term, error) {
	if t := os.Getenv("TERM"); t == "dumb" {
		return nil, ErrNoTerminal
	}
	restore, err := makeRaw(in, out)
	if err != nil {
		return nil, ErrNoTerminal
	}
	t := New(in, out, func() (int, int) { return sizeOf(out) }, colorsOf(os.Getenv))
	t.restore = restore
	return t, nil
}

// New is a Term on any reader and writer, for tests and for Open.
func New(in io.Reader, out io.Writer, size func() (int, int), colors int) *Term {
	t := &Term{Keys: make(chan Key, 64), out: out, size: size, colors: colors}
	_, _ = io.WriteString(out, enter)
	go t.read(in)
	return t
}

// Close shows the terminal as it was. It may be called more than once.
func (t *Term) Close() {
	t.once.Do(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.title != "" {
			_, _ = io.WriteString(t.out, "\x1b]2;\x07")
		}
		_, _ = io.WriteString(t.out, leave)
		if t.restore != nil {
			t.restore()
		}
	})
}

// colorsOf says how many colours the terminal shows (https://no-color.org).
func colorsOf(env func(string) string) int {
	switch c, term := env("COLORTERM"), env("TERM"); {
	case env("NO_COLOR") != "":
		return 0
	case c == "truecolor" || c == "24bit" || env("WT_SESSION") != "" || strings.HasSuffix(term, "-direct"):
		return 1 << 24
	case strings.Contains(term, "256"):
		return 256
	}
	return 16
}

// read turns bytes into keys until the terminal goes away. Escape and the
// arrows start with the same byte; what follows within a moment belongs to it.
func (t *Term) read(in io.Reader) {
	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		for {
			b := make([]byte, 4096)
			n, err := in.Read(b)
			if n > 0 {
				chunks <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	var have []byte
	open := true
	for open {
		var late <-chan time.Time
		if len(have) > 0 {
			wait := 60 * time.Millisecond
			if strings.HasPrefix(string(have), string(pasteStart)) {
				wait = 5 * time.Second
			}
			late = time.After(wait)
		}
		last := false
		select {
		case b, ok := <-chunks:
			open, last = ok, !ok
			have = append(have, b...)
			clear(b)
		case <-late:
			last = true
		}
		for len(have) > 0 {
			k, n := parse(have, last)
			if n == 0 {
				break
			}
			clear(have[:n]) // it may have been part of a passphrase
			have = have[n:]
			if k.Kind != None {
				t.Keys <- k
			}
		}
	}
	t.Keys <- Key{Kind: Gone}
}

// Size is that of the terminal, or of the smallest that was common.
func (t *Term) Size() (cols, rows int) {
	cols, rows = t.size()
	if cols < 20 || rows < 6 {
		return max(cols, 20), max(rows, 6)
	}
	return cols, rows
}

// Bell asks for attention, and title says why in the terminal's tab.
func (t *Term) Bell(title string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = io.WriteString(t.out, "\x07")
	t.setTitle(title)
}

// Title names the terminal's tab.
func (t *Term) Title(title string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.setTitle(title)
}

func (t *Term) setTitle(title string) {
	if title = Clean(title); title != t.title {
		t.title = title
		_, _ = io.WriteString(t.out, "\x1b]2;"+title+"\x07")
	}
}
