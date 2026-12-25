// Package tui draws 1Key's menu in a terminal and reads its keys. It knows
// nothing about 1Key: what a screen says and does is in cmd/1key/menu.go.
//
// Everything is drawn on the terminal's second screen, which leaves no trace in
// the scrollback. Text is cleaned before it is drawn: names and reasons come
// from other programs and could hold codes that change what the terminal shows.
package tui

import (
	"bytes"
	"unicode/utf8"
)

// Kind of a key.
type Kind int

// What Term.Keys delivers.
const (
	None  Kind = iota - 1 // means nothing here
	Rune                  // Text holds what was typed or pasted
	Paste                 // Text holds what was pasted; a line break in it presses nothing
	Up
	Down
	Left
	Right
	Home
	End
	PageUp
	PageDown
	Enter
	Tab
	BackTab
	Back // Backspace
	Delete
	Esc
	CtrlC
	Clear // Ctrl+U: the whole field
	Gone  // the terminal has gone away
)

// Key is one key press, or one paste.
type Key struct {
	Kind Kind
	Text []rune
}

const maxPaste = 1 << 16

var pasteStart, pasteEnd = []byte("\x1b[200~"), []byte("\x1b[201~")

var sequences = map[string]Kind{
	"[A": Up, "[B": Down, "[C": Right, "[D": Left, "OA": Up, "OB": Down, "OC": Right, "OD": Left,
	"[H": Home, "[F": End, "OH": Home, "OF": End, "[1~": Home, "[4~": End, "[7~": Home, "[8~": End,
	"[5~": PageUp, "[6~": PageDown, "[3~": Delete, "[Z": BackTab, "OM": Enter,
}

// parse takes one key off the front of b. n is 0 if more bytes are needed;
// with last there will be none.
func parse(b []byte, last bool) (k Key, n int) {
	switch c := b[0]; {
	case c == 0x1b:
		if bytes.HasPrefix(b, pasteStart) {
			end := bytes.Index(b, pasteEnd)
			if end < 0 {
				if len(b) > maxPaste || last {
					return Key{Kind: None}, len(b)
				}
				return k, 0
			}
			return Key{Kind: Paste, Text: bytes.Runes(b[len(pasteStart):end])}, end + len(pasteEnd)
		}
		if len(b) == 1 {
			if last {
				return Key{Kind: Esc}, 1
			}
			return k, 0
		}
		if b[1] != '[' && b[1] != 'O' {
			return Key{Kind: Esc}, 1
		}
		for i := 2; i < len(b); i++ {
			if b[i] < 0x40 || b[i] > 0x7e {
				continue
			}
			if kind, ok := sequences[string(b[1:i+1])]; ok {
				return Key{Kind: kind}, i + 1
			}
			return Key{Kind: None}, i + 1
		}
		if last {
			return Key{Kind: None}, len(b)
		}
		return k, 0
	case c == '\r' || c == '\n':
		return Key{Kind: Enter}, 1
	case c == '\t':
		return Key{Kind: Tab}, 1
	case c == 0x7f || c == 0x08:
		return Key{Kind: Back}, 1
	case c == 0x03:
		return Key{Kind: CtrlC}, 1
	case c == 0x15:
		return Key{Kind: Clear}, 1
	case c == 0x10:
		return Key{Kind: Up}, 1 // Ctrl+P and Ctrl+N, as in other menus
	case c == 0x0e:
		return Key{Kind: Down}, 1
	case c < 0x20:
		return Key{Kind: None}, 1
	}
	if !utf8.FullRune(b) && !last {
		return k, 0
	}
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return Key{Kind: None}, 1
	}
	return Key{Kind: Rune, Text: []rune{r}}, size
}
