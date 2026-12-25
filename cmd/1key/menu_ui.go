package main

// The building blocks of the menu in the terminal: lists to choose from with
// the arrow keys, and forms. What is on them is in menu.go.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"1api.local/core/internal/onekey"
	"1api.local/core/internal/tui"
)

var (
	errBack  = errors.New("back")             // one screen back
	errLeave = errors.New("quit")             // the user ends 1Key
	errShut  = errors.New("1Key was locked")  // back to the passphrase
	errStop  = errors.New("1Key has stopped") // something went wrong
)

// leaving reports whether err ends the screens below too.
func leaving(err error) bool {
	return errors.Is(err, errLeave) || errors.Is(err, errShut) || errors.Is(err, errStop)
}

const (
	menuWidth = 78
	menuTick  = 250 * time.Millisecond
	menuPoll  = time.Second
	// A key meant for something else must not answer an agent's question.
	askPause = 900 * time.Millisecond
)

type menuState struct {
	Setup   bool                `json:"setup"`
	Damaged bool                `json:"damaged"`
	Open    bool                `json:"open"`
	Version string              `json:"version"`
	Exe     string              `json:"exe"`
	Agents  []onekey.AgentInfo  `json:"agents"`
	Asks    []onekey.AskInfo    `json:"asks"`
	Update  *onekey.UpdateState `json:"update"`
}

// menu is 1Key in a terminal. All of it runs in one goroutine; slow calls run
// beside it in busy.
type menu struct {
	ctx    context.Context
	t      *tui.Term
	srv    *server
	page   *onekey.TerminalPage
	tick   *time.Ticker
	state  menuState
	saved  int // for the line at the top
	open   bool
	asking bool // a question is on the screen
	asleep bool // questions wait: the user is somewhere that must not be left
	form   bool
	leave  bool
	used   bool
	lastK  time.Time
	polled time.Time
	cols   int
	rows   int
	note   string // what just happened, shown until the next action
	bad    bool
	told   map[string]bool
	codes  []string // new backup codes, to be shown once
	frame  []tui.Line
}

func (m *menu) do(method, path string, in, out any) error {
	return m.page.Do(m.ctx, method, path, in, out)
}

func (m *menu) say(text string)  { m.note, m.bad = text, false }
func (m *menu) fail(text string) { m.note, m.bad = text, true }

// redraw is what wait returns when nothing was pressed but something changed.
var redraw = tui.Key{Kind: tui.None}

// wait returns the next key. Meanwhile it looks for what agents ask, and for
// 1Key being locked.
func (m *menu) wait() (tui.Key, error) {
	for {
		select {
		case <-m.ctx.Done():
			return redraw, errLeave
		case <-m.srv.ended:
			return redraw, errLeave
		case <-m.srv.errc:
			return redraw, errStop
		case k := <-m.t.Keys:
			m.lastK, m.used = time.Now(), true
			switch k.Kind {
			case tui.Gone:
				return redraw, errLeave
			case tui.CtrlC:
				if !m.open || m.leave {
					return redraw, errLeave
				}
				return redraw, m.quit()
			}
			return k, nil
		case <-m.tick.C:
			cols, rows := m.t.Size()
			resized := cols != m.cols || rows != m.rows
			changed, err := m.poll()
			if err != nil {
				return redraw, err
			}
			if q, ok := m.next(); ok {
				return redraw, m.answer(q)
			}
			if resized || changed {
				return redraw, nil
			}
		}
	}
}

// poll reads what the window would show, about once a second.
func (m *menu) poll() (changed bool, err error) {
	if time.Since(m.polled) < menuPoll {
		return false, nil
	}
	m.polled = time.Now()
	path := "state"
	if m.used {
		path = "state?active=1" // the user is here: it does not lock meanwhile
	}
	m.used = false
	var s menuState
	if err := m.do("GET", path, nil, &s); err != nil {
		return false, nil
	}
	before := fmt.Sprintf("%+v %+v", m.state.Agents, m.state.Asks)
	if m.state.Update != nil {
		before += m.state.Update.Version + m.state.Update.Failed + fmt.Sprint(m.state.Update.Busy)
	}
	m.state = s
	if m.open && !s.Open {
		m.open = false
		return true, errShut
	}
	after := fmt.Sprintf("%+v %+v", s.Agents, s.Asks)
	if s.Update != nil {
		after += s.Update.Version + s.Update.Failed + fmt.Sprint(s.Update.Busy)
	}
	fresh := false
	for _, q := range s.Asks {
		fresh = fresh || !m.told[q.ID]
		m.told[q.ID] = true
	}
	switch n := len(s.Asks); {
	case fresh:
		m.t.Bell(fmt.Sprintf("(%d) Permission needed - 1Key", n))
	case n == 0:
		m.t.Title("1Key")
	}
	return before != after, nil
}

// next is the question to show now, if this is a moment for it: not while the
// user is typing, and later if that is in a form. What was typed there stays.
func (m *menu) next() (onekey.AskInfo, bool) {
	if !m.open || m.asking || m.asleep || len(m.state.Asks) == 0 {
		return onekey.AskInfo{}, false
	}
	calm := 1500 * time.Millisecond
	if m.form {
		calm = 5 * time.Second
	}
	return m.state.Asks[0], time.Since(m.lastK) >= calm
}

// ---- drawing ----

func (m *menu) width() int { return min(m.cols-4, menuWidth) }

func (m *menu) wrap(s tui.Style, text string) []tui.Line {
	var out []tui.Line
	for _, l := range tui.Wrap(tui.Clean(text), m.width()) {
		out = append(out, tui.Line{{Text: "  "}, {Text: l, Style: s}})
	}
	return out
}

// The name, drawn with half blocks. The 1 is the logo's orange stroke.
var wordmark = [3][2]string{{"▄█ ", " █ ▄▀ █▀▀ █ █"}, {" █ ", " █▀▄  █▀▀ ▀▄▀"}, {" ▀ ", " ▀  ▀ ▀▀▀  ▀ "}}

// The logo. What is between bars is orange.
var logo = []string{
	"  ▗▟████     |▄|█████▛▘",
	"▗▟▛▘  ▐█   |▗█▛| ▗▟█▘",
	"████▌ ▐█ |▗▟▛▘| ▄█▀",
	"   █▌ ▐█ |▝▘| ▄█▀",
	"   █▌ |▐█|  ▗██▙▖",
	"   █▌ |▝| ▗▟▛▘ ▀█▄",
	"   █▌  ▟█▀ ▟▙  ▜█▖",
	"   █▌▄█▀    ▀█▄ ▝█▙",
	"   ██▛       ▝▜█████▄",
}

func (m *menu) header() []tui.Line {
	about := "Locked"
	small := "What you save stays on this computer, encrypted."
	if m.open {
		about = plural(m.saved, "key", "keys") + " saved, " + plural(len(m.state.Agents), "agent", "agents") + " connected"
		small = "Agents use them when you allow it. Nobody can see them."
	}
	if m.rows < 20 {
		return []tui.Line{{{Text: "  1", Style: tui.OrangeStrong}, {Text: "KEY", Style: tui.Strong}, {Text: "  " + about, Style: tui.Quiet}}, nil}
	}
	out := []tui.Line{nil}
	beside := []tui.Line{tui.Say(tui.Strong, about), tui.Say(tui.Quiet, small), tui.Say(tui.Quiet, "1Key "+onekey.Version)}
	for i, w := range wordmark {
		out = append(out, append(tui.Line{{Text: "  "}, {Text: w[0], Style: tui.Orange}, {Text: w[1]}, {Text: "    "}}, beside[i]...))
	}
	return append(out, nil)
}

// welcome is the header before 1Key is open: the whole logo, where it fits.
func (m *menu) welcome() []tui.Line {
	if m.rows < 30 || m.cols < 64 {
		return m.header()
	}
	out := []tui.Line{nil}
	for i, l := range logo {
		line := tui.Line{{Text: "  "}}
		used := 0
		for j, part := range strings.Split(l, "|") {
			style := tui.Plain
			if j%2 == 1 {
				style = tui.Orange
			}
			line = append(line, tui.Span{Text: part, Style: style})
			used += tui.Width(part)
		}
		line = append(line, tui.Span{Text: strings.Repeat(" ", 28-used)})
		switch {
		case i >= 2 && i < 5:
			line = append(line, tui.Span{Text: wordmark[i-2][0], Style: tui.Orange}, tui.Span{Text: wordmark[i-2][1]})
		case i == 6:
			line = append(line, tui.Span{Text: "Let AI agents use your keys", Style: tui.Quiet})
		case i == 7:
			line = append(line, tui.Span{Text: "without seeing them.", Style: tui.Quiet})
		}
		out = append(out, line)
	}
	return append(out, nil)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// row is one line of a list.
type row struct {
	id     string // keeps the choice on the same thing when the list changes
	label  string
	detail string
	act    func() error // nil: only to read
	head   bool         // a heading: it cannot be chosen
	quiet  bool
}

// view is a screen.
type view struct {
	big    bool // before 1Key is open
	title  string
	body   []tui.Line
	rows   []row
	hints  string
	foot   []tui.Line
	fields []*field
}

// field is one line to fill in.
type field struct {
	label, hint string
	secret      bool // never shown
	pass        bool // a passphrase: cleared after a failure too
	text        []rune
	pos         int
	live        func(string) string // a hint about what is being typed
}

func (f *field) value() string { return string(f.text) }
func (f *field) wipe()         { clear(f.text); f.text, f.pos = f.text[:0], 0 }

func (f *field) press(k tui.Key) {
	put := func(rs []rune) {
		if len(f.text)+len(rs) <= 20000 {
			f.text = slices.Insert(f.text, f.pos, rs...)
			f.pos += len(rs)
		}
	}
	switch k.Kind {
	case tui.Rune:
		put(k.Text)
	case tui.Paste: // a copied line often ends with a line break
		put([]rune(strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, string(k.Text)))))
		clear(k.Text)
	case tui.Back:
		if f.pos > 0 {
			f.text = slices.Delete(f.text, f.pos-1, f.pos)
			f.pos--
		}
	case tui.Delete:
		if f.pos < len(f.text) {
			f.text = slices.Delete(f.text, f.pos, f.pos+1)
		}
	case tui.Left:
		f.pos = max(0, f.pos-1)
	case tui.Right:
		f.pos = min(len(f.text), f.pos+1)
	case tui.Home:
		f.pos = 0
	case tui.End:
		f.pos = len(f.text)
	case tui.Clear:
		f.wipe()
	}
}

// draw shows v with the row or field at as the chosen one.
func (m *menu) draw(v view, at int) {
	m.cols, m.rows = m.t.Size()
	top := m.header()
	if v.big {
		top = m.welcome()
	}
	if n := len(m.state.Asks); m.open && n > 0 && !m.asking {
		top = append(top, tui.Line{{Text: "  "}, {Text: " An agent is waiting for your answer ", Style: tui.Marked}}, nil)
	}
	if v.title != "" {
		for _, l := range m.wrap(tui.Strong, v.title) {
			top = append(top, l)
		}
		top = append(top, nil)
	}
	if len(v.body) > 0 {
		top = append(append(top, v.body...), nil)
	}
	x, y := 0, -1
	for i, f := range v.fields {
		style, mark := tui.Quiet, "  "
		if i == at {
			style, mark = tui.Strong, "❯ "
		}
		top = append(top, tui.Line{{Text: mark, Style: tui.Orange}, {Text: f.label, Style: style}})
		shown := f.text
		if f.secret {
			shown = []rune(strings.Repeat("•", len(f.text)))
		}
		room, from := m.width()-2, 0
		for tui.Width(string(shown[from:f.pos])) > room-1 {
			from++
		}
		if i == at {
			x, y = 4+tui.Width(string(shown[from:f.pos])), len(top)
		}
		top = append(top, tui.Line{{Text: "  │ ", Style: map[bool]tui.Style{true: tui.Orange, false: tui.Quiet}[i == at]}, {Text: tui.Cut(string(shown[from:]), room)}})
		hint := f.hint
		if f.live != nil && len(f.text) > 0 {
			hint = f.live(f.value())
		}
		if hint != "" {
			for _, l := range tui.Wrap(hint, m.width()-2) {
				top = append(top, tui.Line{{Text: "    "}, {Text: l, Style: tui.Quiet}})
			}
		}
		top = append(top, nil)
	}
	var end []tui.Line
	end = append(end, v.foot...)
	if m.note != "" {
		style, sign := tui.Plain, "✔ "
		if m.bad {
			style, sign = tui.OrangeStrong, "! "
		}
		end = append(end, nil)
		for i, l := range tui.Wrap(tui.Clean(m.note), m.width()-2) {
			if i > 0 {
				sign = "  "
			}
			end = append(end, tui.Line{{Text: "  " + sign, Style: tui.Orange}, {Text: l, Style: style}})
		}
	}
	end = append(end, nil, tui.Line{{Text: "  " + v.hints, Style: tui.Quiet}})

	// The rows get what is left, and move with the choice.
	at -= len(v.fields)
	room := max(3, m.rows-len(top)-len(end))
	from := 0
	if len(v.rows) > room {
		from = min(max(0, at-room/2), len(v.rows)-room)
	}
	labels := 0
	for _, r := range v.rows {
		if !r.head && r.detail != "" {
			labels = max(labels, min(tui.Width(tui.Clean(r.label)), 30))
		}
	}
	lines := top
	for i := from; i < min(len(v.rows), from+room); i++ {
		r := v.rows[i]
		if r.head {
			lines = append(lines, tui.Line{{Text: "  "}, {Text: r.label, Style: tui.Quiet}})
			continue
		}
		mark, style := "  ", tui.Plain
		if r.quiet {
			style = tui.Quiet
		}
		if i == at {
			mark, style = "❯ ", tui.OrangeStrong
		}
		label := tui.Clean(r.label)
		if r.detail != "" {
			label = tui.Cut(label, 30)
			label += strings.Repeat(" ", max(0, labels-tui.Width(label))+3)
		}
		lines = append(lines, tui.Line{{Text: mark, Style: tui.Orange}, {Text: label, Style: style}, {Text: r.detail, Style: tui.Quiet}})
	}
	if from+room < len(v.rows) {
		end[len(end)-1] = append(end[len(end)-1], tui.Span{Text: fmt.Sprintf(" · %d more below", len(v.rows)-from-room), Style: tui.Quiet})
	}
	m.frame = append(lines, end...)
	m.t.Draw(m.frame, x, y)
}

const (
	hintsMenu = "↑↓ choose · Enter open · Esc back"
	hintsForm = "Enter next · ↑↓ move · Esc cancel"
)

// ---- lists ----

func step(rows []row, sel, by int) int {
	for i := sel + by; i >= 0 && i < len(rows); i += by {
		if !rows[i].head {
			return i
		}
	}
	return sel
}

// list shows what build returns until the user goes back. build is called again
// after every change. With find, typing narrows the list down.
func (m *menu) list(find bool, build func(typed string) view) error {
	sel, last, typed := -1, "", ""
	for {
		v := build(typed)
		if v.hints == "" {
			v.hints = hintsMenu
		}
		if find {
			search := tui.Line{{Text: "  Type to search: ", Style: tui.Quiet}, {Text: typed, Style: tui.Strong}, {Text: "▏", Style: tui.Orange}}
			v.body = append(v.body, search)
		}
		if last != "" {
			if i := slices.IndexFunc(v.rows, func(r row) bool { return r.id == last }); i >= 0 {
				sel = i
			}
		}
		sel = min(sel, len(v.rows)-1)
		if sel < 0 || v.rows[sel].head {
			sel = step(v.rows, max(sel, -1), 1)
		}
		m.draw(v, sel)
		k, err := m.wait()
		if err != nil {
			if leaving(err) {
				return err
			}
			continue
		}
		page := max(1, m.rows/2)
		switch k.Kind {
		case tui.Up, tui.BackTab:
			if was := sel; step(v.rows, sel, -1) == was { // from the first to the last
				sel = len(v.rows)
			}
			sel = step(v.rows, sel, -1)
		case tui.Down, tui.Tab:
			if was := sel; step(v.rows, sel, 1) == was {
				sel = -1
			}
			sel = step(v.rows, sel, 1)
		case tui.PageUp, tui.PageDown:
			for range page {
				sel = step(v.rows, sel, map[bool]int{true: 1, false: -1}[k.Kind == tui.PageDown])
			}
		case tui.Home:
			sel = step(v.rows, -1, 1)
		case tui.End:
			sel = step(v.rows, len(v.rows), -1)
		case tui.Rune, tui.Paste:
			if find {
				typed, sel, last = tui.Cut(typed+tui.Clean(string(k.Text)), 40), -1, ""
				continue
			}
		case tui.Back:
			if find && typed != "" {
				rs := []rune(typed)
				typed, sel, last = string(rs[:len(rs)-1]), -1, ""
				continue
			}
		case tui.Esc, tui.Left:
			if typed != "" && k.Kind == tui.Esc {
				typed, sel, last = "", -1, ""
				continue
			}
			m.note = ""
			return errBack
		case tui.Enter, tui.Right:
			if sel < 0 || sel >= len(v.rows) || v.rows[sel].act == nil {
				continue
			}
			m.note = ""
			switch err := v.rows[sel].act(); {
			case err == nil, errors.Is(err, errBack):
			case errors.Is(err, errDone), leaving(err):
				return err
			default:
				m.fail(err.Error())
			}
		}
		last = ""
		if sel >= 0 && sel < len(v.rows) {
			last = v.rows[sel].id
		}
	}
}

// errDone ends a list from one of its rows, because that was the answer.
var errDone = errors.New("done")

// pick is a list that ends with the row the user chose; act of the rows is not
// used. It returns errBack if the user chose none.
func (m *menu) pick(find bool, build func(typed string) view) (id string, err error) {
	err = m.list(find, func(typed string) view {
		v := build(typed)
		for i := range v.rows {
			r := &v.rows[i]
			if !r.head {
				r.act = func() error { id = r.id; return errDone }
			}
		}
		return v
	})
	if errors.Is(err, errDone) {
		err = nil
	}
	return id, err
}

// sure asks before something that cannot be undone, or matters.
func (m *menu) sure(title, text, yes string) error {
	id, err := m.pick(false, func(string) view {
		return view{title: title, body: m.paragraphs(text), rows: []row{{id: "no", label: "Cancel"}, {id: "yes", label: yes}}}
	})
	if err == nil && id != "yes" {
		err = errBack
	}
	return err
}

func (m *menu) paragraphs(text string) []tui.Line {
	m.cols, m.rows = m.t.Size()
	var out []tui.Line
	for i, p := range strings.Split(text, "\n") {
		if p == "" {
			if i > 0 {
				out = append(out, nil)
			}
			continue
		}
		out = append(out, m.wrap(tui.Plain, p)...)
	}
	return out
}

// ---- forms ----

// fill shows the fields of build, and more rows below them, until act has
// worked or the user goes back. Secrets are wiped in any case.
func (m *menu) fill(fields []*field, button string, build func() view, act func() error, more ...row) error {
	was := m.form
	m.form = true
	defer func() {
		m.form = was
		for _, f := range fields {
			if f.secret {
				f.wipe()
			}
		}
	}()
	rows := append([]row{{label: button}}, more...)
	at := 0
	for {
		v := build()
		v.fields, v.rows = fields, rows
		if v.hints == "" {
			v.hints = hintsForm
		}
		m.draw(v, at)
		k, err := m.wait()
		if err != nil {
			if leaving(err) {
				return err
			}
			continue
		}
		in := at < len(fields)
		switch k.Kind {
		case tui.Esc:
			m.note = ""
			return errBack
		case tui.Up, tui.BackTab:
			at = max(0, at-1)
			continue
		case tui.Down, tui.Tab:
			at = min(len(fields)+len(rows)-1, at+1)
			continue
		case tui.Enter:
			if at < len(fields)-1 {
				at++
				continue
			}
			m.note = ""
			if at > len(fields) { // one of more
				if err := rows[at-len(fields)].act(); err != nil && !errors.Is(err, errBack) {
					return err
				}
				continue
			}
			err := m.busy(act)
			if err == nil || leaving(err) || errors.Is(err, errBack) {
				return err
			}
			m.fail(err.Error())
			at = 0
			for i, f := range slices.Backward(fields) {
				if f.pass {
					f.wipe()
					at = i
				}
			}
			continue
		}
		if in {
			fields[at].press(k)
		}
	}
}

// busy runs f, which can take a while, and shows that something happens. What
// is typed meanwhile is dropped.
func (m *menu) busy(f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	spin := time.NewTicker(120 * time.Millisecond)
	defer spin.Stop()
	for n := 0; ; {
		select {
		case err := <-done:
			for {
				select {
				case k := <-m.t.Keys:
					clear(k.Text)
					if k.Kind == tui.Gone {
						return errLeave
					}
					continue
				default:
				}
				return err
			}
		case k := <-m.t.Keys:
			clear(k.Text)
			if k.Kind == tui.Gone {
				<-done
				return errLeave
			}
		case <-spin.C:
			if n++; len(m.frame) > 0 {
				frame := slices.Clone(m.frame)
				frame[len(frame)-1] = tui.Line{{Text: "  " + string([]rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[n%10]), Style: tui.Orange}, {Text: " One moment…", Style: tui.Quiet}}
				m.t.Draw(frame, 0, -1)
			}
		}
	}
}
