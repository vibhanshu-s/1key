package main

// 1Key's menu in the terminal: what the window is on Windows (docs/LINUX.md).
// `1key` without a command opens it. It calls the same handlers as the window
// (onekey.TerminalPage), so the same rules hold.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
	"1api.local/core/internal/tui"
)

// lateLog keeps warnings until the terminal is back as it was: written at
// once they would end up in the middle of the menu.
type lateLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lateLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lines = append(l.lines, string(b)); len(l.lines) > 20 {
		l.lines = l.lines[1:]
	}
	return len(b), nil
}

func (l *lateLog) print() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		fmt.Fprint(stderr, s)
	}
}

// cmdMenu is `1key` where there is no window.
func cmdMenu(ctx context.Context) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errNoWindow
	}
	dir, err := dataDir()
	if err != nil {
		return err
	}
	late := &lateLog{}
	lg, _ := logx.New(late, logx.Options{Level: logx.LevelWarn})
	svc, _, err := openOrShow(ctx, dir, lg)
	damaged := errors.Is(err, onekey.ErrDamaged)
	if err != nil && !damaged && !errors.Is(err, onekey.ErrNotInitialized) {
		return err
	}
	drop := func() {
		if svc != nil {
			svc.Close()
		}
	}
	cfg, err := onekey.LoadConfig(dir)
	if err != nil {
		drop()
		return err
	}
	chooseAgentProgram(lg)
	t, err := tui.Open(os.Stdin, os.Stdout)
	if err != nil {
		drop()
		return errNoWindow
	}
	defer late.print()
	defer t.Close()
	s, err := newServer(dir, cfg, lg, svc, func() {}, nil, func(s *server) {
		if damaged {
			s.ctl.SetDamaged()
		}
	})
	if err != nil {
		drop()
		return err
	}
	defer func() {
		s.close()
		if exe := s.next.Load(); exe != nil { // last: the new one needs what this one has let go of
			t.Close()
			if err := launchApp(*exe); err != nil {
				fmt.Fprintln(stderr, "1key: this 1Key has ended, but the new one could not be started. Please start it: "+*exe)
			}
		}
	}()
	if svc == nil {
		_ = noteWaiting(s.ri)
	}
	repairAgents(lg)
	go s.lockWhenIdle(ctx)
	go s.ctl.WatchUpdates(ctx, updateLook)
	m := &menu{ctx: ctx, t: t, srv: s, page: s.ctl.OpenTerminal(), tick: time.NewTicker(menuTick), told: map[string]bool{}}
	defer m.tick.Stop()
	defer m.page.Close()
	return m.run()
}

// run goes from the passphrase to the menu and back until the user leaves.
func (m *menu) run() error {
	m.t.Title("1Key")
	for {
		m.polled = time.Time{}
		_, _ = m.poll()
		var err error
		if m.state.Open {
			m.open = true
			m.count()
			err = m.home()
		} else {
			m.open, m.saved = false, 0
			err = m.gate()
		}
		switch {
		case errors.Is(err, errLeave):
			return nil
		case errors.Is(err, errStop):
			return errors.New("1Key stopped unexpectedly")
		}
	}
}

// ---- before 1Key is open ----

func (m *menu) gate() error {
	switch {
	case m.state.Damaged:
		return m.trouble()
	case m.state.Setup:
		return m.first()
	}
	pass := &field{label: "Passphrase", secret: true, pass: true}
	return m.enter(m.fill([]*field{pass}, "Open 1Key", func() view {
		return view{big: true, title: "Enter your passphrase", hints: "Enter open · ↓ more · Ctrl+C quit"}
	}, func() error {
		return m.do("POST", "open", map[string]string{"passphrase": pass.value()}, nil)
	}, row{label: "Use a backup code", act: m.recover}, row{label: "Can't open 1Key?", act: m.trouble}, row{label: "Quit", act: func() error { return errLeave }}))
}

// enter ends the gate: errBack from it means to show it again.
func (m *menu) enter(err error) error {
	if errors.Is(err, errBack) {
		return nil
	}
	return err
}

func (m *menu) first() error {
	return m.enter(m.list(false, func(string) view {
		return view{big: true, title: "Welcome", body: m.paragraphs("1Key keeps your API keys encrypted and lets your AI agents use them without seeing them. It asks you before an agent uses one for the first time."),
			hints: "↑↓ choose · Enter open · Ctrl+C quit", rows: []row{
				{id: "new", label: "Set up 1Key", act: func() error { return m.setup(false) }},
				{id: "old", label: "I have a backup", act: func() error { return m.restore(false) }},
				{id: "quit", label: "Quit", act: func() error { return errLeave }},
			}}
	}))
}

func (m *menu) trouble() error {
	return m.list(false, func(string) view {
		title, text := "Can't open 1Key?", "Without the passphrase nobody can open what is saved here, not even us. If you have a backup and know its passphrase, restore it. Otherwise you can start again with an empty 1Key."
		if m.state.Damaged {
			title, text = "1Key can't read its data", "The files on this computer are damaged or incomplete. Close 1Key and open it again first. If this stays, restore a backup or start again."
		}
		return view{big: true, title: title, body: m.paragraphs(text + "\n\nNothing is deleted: what is here now is moved to a set-aside folder inside 1Key's data folder."), rows: []row{
			{id: "restore", label: "Restore a backup", act: func() error { return m.restore(true) }},
			{id: "new", label: "Start again, empty", act: func() error { return m.setup(true) }},
			{id: "quit", label: "Quit", act: func() error { return errLeave }},
		}}
	})
}

// strength is the window's meter (ui/app.js).
func strength(p string) int {
	words, kinds := map[string]bool{}, map[rune]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if len(w) > 2 {
			words[w] = true
		}
	}
	for _, r := range p {
		kinds[r] = true
	}
	switch n := utf8.RuneCountInString(p); {
	case n == 0:
		return 0
	case n < 8 || len(kinds) < 6:
		return 1
	case n < 12:
		return 2
	case n >= 18 || len(words) >= 3:
		return 4
	}
	return 3
}

func strengthText(p string) string {
	n := strength(p)
	return strings.Repeat("■", n) + strings.Repeat("□", 4-n) + "  " + []string{"Use at least 8 characters.", "Too short or too simple.", "Short. A few random words are safer.", "Good length.", "Strong."}[n]
}

func checkNewPass(pass, again *field) error {
	if strength(pass.value()) < 2 {
		return errors.New("Please choose a longer passphrase: at least 8 characters, not just a few repeated ones.")
	}
	if pass.value() != again.value() {
		return errors.New("The two passphrases are different.")
	}
	return nil
}

func newPass(label string) (*field, *field) {
	return &field{label: label, hint: "At least 8 characters. A few random words work best.", secret: true, pass: true, live: strengthText},
		&field{label: "Type it again", secret: true, pass: true}
}

func (m *menu) setup(replace bool) error {
	pass, again := newPass("Passphrase")
	return m.fill([]*field{pass, again}, "Create 1Key", func() view {
		return view{big: true, title: "Choose a passphrase", body: m.paragraphs("It is the only thing you need to remember. Next you get backup codes, in case you forget it.")}
	}, func() error {
		if err := checkNewPass(pass, again); err != nil {
			return err
		}
		if err := m.do("POST", "setup", map[string]any{"passphrase": pass.value(), "replace": replace}, nil); err != nil {
			return err
		}
		return m.codesFor(pass.value())
	})
}

// codesFor makes backup codes for run to show. 1Key is open by then, so a
// failure here must not look as if it were not.
func (m *menu) codesFor(pass string) error {
	var r struct {
		Codes []string `json:"codes"`
	}
	if err := m.do("POST", "codes", map[string]string{"passphrase": pass}, &r); err != nil {
		m.fail("No backup codes were made: " + err.Error() + " You can make them in Settings.")
		return errShut
	}
	m.codes = r.Codes
	return errShut // back to run, which now finds 1Key open
}

func (m *menu) recover() error {
	code := &field{label: "Backup code", secret: false}
	pass, again := newPass("New passphrase")
	return m.fill([]*field{code, pass, again}, "Open 1Key", func() view {
		return view{big: true, title: "Open with a backup code", body: m.paragraphs("Enter any one of your codes and choose a new passphrase. All of these codes then end, and you get new ones.")}
	}, func() error {
		if strings.TrimSpace(code.value()) == "" {
			return errors.New("Enter one of your backup codes.")
		}
		if err := checkNewPass(pass, again); err != nil {
			return err
		}
		if err := m.do("POST", "recover", map[string]string{"code": code.value(), "new": pass.value()}, nil); err != nil {
			return err
		}
		code.wipe()
		return m.codesFor(pass.value())
	})
}

// showCodes shows new backup codes, once. Questions of agents wait meanwhile.
func (m *menu) showCodes() error {
	m.asleep = true
	defer func() { m.asleep, m.codes, m.frame = false, nil, nil }()
	_, err := m.pick(false, func(string) view {
		body := m.paragraphs("If you forget your passphrase, any one of these opens 1Key. Write them down and keep them away from this computer: whoever has a code and the computer can open 1Key. They are not shown again.")
		body = append(body, nil)
		for _, c := range m.codes {
			body = append(body, tui.Line{{Text: "    "}, {Text: c, Style: tui.OrangeStrong}})
		}
		return view{title: "Your backup codes", body: body, hints: "Enter continue", rows: []row{{id: "ok", label: "I have written them down"}}}
	})
	if errors.Is(err, errBack) {
		return m.showCodes()
	}
	return err
}

const maxBackup = 128 << 20

func (m *menu) restore(replace bool) error {
	file := ""
	dir, _ := backupDir()
	id, err := m.pick(false, func(string) view {
		v := view{big: true, title: "Restore a backup", body: m.paragraphs("Anything you removed after this backup was made comes back. Remove it again if you still want it gone.")}
		found, _ := filepath.Glob(filepath.Join(dir, "*.1keybackup"))
		slices.Sort(found)
		slices.Reverse(found) // their names begin with the date
		for _, f := range found[:min(len(found), 8)] {
			v.rows = append(v.rows, row{id: f, label: filepath.Base(f)})
		}
		v.rows = append(v.rows, row{id: "", label: "A file somewhere else…"})
		return v
	})
	if err != nil {
		return err
	}
	file = id
	at, pass := &field{label: "Backup file", hint: "Its full path, such as ~/1key.1keybackup"}, &field{label: "Passphrase of that backup", secret: true, pass: true}
	fields := []*field{pass}
	if file == "" {
		fields = []*field{at, pass}
	}
	var altered bool
	err = m.fill(fields, "Restore", func() view {
		v := view{big: true, title: "Restore a backup"}
		if file != "" {
			v.body = m.paragraphs(file)
		}
		return v
	}, func() error {
		f := file
		if f == "" {
			f = homePath(at.value())
		}
		fi, err := os.Stat(f)
		if err != nil || !fi.Mode().IsRegular() {
			return errors.New("There is no such file.")
		}
		if fi.Size() > maxBackup {
			return onekey.ErrNotBackup
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return errors.New("The file could not be read.")
		}
		var r struct {
			LogAltered bool `json:"log_altered"`
		}
		err = m.do("POST", "restore", map[string]any{"data": data, "passphrase": pass.value(), "replace": replace}, &r)
		altered = r.LogAltered
		return err
	})
	if err != nil {
		return err
	}
	if altered {
		m.fail("Your backup is restored, but its activity history was changed outside 1Key. Do not rely on that history.")
	} else {
		m.say("Your backup is restored.")
	}
	return errShut
}

// homePath resolves ~, as a shell would.
func homePath(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := userHome(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}

// ---- the menu ----

func (m *menu) count() {
	ks, err := m.keys()
	if err == nil {
		m.saved = len(slices.DeleteFunc(ks, func(k onekey.KeyInfo) bool { return k.Status != "active" }))
	}
}

func (m *menu) keys() ([]onekey.KeyInfo, error) {
	var ks []onekey.KeyInfo
	err := m.do("GET", "keys", nil, &ks)
	return ks, err
}

func (m *menu) home() error {
	if len(m.codes) > 0 {
		if err := m.showCodes(); err != nil {
			return err
		}
		if err := m.offerInstall(); err != nil {
			return err
		}
	}
	for {
		err := m.list(false, func(string) view {
			m.count()
			v := view{hints: "↑↓ choose · Enter open · Ctrl+C quit"}
			if u := m.state.Update; u != nil {
				text := "1Key " + u.Version + " is ready."
				switch {
				case u.Busy:
					text = "Downloading 1Key " + u.Version + ". Then 1Key closes and opens again."
				case u.Failed != "":
					text = "1Key " + u.Version + " was not installed: " + u.Failed + "."
				}
				v.body = m.wrap(tui.Orange, text)
				if !u.Busy {
					v.rows = append(v.rows, row{id: "update", label: "Update 1Key", detail: "to " + u.Version, act: m.update})
				}
			}
			agents := "Connect Claude Code, Codex and others"
			if n := len(m.state.Agents); n > 0 {
				agents = plural(n, "agent is", "agents are") + " using 1Key"
			}
			keys := "Save your first API key"
			if m.saved > 0 {
				keys = "Add, change or remove"
			}
			v.rows = append(v.rows,
				row{id: "keys", label: "Saved keys", detail: keys, act: m.savedKeys},
				row{id: "agents", label: "Agents", detail: agents, act: m.agents},
				row{id: "projects", label: "Projects", detail: "Your own apps that use a key", act: m.projects},
				row{id: "activity", label: "Activity", detail: "What was used, and what left this computer", act: m.activity},
				row{id: "settings", label: "Settings", detail: "Backup, passphrase, updates", act: m.settings},
				row{id: "lock", label: "Lock", detail: "Ask for the passphrase again", act: func() error { return m.lock() }},
				row{id: "quit", label: "Quit", detail: "Agents can't use anything until you open it again", act: m.quit})
			return v
		})
		if !errors.Is(err, errBack) {
			return err
		}
	}
}

func (m *menu) lock() error {
	if err := m.do("POST", "lock", nil, nil); err != nil {
		return err
	}
	m.open = false
	return errShut
}

func (m *menu) quit() error {
	m.leave = true
	defer func() { m.leave = false }()
	text := "Agents can't use anything until you open it and enter your passphrase again."
	if n := len(m.state.Agents); n > 0 {
		text = plural(n, "agent is", "agents are") + " using 1Key now. " + text
	}
	if err := m.sure("Quit 1Key?", text, "Quit"); err != nil {
		return err
	}
	return errLeave
}

// ---- saved keys ----

func kindName(k onekey.KeyInfo) string {
	if k.Kind == onekey.KindLogin {
		return "website login, only for 1Key on Windows"
	}
	return "API key"
}

func (m *menu) savedKeys() error {
	return m.list(false, func(string) view {
		ks, err := m.keys()
		v := view{title: "Saved keys"}
		if err != nil {
			v.body = m.paragraphs(err.Error())
			return v
		}
		v.rows = append(v.rows, row{id: "+", label: "Add an API key", act: m.add})
		var old []row
		for _, k := range ks {
			if k.Status == "active" {
				v.rows = append(v.rows, row{id: "k" + k.Name, label: k.Name, detail: k.UpstreamHost + " · " + kindName(k), act: func() error { return m.key(k) }})
			} else {
				old = append(old, row{id: "k" + k.Name, label: k.Name, detail: k.UpstreamHost + " · expired", quiet: true, act: func() error {
					if err := m.sure("Delete "+k.Name+"?", "This removes the expired entry from the list.", "Delete"); err != nil {
						return err
					}
					return m.do("POST", "keys/"+k.Name+"/remove", map[string]any{}, nil)
				}})
			}
		}
		if len(ks) == 0 {
			v.body = m.paragraphs("Nothing is saved yet.")
		} else {
			v.body = m.wrap(tui.Quiet, "Nobody can see a saved key again, not even you. You can only change or remove it.")
		}
		v.rows = append(v.rows, old...)
		return v
	})
}

// The ways a key can be sent, as in the window.
var methods = []row{
	{id: "bearer", label: "Authorization: Bearer", detail: "most common"},
	{id: "basic", label: "Username and key", detail: "username:key"},
	{id: "x-api-key", label: "x-api-key header"},
	{id: "x-goog-api-key", label: "x-goog-api-key header"},
	{id: "authorization", label: "Authorization: only the key"},
	{id: "authorization:", label: "Authorization: another word", detail: "then the key"},
	{id: "header:", label: "Another header"},
	{id: "query:", label: "In the address"},
}

// method lets the user choose how a key is sent.
func (m *menu) method(host string) (string, error) {
	auth, err := m.pick(false, func(string) view {
		return view{title: "How does " + host + " want the key?", body: m.wrap(tui.Quiet, "Its instructions for developers say so. If you don't know, take the first one: you can change it later without the key."), rows: slices.Clone(methods)}
	})
	if err != nil || !strings.HasSuffix(auth, ":") {
		return auth, err
	}
	f := &field{label: map[string]string{"authorization:": "The word, such as Token", "header:": "Name of the header, such as X-Api-Token", "query:": "Name in the address, such as api_key"}[auth]}
	err = m.fill([]*field{f}, "Next", func() view { return view{title: "How does " + host + " want the key?"} }, func() error {
		if strings.TrimSpace(f.value()) == "" {
			return errors.New("Enter the name.")
		}
		return nil
	})
	return auth + strings.TrimSpace(f.value()), err
}

func (m *menu) add() error {
	known := onekey.KnownServices()
	id, err := m.pick(true, func(typed string) view {
		v := view{title: "Which service is the key for?", hints: "↑↓ choose · Enter next · Esc back"}
		q := strings.ToLower(strings.TrimSpace(typed))
		for _, g := range known {
			if strings.Contains(g.Name, q) || strings.Contains(g.Site, q) {
				v.rows = append(v.rows, row{id: g.Site, label: g.Name, detail: g.APIHost})
			}
		}
		return view{title: v.title, hints: v.hints, rows: append(v.rows, row{id: "", label: "Another service…", detail: "Any API with a web address"})}
	})
	if err != nil {
		return err
	}
	var g onekey.SiteGuess
	auth := ""
	if id == "" {
		link := &field{label: "Address", hint: "Such as https://api.example.com, or the service's website"}
		if err := m.fill([]*field{link}, "Next", func() view { return view{title: "Where is the API?"} }, func() error {
			return m.do("POST", "guess", map[string]string{"link": link.value()}, &g)
		}); err != nil {
			return err
		}
		if auth = g.Auth; !g.Known {
			if auth, err = m.method(g.APIHost); err != nil {
				return err
			}
		}
	} else if g, err = onekey.GuessSite("https://" + id); err != nil {
		return err
	} else {
		auth = g.Auth
	}
	return m.saveKey(g, auth)
}

func (m *menu) saveKey(g onekey.SiteGuess, auth string) error {
	host := &field{label: "Address of the API", hint: "The key is only ever sent there."}
	host.press(tui.Key{Kind: tui.Paste, Text: []rune(g.APIHost)})
	user := &field{label: g.User}
	if user.label == "" {
		user.label = "Username that goes with the key"
	}
	user.press(tui.Key{Kind: tui.Paste, Text: []rune(g.Username)})
	secret, name := &field{label: "API key", hint: "Paste it. It is not shown.", secret: true}, &field{label: "Name", hint: "Agents see this name."}
	name.press(tui.Key{Kind: tui.Paste, Text: []rune(m.freeName(g.Name))})
	fields := []*field{secret}
	if auth == "basic" {
		fields = append(fields, user)
	}
	if fields = append(fields, name); !g.Known {
		fields = append(fields, host)
	}
	saved := ""
	err := m.fill(fields, "Save", func() view {
		return view{title: "Add a key for " + g.Name, body: m.paragraphs("This key will only ever be sent to " + strings.TrimSpace(host.value()) + ".")}
	}, func() error {
		to := strings.ToLower(strings.TrimSpace(host.value()))
		how := auth
		// Kaggle has two kinds of keys, sent in different ways. The new ones say so.
		if to == "www.kaggle.com" && how == "basic" && strings.HasPrefix(secret.value(), "KGAT_") {
			how = "bearer"
		}
		b := map[string]string{"name": strings.Join(strings.Fields(name.value()), "-"), "secret": secret.value(), "provider": "custom", "host": to, "auth": how}
		if g.Provider != "custom" && to == g.APIHost {
			b["provider"], b["host"], b["auth"] = g.Provider, "", ""
		}
		if how == "basic" {
			b["username"] = strings.TrimSpace(user.value())
		}
		saved = b["name"]
		return m.do("POST", "keys", b, nil)
	})
	if err != nil {
		return err
	}
	m.count()
	m.say(saved + " is saved.")
	return nil
}

func (m *menu) freeName(n string) string {
	ks, _ := m.keys()
	taken := func(n string) bool {
		return slices.ContainsFunc(ks, func(k onekey.KeyInfo) bool { return strings.EqualFold(k.Name, n) })
	}
	free := n
	for i := 2; taken(free); i++ {
		free = fmt.Sprintf("%s-%d", n, i)
	}
	return free
}

func (m *menu) key(k onekey.KeyInfo) error {
	at := "keys/" + k.Name
	rows := []row{}
	if k.Kind == onekey.KindAPI {
		rows = append(rows, row{id: "new", label: "Replace the key", detail: "Projects and agents keep working", act: func() error {
			secret := &field{label: "New API key", secret: true}
			err := m.fill([]*field{secret}, "Save", func() view {
				return view{title: "Replace " + k.Name, body: m.paragraphs("It is only used at " + k.UpstreamHost + ". What is saved now cannot be shown, only replaced.")}
			}, func() error {
				return m.do("POST", at+"/rotate", map[string]string{"host": k.UpstreamHost, "secret": secret.value()}, nil)
			})
			if err != nil {
				return err
			}
			m.say(k.Name + " is updated.")
			return errDone
		}})
		if k.Provider == "custom" {
			rows = append(rows, row{id: "how", label: "Change how it is sent", detail: k.AuthStyle, act: func() error {
				auth, err := m.method(k.UpstreamHost)
				if err != nil {
					return err
				}
				b := map[string]string{"host": k.UpstreamHost, "auth": auth}
				if auth == "basic" {
					user := &field{label: "Username that goes with the key"}
					if k.AuthStyle == "basic" {
						user.hint = "Leave it empty to keep the one that is saved."
					}
					err = m.fill([]*field{user}, "Save", func() view { return view{title: "Change " + k.Name} }, func() error {
						b["username"] = strings.TrimSpace(user.value())
						return m.do("POST", at+"/rotate", b, nil)
					})
				} else {
					err = m.do("POST", at+"/rotate", b, nil)
				}
				if err != nil {
					return err
				}
				m.say(k.Name + " is updated.")
				return errDone
			}})
		}
	}
	rows = append(rows, row{id: "remove", label: "Remove it", detail: "Erases the key", act: func() error {
		if err := m.sure("Remove "+k.Name+"?", "1Key erases it and agents can't use it any more. This can't be undone. Your account at "+k.UpstreamHost+" stays as it is.", "Remove"); err != nil {
			return err
		}
		if err := m.do("POST", at+"/revoke", nil, nil); err != nil {
			return err
		}
		_ = m.do("POST", at+"/remove", map[string]any{}, nil) // if not, it stays in the list as expired
		m.count()
		m.say(k.Name + " is removed.")
		return errDone
	}})
	err := m.list(false, func(string) view {
		return view{title: k.Name, body: m.facts([][2]string{{"Kind", kindName(k)}, {"Used at", k.UpstreamHost}, {"Saved", when(k.CreatedAt)}}), rows: rows}
	})
	if errors.Is(err, errDone) {
		return nil
	}
	return err
}

// facts are names and values below each other. Values are never cut short.
func (m *menu) facts(fs [][2]string) []tui.Line {
	m.cols, m.rows = m.t.Size()
	w := 0
	for _, f := range fs {
		w = max(w, tui.Width(f[0]))
	}
	var out []tui.Line
	for _, f := range fs {
		if f[1] == "" {
			continue
		}
		for i, l := range tui.Wrap(tui.Clean(f[1]), m.width()-w-2) {
			name := ""
			if i == 0 {
				name = f[0]
			}
			out = append(out, tui.Line{{Text: "  " + name + strings.Repeat(" ", w-tui.Width(name)+2), Style: tui.Quiet}, {Text: l}})
		}
	}
	return out
}

func when(stamp string) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	if t = t.Local(); t.Format(time.DateOnly) == time.Now().Format(time.DateOnly) {
		return t.Format("15:04")
	}
	return t.Format("2 Jan 2006 15:04")
}

// ---- an agent asks ----

// answer shows a question of an agent. As in the window, allowing needs the
// passphrase, typed for this very question.
func (m *menu) answer(q onekey.AskInfo) error {
	m.asking = true
	defer func() { m.asking = false; m.lastK = time.Now() }()
	armed := time.Now().Add(askPause)
	open := func() bool {
		return slices.ContainsFunc(m.state.Asks, func(a onekey.AskInfo) bool { return a.ID == q.ID })
	}
	project, moved := q.Kind == onekey.KindProject, q.Kind == onekey.KindAddress
	title := "Let " + q.Agent + " use " + q.Item + "?"
	text := "1Key will make requests with this key for it. It can do whatever the key allows, but never sees the key."
	yes, facts := "Allow for this session", [][2]string{{"Website", q.Site}, {"First request", q.First}, {"Started by", q.Program}}
	switch {
	case project:
		title, yes = "Start "+q.Item+" with "+q.Keys+"?", "Start it"
		text = "This command, and everything it starts, can then use what is named above, but never sees the real key. Until 1Key locks, the same program can start it again without this question."
		facts = [][2]string{{"Folder", q.Folder}, {"Command", q.Command}, {"Program", q.Exe}, {"Used at", q.Site}, {"Started by", q.Program}}
	case moved:
		title, yes = "Use "+q.Item+" at "+q.To+" too?", "Use it there too"
		text = "To sign in, " + q.Site + " sent 1Key to another address. If it looks strange, don't."
		facts = [][2]string{{"Saved for", q.Site}, {"Sign-in at", q.To}, {"Started by", q.Program}}
	}
	reason := q.Reason
	if reason == "" {
		reason = "It gave no reason."
	}
	question := func() []tui.Line {
		body := m.paragraphs(text)
		body = append(append(body, nil), m.facts(facts)...)
		if !moved {
			body = append(append(body, nil), m.facts([][2]string{{"It says", reason}})...)
			if q.Reason != "" {
				body = append(body, m.wrap(tui.Quiet, "These are its own words. 1Key can't check them.")...)
			}
		}
		return body
	}
	var more []string
	if !project && !moved {
		ks, err := m.keys()
		if err != nil {
			return err
		}
		have := map[string]bool{strings.ToLower(q.Item): true}
		for _, a := range m.state.Agents {
			if a.ID == q.AgentID {
				for n := range a.Items {
					have[strings.ToLower(n)] = true
				}
			}
		}
		for _, k := range ks {
			if k.Status == "active" && k.Kind == onekey.KindAPI && !have[strings.ToLower(k.Name)] {
				more = append(more, k.Name)
			}
		}
	}
	for {
		id, err := m.pick(false, func(string) view {
			if !open() {
				return view{title: title, body: m.paragraphs("This question has ended."), rows: []row{{id: "gone", label: "Back"}}}
			}
			v := view{title: title, body: question(), hints: "↑↓ choose · Enter next", rows: []row{{id: "yes", label: yes}}}
			if !project && !moved {
				all := "It can then start your projects with this key too"
				if len(more) > 0 {
					all = "All " + fmt.Sprint(len(more)+1) + " keys, and starting your projects with them"
				}
				v.rows = append(v.rows, row{id: "all", label: "Allow everything saved here", detail: all})
				if len(more) > 0 {
					v.rows = append(v.rows, row{id: "some", label: "Choose what else to allow"})
				}
			}
			v.rows = append(v.rows, row{id: "no", label: "Don't allow"})
			return v
		})
		if errors.Is(err, errBack) || err == nil && time.Now().Before(armed) {
			if !open() {
				return nil
			}
			continue // pressed for something else, or no answer at all
		}
		if err != nil || id == "gone" {
			return err
		}
		if !open() {
			continue
		}
		if id == "no" {
			if err := m.do("POST", "asks/"+q.ID+"/deny", nil, nil); err != nil {
				return err
			}
			m.answered(q.ID)
			m.say("Not allowed. That program cannot ask for it again for a while.")
			return nil
		}
		var also []string
		switch id {
		case "all":
			also = more
		case "some":
			if also, err = m.several("What else may "+q.Agent+" use?", more); err != nil {
				if leaving(err) {
					return err
				}
				continue
			}
		}
		allows := "Your passphrase allows " + q.Item
		if project {
			allows = "Your passphrase starts " + q.Item + " with " + q.Keys
		}
		if len(also) > 0 {
			allows += ", and also " + strings.Join(also, ", ")
		}
		if id == "all" {
			allows += ". " + q.Agent + " may also start your projects with them"
		}
		pass := &field{label: "Your passphrase", hint: "Typing it proves it is you: other programs could press keys too.", secret: true, pass: true}
		err = m.fill([]*field{pass}, yes, func() view {
			if !open() {
				return view{title: title, body: m.paragraphs("This question has ended.")}
			}
			body := append(m.paragraphs(allows+"."), nil)
			return view{title: title, body: append(body, m.facts(facts)...)}
		}, func() error {
			if pass.value() == "" {
				return errors.New("Type your passphrase to allow this.")
			}
			b := map[string]any{"passphrase": pass.value()}
			if !project && !moved {
				b["also"], b["session"] = also, id == "all"
			}
			return m.do("POST", "asks/"+q.ID+"/allow", b, nil)
		})
		if errors.Is(err, errBack) {
			continue
		}
		if err == nil {
			m.answered(q.ID)
			m.say("Allowed. It ends when the agent closes, 1Key locks, or you disconnect it under Agents.")
		}
		return err
	}
}

// answered takes a question off the screen before the next look at them.
func (m *menu) answered(id string) {
	m.state.Asks = slices.DeleteFunc(m.state.Asks, func(a onekey.AskInfo) bool { return a.ID == id })
}

// several lets the user tick some of names.
func (m *menu) several(title string, names []string) ([]string, error) {
	on := map[string]bool{}
	err := m.list(false, func(string) view {
		v := view{title: title, hints: "Enter tick or untick · Esc back"}
		for _, n := range names {
			box := "[ ] "
			if on[n] {
				box = "[x] "
			}
			v.rows = append(v.rows, row{id: n, label: box + n, act: func() error { on[n] = !on[n]; return nil }})
		}
		v.rows = append(v.rows, row{id: "", label: "Continue", act: func() error { return errDone }})
		return v
	})
	if !errors.Is(err, errDone) {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !on[n] }), nil
}

// ---- agents ----

func (m *menu) agents() error {
	var clients []onekey.CodingAgent
	if err := m.do("GET", "clients", nil, &clients); err != nil {
		return err
	}
	return m.list(false, func(string) view {
		v := view{title: "Agents", body: m.wrap(tui.Quiet, "Connect your coding agent once. When it first wants to use a key, 1Key asks you here.")}
		var runs []onekey.RunStatus
		var env []onekey.PlaceholderInfo
		_ = m.do("GET", "runs", nil, &runs)
		_ = m.do("GET", "placeholders", nil, &env)
		env = slices.DeleteFunc(env, func(p onekey.PlaceholderInfo) bool { return p.Status != "active" })
		if len(m.state.Agents)+len(runs)+len(env) > 0 {
			v.rows = append(v.rows, row{head: true, label: "Using 1Key now"})
		}
		for _, a := range m.state.Agents {
			var may []string
			for n := range a.Items {
				may = append(may, n)
			}
			slices.Sort(may)
			detail := "nothing allowed yet"
			if len(may) > 0 {
				detail = "allowed: " + strings.Join(may, ", ")
			}
			v.rows = append(v.rows, row{id: "a" + a.ID, label: a.Name, detail: detail, act: func() error { return m.agent(a) }})
		}
		end := func(path, id, what string) func() error {
			return func() error {
				if err := m.sure("End its access?", what, "End it"); err != nil {
					return err
				}
				return m.do("POST", path+id+"/revoke", nil, nil)
			}
		}
		for _, r := range runs {
			v.rows = append(v.rows, row{id: "r" + r.RunID, label: r.Label, detail: r.Key + " · started in a terminal", act: end("runs/", r.RunID, r.Label+" can then no longer use "+r.Key+".")})
		}
		for _, p := range env {
			v.rows = append(v.rows, row{id: "p" + p.ID, label: p.KeyName, detail: p.Project + " · .env file", act: end("placeholders/", p.ID, "The stand-in for "+p.KeyName+" in "+p.Project+" then stops working.")})
		}
		v.rows = append(v.rows, row{head: true, label: "On this computer"})
		var rest []row
		for _, c := range clients {
			state := map[string]string{"on": "set up", "off": "not connected", "moved": "set up for a 1Key at another place", "manual": "add 1Key by hand"}[c.State]
			r := row{id: "c" + c.ID, label: c.Name, detail: state, act: func() error { return m.client(c, &clients) }}
			if c.Found || c.State == "on" {
				v.rows = append(v.rows, r)
			} else {
				r.detail, r.quiet = "not found here", true
				rest = append(rest, r)
			}
		}
		v.rows = append(append(v.rows, rest...), row{id: "hand", label: "Another agent…", act: func() error {
			return m.read("Connect another agent", "Any agent that supports local MCP servers works. Its settings need this command:\n\n"+m.state.Exe+" mcp")
		}})
		return v
	})
}

func (m *menu) agent(a onekey.AgentInfo) error {
	err := m.list(false, func(string) view {
		// As it is now: the agent goes on working while the user reads this.
		if i := slices.IndexFunc(m.state.Agents, func(x onekey.AgentInfo) bool { return x.ID == a.ID }); i >= 0 {
			a = m.state.Agents[i]
		}
		rows := []row{{id: "end", label: "Disconnect", detail: "It must ask again", act: func() error {
			if err := m.do("POST", "agents/"+a.ID+"/end", nil, nil); err != nil {
				return err
			}
			m.polled = time.Time{}
			m.say(a.Name + " is disconnected.")
			return errDone
		}}}
		if len(a.Denied) > 0 {
			rows = append(rows, row{id: "again", label: "Let it ask again", detail: "for " + strings.Join(a.Denied, ", "), act: func() error {
				if err := m.do("POST", "agents/"+a.ID+"/ask-again", nil, nil); err != nil {
					return err
				}
				return errDone
			}})
		}
		var used []string
		for n, c := range a.Items {
			used = append(used, n+" (used "+plural(c, "time", "times")+")")
		}
		slices.Sort(used)
		facts := [][2]string{{"Started by", a.Program}, {"Since", when(a.StartedAt)}, {"Allowed", strings.Join(used, ", ")}, {"Not allowed", strings.Join(a.Denied, ", ")}}
		return view{title: a.Name, body: append(m.facts(facts), m.wrap(tui.Quiet, "The name is what the program calls itself.")...), rows: rows}
	})
	if errors.Is(err, errDone) {
		return nil
	}
	return err
}

func (m *menu) client(c onekey.CodingAgent, all *[]onekey.CodingAgent) error {
	if c.State == "manual" {
		return m.read("Connect "+c.Name, "1Key can't change its settings file safely. Add this to "+c.File+", then restart "+c.Name+".\n\n"+c.Paste)
	}
	to, title, text, yes := "on", "Connect "+c.Name+"?", "1Key adds itself to ", "Connect"
	if c.State == "on" {
		to, title, text, yes = "off", "Disconnect "+c.Name+"?", "1Key takes itself out of ", "Disconnect"
	}
	if err := m.sure(title, text+c.File+". Nothing else in that file changes.", yes); err != nil {
		return err
	}
	if err := m.do("POST", "clients/"+c.ID+"/"+to, nil, all); err != nil {
		return err
	}
	m.say("Done. Restart " + c.Name + " so it notices.")
	return nil
}

// read shows a text. Its lines can be scrolled.
func (m *menu) read(title, text string) error {
	return m.list(false, func(string) view {
		m.cols, m.rows = m.t.Size()
		v := view{title: title, hints: "↑↓ scroll · Esc back"}
		for i, p := range strings.Split(text, "\n") {
			lead := p[:len(p)-len(strings.TrimLeft(p, " "))]
			for j, l := range tui.Wrap(tui.Clean(p), m.width()-len(lead)) {
				v.rows = append(v.rows, row{id: fmt.Sprint(i, "-", j), label: lead + l})
			}
		}
		return v
	})
}

// ---- projects ----

func (m *menu) projects() error {
	return m.list(false, func(string) view {
		var now struct {
			Projects []onekey.ProjectInfo `json:"projects"`
		}
		err := m.do("GET", "projects", nil, &now)
		v := view{title: "Projects", body: m.paragraphs("Apps you build that need an API key while they run. They get a stand-in, never the real key. Start one in its folder:\n\n1key exec --ask --key <name> -- <command>\n\nAn agent can do that for you too.")}
		if err != nil {
			v.body = m.paragraphs(err.Error())
		}
		for _, p := range now.Projects {
			state := "not running"
			if len(p.Runs) > 0 {
				state = "running"
			}
			v.rows = append(v.rows, row{id: p.ID, label: p.Name, detail: state + " · " + strings.Join(p.Keys, ", ") + " · " + p.Folder, act: func() error { return m.project(p) }})
		}
		if len(v.rows) == 0 {
			v.rows = append(v.rows, row{id: "", label: "No project has used a key yet", quiet: true})
		}
		return v
	})
}

func (m *menu) project(p onekey.ProjectInfo) error {
	act := func(what, say string) func() error {
		return func() error {
			if err := m.do("POST", "projects/"+p.ID+"/"+what, nil, nil); err != nil {
				return err
			}
			m.say(say)
			return errDone
		}
	}
	var rows []row
	if len(p.Runs) > 0 {
		rows = append(rows, row{id: "stop", label: "Stop its access", detail: "The app itself goes on running", act: act("stop", p.Name+" can no longer use your keys.")})
	}
	rows = append(rows, row{id: "remove", label: "Remove from this list", detail: "Its files stay as they are", act: act("remove", p.Name+" is off the list.")})
	err := m.list(false, func(string) view {
		return view{title: p.Name, body: m.facts([][2]string{{"Folder", p.Folder}, {"Command", p.Command}, {"Keys", strings.Join(p.Keys, ", ")}}), rows: rows}
	})
	if errors.Is(err, errDone) {
		return nil
	}
	return err
}

// ---- activity ----

// story says in plain words what an entry of the log means.
func story(event string, d map[string]any) (what, more string) {
	s := func(k string) string {
		if d[k] == nil {
			return ""
		}
		return fmt.Sprint(d[k])
	}
	switch event {
	case "init":
		return "1Key was set up", ""
	case "key_added":
		return s("key") + " was saved", s("host")
	case "key_rotated":
		return s("key") + " was changed", ""
	case "key_method":
		return s("key") + " is now sent in another way", ""
	case "key_revoked":
		return s("key") + " was erased", ""
	case "key_removed":
		return s("key") + " was removed from the list", ""
	case "agent_allowed":
		return "You allowed " + s("agent") + " to use " + s("key"), s("reason")
	case "agent_denied":
		return "You did not allow " + s("agent") + " to use " + s("key"), s("reason")
	case "project_allowed":
		return "You allowed " + filepath.Base(s("project")) + " to start with " + s("key"), s("command")
	case "project_denied":
		return "You did not allow " + filepath.Base(s("project")) + " to start with " + s("key"), s("command")
	case "project_in_session":
		return s("agent") + " may start " + filepath.Base(s("project")) + " with " + s("key"), s("command")
	case "proxy_call":
		if s("reason") == "wrong_process" {
			return "Another program tried to use a project's key", "stopped"
		}
		who := s("project")
		if _, name, ok := strings.Cut(who, ":"); ok {
			who = name
		}
		if s("outcome") == "allowed" {
			return s("key") + " was used by " + who, "answer " + s("status")
		}
		return s("key") + " was used by " + who, "stopped: " + strings.ReplaceAll(s("reason"), "_", " ")
	case "placeholder_issued":
		return "Access to " + s("key") + " was given to a project", s("project")
	case "placeholder_revoked":
		return "A project's access was ended", ""
	case "run_started":
		return s("label") + " was started with " + s("keys"), ""
	case "run_ended":
		return "Access of a started program ended", s("reason")
	case "codes_made":
		return "Backup codes were made", ""
	case "code_used":
		return "1Key was opened with a backup code", ""
	case "client_on":
		return "1Key was added to an agent's settings", s("client")
	case "client_off":
		return "1Key was taken out of an agent's settings", s("client")
	case "update_checked":
		return "1Key looked for a new version", s("host")
	case "update_fetched":
		return "1Key asked for the new version", s("host")
	case "update_installed":
		return "1Key " + s("version") + " was installed", "before: " + s("from")
	case "backup_made":
		return "A backup was made", s("file")
	case "restored":
		return "1Key was restored from a backup", ""
	case "passphrase_changed":
		return "The passphrase was changed", ""
	case "auto_locked":
		return "1Key locked itself", "not used for " + s("minutes") + " minutes"
	case "passphrase_failed":
		return "Wrong passphrase entered", s("failures") + " in a row"
	}
	return strings.ReplaceAll(event, "_", " "), ""
}

func (m *menu) activity() error {
	return m.list(false, func(string) view {
		v := view{title: "Activity", hints: "↑↓ scroll · Esc back"}
		var es []onekey.AuditEntry
		if err := m.do("GET", "audit?limit=300", nil, &es); err != nil {
			v.body = m.paragraphs(err.Error())
			return v
		}
		hosts := map[string]string{}
		if ks, err := m.keys(); err == nil {
			for _, k := range ks {
				hosts[k.Name] = k.UpstreamHost
			}
		}
		sent := map[string]int{}
		var order []string
		var rows []row
		for i, e := range es {
			event := strings.TrimPrefix(e.Event, "onekey.")
			if event == "provider_put" || event == "key_used" {
				continue // steps of an entry that is shown
			}
			d := e.Details
			host, _ := d["host"].(string)
			if event == "update_checked" || event == "update_fetched" || event == "proxy_call" && (host != "" || d["outcome"] == "allowed") {
				if host == "" {
					key, _ := d["key"].(string)
					if host = hosts[key]; host == "" {
						host = key
					}
				}
				if sent[host]++; sent[host] == 1 {
					order = append(order, host)
				}
			}
			what, more := story(event, d)
			if more != "" {
				what += " · " + more
			}
			rows = append(rows, row{id: fmt.Sprint("e", i), label: when(e.Timestamp) + "  " + what})
		}
		left := "So far: nothing."
		if len(order) > 0 {
			var parts []string
			for _, h := range order {
				parts = append(parts, h+" ("+plural(sent[h], "time", "times")+")")
			}
			left = strings.Join(parts, ", ") + "."
		}
		v.body = append(m.facts([][2]string{{"Left this computer", left}}), m.wrap(tui.Quiet, "Keys and answers are never written down.")...)
		v.rows = rows
		return v
	})
}

// ---- settings ----

var lockTimes = []struct {
	minutes int
	text    string
}{{0, "After a restart"}, {240, "After 4 unused hours"}, {60, "After 1 unused hour"}, {15, "After 15 unused minutes"}, {5, "After 5 unused minutes"}}

func (m *menu) settings() error {
	return m.list(false, func(string) view {
		var c struct {
			LockMinutes int       `json:"lock_minutes"`
			CodesMade   time.Time `json:"codes_made"`
			LastBackup  time.Time `json:"last_backup"`
			BackupDir   string    `json:"backup_dir"`
			CanUpdate   bool      `json:"can_update"`
			Updates     string    `json:"updates"`
		}
		v := view{title: "Settings"}
		if err := m.do("GET", "settings", nil, &c); err != nil {
			v.body = m.paragraphs(err.Error())
			return v
		}
		made := func(t time.Time, none string) string {
			if t.IsZero() {
				return none
			}
			return "last " + when(t.Format(time.RFC3339))
		}
		lock := fmt.Sprintf("After %d unused minutes", c.LockMinutes)
		for _, l := range lockTimes {
			if l.minutes == c.LockMinutes || l.minutes == 0 && c.LockMinutes < 0 {
				lock = l.text
			}
		}
		v.rows = []row{
			{id: "backup", label: "Back up", detail: made(c.LastBackup, "no backup yet"), act: func() error { return m.backup(c.BackupDir) }},
			{id: "codes", label: "New backup codes", detail: made(c.CodesMade, "you have none"), act: m.newCodes},
			{id: "pass", label: "Change the passphrase", detail: "Disconnects every agent", act: m.changePass},
			{id: "lock", label: "Ask for the passphrase again", detail: lock, act: func() error { return m.lockAfter(c.LockMinutes) }},
		}
		if c.CanUpdate {
			daily := "off: 1Key looks only when you ask it to"
			if c.Updates == "on" {
				daily = "on: it asks its website once a day"
			}
			v.rows = append(v.rows, row{id: "check", label: "Look for a new version", detail: "you have " + onekey.Version, act: m.checkUpdate},
				row{id: "daily", label: "Look every day", detail: daily, act: func() error {
					to := map[bool]string{true: "off", false: "on"}[c.Updates == "on"]
					return m.busy(func() error { return m.do("POST", "updates/"+to, nil, nil) })
				}})
		}
		if to, ok := installTo(); ok {
			v.rows = append(v.rows, row{id: "install", label: "Install the command 1key", detail: to, act: m.install})
		}
		v.rows = append(v.rows,
			row{id: "verify", label: "Check the activity log", detail: "Was an entry changed or removed?", act: func() error {
				var r struct {
					Rows int `json:"rows_verified"`
				}
				if err := m.busy(func() error { return m.do("POST", "audit/verify", nil, &r) }); err != nil {
					return err
				}
				m.say("The log is intact: " + plural(r.Rows, "entry", "entries") + " checked.")
				return nil
			}},
			row{id: "about", label: "About", detail: "1Key " + onekey.Version, act: m.about})
		return v
	})
}

func (m *menu) about() error {
	var st struct {
		Proxy  string `json:"proxy_addr"`
		Status struct {
			Dir        string `json:"data_dir"`
			Protection string `json:"protection"`
		} `json:"status"`
	}
	if err := m.do("GET", "status", nil, &st); err != nil {
		return err
	}
	return m.enter(m.sureless("About 1Key", [][2]string{{"Version", onekey.Version}, {"Your data", st.Status.Dir}, {"Protection", st.Status.Protection}, {"Program", m.state.Exe}, {"For projects", st.Proxy + ", only on this computer"}, {"Website", "https://" + onekey.UpdateHost}}))
}

// sureless shows facts with nothing to choose.
func (m *menu) sureless(title string, facts [][2]string) error {
	_, err := m.pick(false, func(string) view {
		return view{title: title, body: m.facts(facts), rows: []row{{label: "Back"}}}
	})
	return err
}

func (m *menu) backup(dir string) error {
	pass := &field{label: "Your passphrase", secret: true, pass: true}
	var r struct {
		File       string `json:"file"`
		LogAltered bool   `json:"log_altered"`
	}
	err := m.fill([]*field{pass}, "Back up", func() view {
		return view{title: "Back up 1Key", body: m.paragraphs("Saves one encrypted file in " + dir + ". Copy it to another place too. It only opens with your passphrase.")}
	}, func() error {
		return m.do("POST", "backup", map[string]string{"passphrase": pass.value()}, &r)
	})
	if err != nil {
		return err
	}
	if r.LogAltered {
		m.fail("Backed up to " + r.File + ". Your keys are fine, but the activity history was changed outside 1Key. Do not rely on it.")
	} else {
		m.say("Backed up to " + r.File)
	}
	return nil
}

func (m *menu) newCodes() error {
	pass := &field{label: "Your passphrase", secret: true, pass: true}
	var r struct {
		Codes []string `json:"codes"`
	}
	err := m.fill([]*field{pass}, "Show codes", func() view {
		return view{title: "Make new backup codes", body: m.paragraphs("Codes you made before stop working.")}
	}, func() error {
		return m.do("POST", "codes", map[string]string{"passphrase": pass.value()}, &r)
	})
	if err != nil {
		return err
	}
	m.codes = r.Codes
	return m.showCodes()
}

func (m *menu) changePass() error {
	old := &field{label: "Current passphrase", secret: true, pass: true}
	pass, again := newPass("New passphrase")
	var r struct {
		Locked bool   `json:"locked"`
		Note   string `json:"note"`
	}
	return m.fill([]*field{old, pass, again}, "Change", func() view {
		return view{title: "Change your passphrase", body: m.paragraphs("This disconnects every agent, and you get new backup codes. Older backup files keep the old passphrase.")}
	}, func() error {
		if err := checkNewPass(pass, again); err != nil {
			return err
		}
		if err := m.do("POST", "passphrase", map[string]string{"old": old.value(), "new": pass.value()}, &r); err != nil {
			return err
		}
		if r.Locked {
			m.say("Your passphrase was changed. Enter the new one.")
			return errShut
		}
		return m.codesFor(pass.value())
	})
}

func (m *menu) lockAfter(now int) error {
	id, err := m.pick(false, func(string) view {
		v := view{title: "When should 1Key ask for the passphrase again?", body: m.wrap(tui.Quiet, "Until then it stays ready for your agents. It always ends with this terminal.")}
		for _, l := range lockTimes {
			detail := ""
			if l.minutes == now {
				detail = "now"
			}
			v.rows = append(v.rows, row{id: fmt.Sprint(l.minutes), label: l.text, detail: detail})
		}
		return v
	})
	if err != nil {
		return err
	}
	var minutes int
	_, _ = fmt.Sscan(id, &minutes)
	if err := m.do("POST", "settings", map[string]int{"lock_minutes": minutes}, nil); err != nil {
		return err
	}
	m.say("Saved.")
	return nil
}

func (m *menu) checkUpdate() error {
	var r struct {
		Update *onekey.Update `json:"update"`
	}
	if err := m.busy(func() error { return m.do("POST", "updates/check", nil, &r) }); err != nil {
		return err
	}
	m.polled = time.Time{}
	if r.Update == nil {
		m.say("You have the newest version.")
		return nil
	}
	_, _ = m.poll()
	return m.update()
}

func (m *menu) update() error {
	u := m.state.Update
	if u == nil || u.Update == nil {
		return nil
	}
	text := ""
	for _, n := range u.Notes {
		text += "• " + n + "\n"
	}
	if err := m.sure("Update to 1Key "+u.Version+"?", text+"\n1Key downloads it, checks its maker's signature, closes and opens again. You then enter your passphrase. Agents that are using 1Key are interrupted. What you saved stays.", "Update"); err != nil {
		return err
	}
	if err := m.do("POST", "updates/install", nil, nil); err != nil {
		return err
	}
	m.polled = time.Time{}
	m.say("Downloading 1Key " + u.Version + "…")
	return nil
}

// ---- the command 1key ----

func (m *menu) install() error {
	to, ok := installTo()
	if !ok {
		return nil
	}
	if err := m.sure("Install the command 1key?", "This puts a copy of this program at "+to+". You can then type 1key in any terminal, and agents still find it after you move or delete the download.\n\n1Key then starts again from there, and you enter your passphrase.", "Install"); err != nil {
		return err
	}
	return m.installNow()
}

func (m *menu) installNow() error {
	exe, err := installCopy()
	if err != nil {
		return err
	}
	m.srv.next.Store(&exe)
	return errLeave
}

// offerInstall asks once, when 1Key was just set up.
func (m *menu) offerInstall() error {
	if _, ok := installTo(); !ok {
		return nil
	}
	if err := m.install(); err != nil && !errors.Is(err, errBack) {
		if leaving(err) {
			return err
		}
		m.fail(err.Error())
	}
	return nil
}
