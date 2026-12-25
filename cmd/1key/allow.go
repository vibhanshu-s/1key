package main

// Without a window (docs/LINUX.md), agents' questions are answered in a
// terminal: `1key allow` and `1key deny`. As in the window, allowing needs the
// passphrase typed for that very question.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"1api.local/core/internal/onekey"
)

// desktop reports whether 1Key has its window here. A variable for the tests.
var desktop = hasDesktop

var (
	errNoWindow = errors.New("1Key for Linux has no window, and its menu needs a terminal. Type `1key` in one. Without a terminal: `1key init` sets it up, `1key run` starts it, and `1key help` shows the rest")
	errNoSignIn = errors.New("signing in to websites is not available in 1Key for Linux. Use a saved API key with api_request, or 1Key on Windows")
)

// describeAsk quotes the program's path: a file name can hold anything, also
// codes that would change what the terminal shows.
func describeAsk(q onekey.AskInfo) string {
	if q.Kind == onekey.KindProject {
		out := fmt.Sprintf("%q wants to start %q (%q) in the folder %q and let it use %q, sent to %q", q.Program, q.Command, q.Exe, q.Folder, q.Keys, q.Site)
		if q.Reason != "" {
			out += fmt.Sprintf("; its reason, in its own words: %q", q.Reason)
		}
		return out
	}
	if q.Kind == onekey.KindAddress {
		return fmt.Sprintf("the login %q, saved for %q, would from now on also be typed at %q, where that website signs people in", q.Item, q.Site, q.To)
	}
	kind := "the API key"
	if q.Kind == onekey.KindLogin {
		kind = "the login"
	}
	out := fmt.Sprintf("%q, which calls itself %q, wants to use %s %q for %s", q.Program, q.Agent, kind, q.Item, q.Site)
	if q.First != "" {
		out += fmt.Sprintf("; first request: %q", q.First)
	}
	if q.Reason == "" {
		return out + "; it gave no reason"
	}
	return out + fmt.Sprintf("; its reason, in its own words: %q", q.Reason)
}

// askNotice tells whoever looks at `1key run` that an agent is waiting. Each
// question is shown once.
func askNotice(current func() *onekey.Service) func() {
	var mu sync.Mutex
	told := map[string]bool{}
	return func() {
		svc := current()
		if svc == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mu.Lock()
		defer mu.Unlock()
		_, asks := svc.Agents(ctx)
		open := map[string]bool{}
		for _, q := range asks {
			open[q.ID] = true
			if !told[q.ID] {
				fmt.Fprintf(stdout, "\nAn agent is waiting for your answer:\n  %s\n  In another terminal: 1key allow %s   (or: 1key deny %s)\n", describeAsk(q), q.ID, q.ID)
			}
		}
		told = open
	}
}

func (b *backend) asks(ctx context.Context) ([]onekey.AskInfo, error) {
	var qs []onekey.AskInfo
	return qs, b.cl.Do(ctx, http.MethodGet, "asks", nil, &qs)
}

// cmdAnswer is `1key allow` and `1key deny`.
func cmdAnswer(ctx context.Context, verb string, args []string) error {
	fs := newFlags(verb, verb+" [id]")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("answer one question at a time: 1key " + verb + " <id>")
	}
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		return errNotRunning
	}
	qs, err := b.asks(ctx)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		qs = slices.DeleteFunc(qs, func(q onekey.AskInfo) bool { return q.ID != pos[0] })
	}
	switch {
	case len(qs) == 0 && len(pos) == 1:
		return errors.New("that question has ended. Let the agent try again, then run: 1key " + verb)
	case len(qs) == 0:
		return errors.New("no agent is waiting for an answer")
	case len(qs) > 1:
		for _, q := range qs {
			fmt.Fprintf(stdout, "%s  %s\n", q.ID, describeAsk(q))
		}
		return errors.New("several questions are open. Answer one: 1key " + verb + " <id>")
	}
	q := qs[0]
	fmt.Fprintln(stdout, describeAsk(q)+".")
	if verb == "allow" {
		fmt.Fprintln(stdout, "Your passphrase allows it until that agent ends or 1Key locks. Press Ctrl+C if you did not expect this.")
	}
	pass, err := b.confirmPassphrase(ctx)
	if err != nil {
		return err
	}
	// From here on every answer is proof (channel.go), so check that the
	// genuine 1Key asks exactly what was shown.
	if qs, err = b.asks(ctx); err != nil {
		return err
	}
	if !slices.Contains(qs, q) {
		return errors.New("that question has ended or changed, so nothing was answered. Let the agent try again")
	}
	if err := b.cl.Do(ctx, http.MethodPost, "asks/"+q.ID+"/"+verb, map[string]string{"passphrase": pass}, nil); err != nil {
		return err
	}
	if verb == "allow" {
		fmt.Fprintf(stdout, "✔ Allowed %s. If the agent stopped waiting, tell it to try again.\n", q.Item)
	} else {
		fmt.Fprintf(stdout, "✔ Not allowed. That program cannot ask for %s again for a while.\n", q.Item)
	}
	return nil
}
