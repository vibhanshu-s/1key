package onekey

// 1Key's menu in a terminal (docs/LINUX.md), where it has no window. Like the
// window it is part of 1Key itself: its calls never leave this process, and the
// same handlers decide what it may do.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"1api.local/core/internal/redaction"
)

// TerminalPage is one opening of the menu.
type TerminalPage struct {
	w     *AppWindow
	token string
}

// OpenTerminal starts a session for the menu, as OpenWindow does for the window.
func (c *ControlServer) OpenTerminal() *TerminalPage {
	p := &TerminalPage{w: c.OpenWindow(), token: RandomToken()}
	c.addPageTo(p.w.sid, pageKeys{csrf: p.token})
	return p
}

// Close ends the session.
func (p *TerminalPage) Close() { p.w.Close() }

// Do makes one call, as the window's page would.
func (p *TerminalPage) Do(ctx context.Context, method, path string, in, out any) error {
	q := sealedRequest{Method: method, Path: path}
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		q.Body = b
		defer redaction.Wipe(b)
	}
	ctx = context.WithValue(ctx, pageRefKey{}, pageRef{p.w.sid, p.token})
	b, err := p.w.c.inner(ctx, "", q, callerSealedDashboard)
	if err != nil {
		return ErrInternal
	}
	var r sealedReply
	if json.Unmarshal(b, &r) != nil {
		return ErrInternal
	}
	return decodeReply(r.Status, r.Body, out)
}

// KnownServices lists the services whose API address 1Key knows, by name.
// Those with an address of the user's own are not among them.
func KnownServices() []SiteGuess {
	byName := map[string]SiteGuess{}
	for d, k := range knownAPIs {
		if k.provider == "" && k.host == "" {
			continue
		}
		g, err := GuessSite("https://" + d)
		if err != nil {
			continue
		}
		own := func(g SiteGuess) bool { return nameFromHost(g.Site) == g.Name } // openai.com rather than chatgpt.com
		if was, ok := byName[g.Name]; !ok || own(g) && !own(was) || own(g) == own(was) && g.Site < was.Site {
			byName[g.Name] = g
		}
	}
	out := make([]SiteGuess, 0, len(byName))
	for _, g := range byName {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b SiteGuess) int { return strings.Compare(a.Name, b.Name) })
	return out
}
