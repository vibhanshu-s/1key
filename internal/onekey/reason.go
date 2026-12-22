package onekey

import (
	"context"
	"net/url"
	"strings"
	"unicode"
)

// Why an agent wants something. The reason is the agent's own words, which
// nobody can check; the first request is what 1Key itself is about to do.
type askWhy struct{ reason, first string }

type askWhyKey struct{}

const (
	maxReason = 300
	maxFirst  = 160
)

func withWhy(ctx context.Context, reason, first string) context.Context {
	return context.WithValue(ctx, askWhyKey{}, askWhy{plainText(reason, maxReason), plainText(first, maxFirst)})
}

func whyOf(ctx context.Context) askWhy {
	w, _ := ctx.Value(askWhyKey{}).(askWhy)
	return w
}

// plainText makes one paragraph of at most limit characters. Line breaks,
// control characters, invisible ones and those that change the direction of
// text go, so that it cannot look like a part of 1Key or hide something.
func plainText(s string, limit int) string {
	marks := 0
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r), unicode.IsControl(r):
			return ' '
		case !unicode.IsPrint(r), r == '\u115f', r == '\u1160', r == '\u3164', r == '\uffa0', r == '\u2800': // blank, but called letters or symbols
			return -1
		case unicode.In(r, unicode.Mn, unicode.Me): // no towers of accents over other lines
			if marks++; marks > 2 {
				return -1
			}
			return r
		}
		marks = 0
		return r
	}, strings.ToValidUTF8(s, ""))
	rs := []rune(strings.Join(strings.Fields(s), " "))
	if len(rs) > limit {
		rs = append(rs[:limit-1], '…')
	}
	return string(rs)
}

// firstRequest is what 1Key would send, without the query: it can be long and
// hold private things.
func firstRequest(method string, u *url.URL) string {
	return method + " " + u.Host + u.EscapedPath()
}
