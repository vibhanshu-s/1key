package onekey

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const removedMark = "[REDACTED-BY-1KEY]"

// loginCleaner removes a login from page text. It finds the username and the
// password whatever the letter case, spacing or URL (also repeated) and JSON
// escaping, spread over several lines, and backwards. The part of an email address before the
// @ is removed on its own too, since sites greet people with it.
//
// The saved link can hold a secret as well, such as an invitation code. Parts
// of it that look like one are removed everywhere, and every value of its query
// and fragment from the query and fragment of addresses.
type loginCleaner struct {
	find  []*regexp.Regexp
	link  []*regexp.Regexp // only in the query and fragment of an address
	query url.Values
}

func newLoginCleaner(l loginSecret) loginCleaner {
	var words []string
	add := func(w string) {
		if utf8.RuneCountInString(w) >= 4 {
			words = append(words, w)
		}
	}
	add(l.Password)
	for _, name := range []string{l.Username, l.Email} {
		add(name)
		if at := strings.LastIndexByte(name, '@'); at > 0 {
			add(name[:at])
		}
	}
	var c loginCleaner
	if u, err := url.Parse(l.URL); err == nil {
		c.query = u.Query()
		if f, err := url.ParseQuery(u.EscapedFragment()); err == nil {
			for k, vs := range f {
				c.query[k] = append(c.query[k], vs...)
			}
		}
		for _, vs := range c.query {
			for _, v := range vs {
				if utf8.RuneCountInString(v) >= 4 {
					c.link = append(c.link, spelled([]rune(v)))
				}
			}
		}
		for _, vs := range c.query {
			for _, v := range vs {
				if codeLike(v) {
					add(v)
				}
			}
		}
		for _, p := range strings.Split(u.Path, "/") {
			if codeLike(p) {
				add(p)
			}
		}
	}
	// Longest first, so nothing of a longer one is left around a shorter one.
	sort.SliceStable(words, func(i, j int) bool { return len(words[i]) > len(words[j]) })
	for _, w := range words {
		rs := []rune(w)
		c.find = append(c.find, spelled(rs))
		if len(rs) >= 6 {
			back := make([]rune, len(rs))
			for i, r := range rs {
				back[len(rs)-1-i] = r
			}
			c.find = append(c.find, spelled(back))
		}
	}
	return c
}

// spelled matches rs written in any of the forms above.
func spelled(rs []rune) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)")
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if i > 0 && len(rs) >= 6 {
			b.WriteString(`[\s\x{00AD}\x{200B}-\x{200F}\x{2060}\x{FEFF}]*`)
		}
		if r == ' ' || r == '\t' || r == 0xA0 {
			b.WriteString(`(?:\s|\+|%(?:25)*(?:20|2B)|&nbsp;)*`)
			continue
		}
		if n := i + 1; n < len(rs) && unicode.Is(unicode.M, rs[n]) {
			// An accent written as a character of its own. Pages come with
			// the two joined to one (page.js), whichever one that is.
			for n < len(rs) && unicode.Is(unicode.M, rs[n]) {
				n++
			}
			b.WriteString("(?:" + regexp.QuoteMeta(string(r)) + "(?:" + regexp.QuoteMeta(string(rs[i+1:n])) + `|(?:%(?:25)*[89A-F][0-9A-F])+|(?:\\u03[0-6][0-9A-F])+)|[^\x00-\x7F]|(?:%(?:25)*[89A-F][0-9A-F])+|\\u[0-9A-F]{4})`)
			i = n - 1
			continue
		}
		b.WriteString("(?:" + regexp.QuoteMeta(string(r)))
		for _, v := range []rune{r, []rune(strings.ToLower(string(r)))[0], []rune(strings.ToUpper(string(r)))[0]} {
			b.WriteString("|")
			for _, x := range []byte(string(v)) {
				b.WriteString(fmt.Sprintf("%%(?:25)*%02X", x))
			}
			if v <= 0xFFFF {
				b.WriteString(fmt.Sprintf(`|\\u%04X`, v))
			}
			b.WriteString(fmt.Sprintf("|&#0*%d;|&#x0*%X;", v, v))
		}
		if n := htmlNames[r]; n != "" {
			b.WriteString("|&" + n + ";")
		}
		if strings.ContainsRune(`"\/`, r) {
			b.WriteString(`|\\` + regexp.QuoteMeta(string(r)))
		}
		b.WriteString(")")
	}
	return regexp.MustCompile(b.String())
}

var htmlNames = map[rune]string{'"': "quot", '&': "amp", '<': "lt", '>': "gt", '\'': "apos"}

// codeLike tells a code from the ordinary words of a link ("signin",
// "return_to"), which must stay readable on the page.
func codeLike(s string) bool {
	return len(s) >= 6 && strings.ContainsAny(s, "0123456789") || len(s) >= 20
}

// address cleans the address of a page.
func (c loginCleaner) address(s string) string {
	if u, err := url.Parse(s); err == nil && len(c.query) > 0 {
		q, hit := u.Query(), false
		for _, vs := range q {
			for i, v := range vs {
				for _, saved := range c.query {
					for _, x := range saved {
						if v != "" && v == x {
							vs[i], hit = removedMark, true
						}
					}
				}
			}
		}
		if hit {
			u.RawQuery = q.Encode()
			s = u.String()
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		rest := s[i:]
		for _, re := range c.link {
			rest = re.ReplaceAllLiteralString(rest, removedMark)
		}
		s = s[:i] + rest
	}
	return c.clean(s)
}

func (c loginCleaner) clean(s string) string {
	for _, re := range c.find {
		s = re.ReplaceAllLiteralString(s, removedMark)
	}
	return s
}

const pagePart = 20000 // characters of a page given to an agent at once

// part returns up to pagePart characters of already cleaned text from
// character from on, cut at a line end when there is one, and where to
// continue (0: that was all).
func part(text string, from int) (string, int) {
	rs := []rune(text)
	if from < 0 || from >= len(rs) {
		from = min(max(from, 0), len(rs))
	}
	end := min(len(rs), from+pagePart)
	if end < len(rs) {
		for i := end; i > from+pagePart/2; i-- {
			if rs[i-1] == '\n' {
				end = i
				break
			}
		}
	}
	next := end
	if end == len(rs) {
		next = 0
	}
	return string(rs[from:end]), next
}
