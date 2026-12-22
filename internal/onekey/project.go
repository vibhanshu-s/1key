package onekey

// Project wiring: `1key use` writes placeholders + base URLs into a project's
// .env (never a real key), makes sure .env is git-ignored, and `1key doctor`
// scans a project for real keys that should be imported and replaced.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const envHeader = "# Managed by 1Key: these are placeholders, not real keys. Real keys stay encrypted in 1Key."

// UseResult describes what `use` changed.
type UseResult struct {
	Project      string            `json:"project"`
	EnvFile      string            `json:"env_file"`
	Vars         map[string]string `json:"vars"` // var -> value (placeholders and base URLs only)
	GitignoreSet bool              `json:"gitignore_updated"`
	Warning      string            `json:"warning,omitempty"`
	Keys         []string          `json:"keys"`
}

// ProxyBaseURL is the loopback base URL for a key route.
func ProxyBaseURL(port int, k KeyInfo) string {
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/" + k.Name + SpecForKey(k).BasePath
}

// UseProject issues one placeholder per key for project dir and writes them,
// with base URLs, into <dir>/.env. keys empty means every active key.
func (s *Service) UseProject(ctx context.Context, dir string, keys []string, ttl time.Duration, proxyPort int) (UseResult, error) {
	proj, err := NormalizeProject(dir)
	if err != nil {
		return UseResult{}, err
	}
	all, err := s.ListKeys(ctx)
	if err != nil {
		return UseResult{}, err
	}
	byName := map[string]KeyInfo{}
	for _, k := range all {
		byName[strings.ToLower(k.Name)] = k
	}
	var chosen []KeyInfo
	if len(keys) == 0 {
		for _, k := range all {
			if k.Status == "active" && k.Kind == KindAPI {
				chosen = append(chosen, k)
			}
		}
		if len(chosen) == 0 {
			return UseResult{}, errors.New("you have no active keys yet. Add one first: 1key add openai")
		}
	} else {
		for _, n := range keys {
			k, ok := byName[strings.ToLower(n)]
			if !ok {
				return UseResult{}, ErrKeyNotFound
			}
			if k.Kind == KindLogin {
				return UseResult{}, ErrIsLogin
			}
			chosen = append(chosen, k)
		}
	}
	// One key per env var: two keys of the same builtin provider would clash.
	seen := map[string]string{}
	for _, k := range chosen {
		v := SpecForKey(k).EnvKey
		if prev, dup := seen[v]; dup {
			return UseResult{}, errors.New("keys " + prev + " and " + k.Name + " both use " + v + "; pick one with: 1key use <dir> --key <name>")
		}
		seen[v] = k.Name
	}
	res := UseResult{Project: proj, EnvFile: filepath.Join(proj, ".env"), Vars: map[string]string{}}
	// Issue new placeholders WITHOUT revoking the old ones, write the files,
	// and only then revoke the old ones; if writing fails, revoke the new ones
	// so the project keeps working on its previous placeholders.
	type issued struct{ key, id string }
	var news []issued
	rollback := func() {
		for _, n := range news {
			// Nobody has seen these yet, so one that stays is of no use to
			// anyone, and it runs out by itself.
			_ = s.RevokePlaceholder(ctx, n.id)
		}
	}
	for _, k := range chosen {
		tok, info, err := s.issuePlaceholder(ctx, k.Name, proj, ttl, false)
		if err != nil {
			rollback()
			return UseResult{}, err
		}
		news = append(news, issued{k.Name, info.ID})
		spec := SpecForKey(k)
		res.Vars[spec.EnvKey] = tok
		res.Vars[spec.EnvBase] = ProxyBaseURL(proxyPort, k)
		res.Keys = append(res.Keys, k.Name)
	}
	if err := writeEnvVars(res.EnvFile, res.Vars); err != nil {
		rollback()
		return UseResult{}, err
	}
	var stay error
	for _, n := range news { // all of them, even if one fails
		stay = errors.Join(stay, s.revokeProjectPlaceholdersExcept(ctx, n.key, proj, n.id))
	}
	if stay != nil {
		return UseResult{}, fmt.Errorf("the project's .env has its new placeholders, but the previous ones could not be turned off. Run the same command again (%w)", stay)
	}
	// .env is already switched; a .gitignore problem is a warning, not a
	// failure (a retry would needlessly re-issue placeholders).
	updated, err := ensureGitignored(proj)
	if err != nil {
		res.Warning = "could not add .env to .gitignore: " + err.Error()
	}
	res.GitignoreSet = updated
	return res, nil
}

var envLineRE = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

// envAssignment describes a top-level assignment line.
type envAssignment struct {
	name      string
	nameStart int // byte offset of the name (everything before is kept verbatim)
	endLine   int // last line of the value (> start line for multi-line quoted values)
}

// topLevelAssignments parses dotenv lines (without trailing \r) and returns
// the assignment on each line that is NOT inside a multiline quoted value. A value opening with ", ' or ` that does not close on
// the same line continues until a line containing the closing quote.
func topLevelAssignments(lines []string) map[int]envAssignment {
	out := map[int]envAssignment{}
	var open byte // quote char we are inside, 0 if none
	for i, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		if open != 0 {
			if closesQuote(line, open) {
				open = 0
			}
			continue
		}
		m := envLineRE.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		a := envAssignment{name: line[m[2]:m[3]], nameStart: m[2], endLine: i}
		val := strings.TrimLeft(line[m[1]:], " \t")
		if val != "" && (val[0] == '"' || val[0] == '\'' || val[0] == '`') && !closesQuote(val[1:], val[0]) {
			open = val[0]
			for j := i + 1; j < len(lines); j++ {
				if closesQuote(strings.TrimSuffix(lines[j], "\r"), open) {
					a.endLine = j
					break
				}
				a.endLine = j
			}
		}
		out[i] = a
	}
	return out
}

// closesQuote reports whether s contains an unescaped q.
func closesQuote(s string, q byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
			continue
		}
		if s[i] == q {
			return true
		}
	}
	return false
}

// lstatFile is os.Lstat, swappable in tests (Windows file symlink creation
// needs a privilege this test host may lack).
var lstatFile = os.Lstat

// writeEnvVars sets vars in an .env file, replacing existing assignments and
// appending new ones under the 1Key header. Every other byte of the file is
// preserved: lines of any length, CRLF endings and "export " prefixes (no silent truncation). A symlink or other
// non-regular .env is refused before it is read.
func writeEnvVars(path string, vars map[string]string) error {
	st, lerr := lstatFile(path)
	switch {
	case lerr == nil && st.Mode()&os.ModeSymlink != 0:
		return errors.New(path + " is a symbolic link. 1Key will not read or replace it; replace it with a regular file (or delete it), then run 1key use again")
	case lerr == nil && !st.Mode().IsRegular():
		return errors.New(path + " exists but is not a regular file (for example a directory or a link). Replace it with a regular file, then run 1key use again")
	case lerr != nil && !errors.Is(lerr, fs.ErrNotExist):
		return errors.New("could not check " + path + "; check its permissions")
	}
	var content string
	if st != nil && lerr == nil {
		b, err := os.ReadFile(path)
		if err != nil {
			return errors.New("could not read " + path + "; check its permissions")
		}
		content = string(b)
	}
	out, err := renderEnvVars(path, content, vars)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(out), 0o600)
}

// renderEnvVars returns content with vars set (see writeEnvVars).
func renderEnvVars(path, content string, vars map[string]string) (string, error) {
	var lines []string
	crlf := false
	{
		crlf = strings.Contains(content, "\r\n")
		content = strings.TrimSuffix(content, "\n")
		if content != "" {
			lines = strings.Split(content, "\n")
		}
	}
	// An unterminated quoted value would swallow anything we append (found
	// by FuzzWriteEnvVars): refuse rather than corrupt the file.
	probe := append(append([]string{}, lines...), "ONEKEY_PROBE=1")
	if _, ok := topLevelAssignments(probe)[len(probe)-1]; !ok {
		return "", errors.New(path + " ends inside an unterminated quoted value; fix that quote, then run 1key use again")
	}
	done := map[string]bool{}
	assigns := topLevelAssignments(lines)
	var rebuilt []string
	for i := 0; i < len(lines); i++ {
		a, isAssign := assigns[i]
		v, ours := vars[a.name]
		if !isAssign || !ours {
			rebuilt = append(rebuilt, lines[i])
			continue
		}
		body := strings.TrimSuffix(lines[i], "\r")
		cr := lines[i][len(body):]
		// Keep everything before the name verbatim (indentation, export<TAB>)
		// and drop every continuation line of the old value.
		rebuilt = append(rebuilt, body[:a.nameStart]+a.name+"="+v+cr)
		i = a.endLine
		done[a.name] = true
	}
	lines = rebuilt
	var names []string
	for k := range vars {
		if !done[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	eol := ""
	if crlf {
		eol = "\r"
	}
	if len(names) > 0 {
		hasHeader := false
		for _, l := range lines {
			if strings.TrimSuffix(l, "\r") == envHeader {
				hasHeader = true
			}
		}
		if !hasHeader {
			if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
				lines = append(lines, eol)
			}
			lines = append(lines, envHeader+eol)
		}
		for _, k := range names {
			lines = append(lines, k+"="+vars[k]+eol)
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".1key-*.tmp")
	if err != nil {
		return errors.New("could not write to " + dir + "; check its permissions")
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		return errors.New("could not write " + path)
	}
	_ = os.Chmod(name, perm)
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return errors.New("could not replace " + path + " (is it open in another program?)")
	}
	return nil
}

// ensureGitignored adds ".env" to <proj>/.gitignore unless already ignored.
func ensureGitignored(proj string) (bool, error) {
	path := filepath.Join(proj, ".gitignore")
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, errors.New("could not read .gitignore; check its permissions")
	}
	for _, l := range strings.Split(string(b), "\n") {
		switch strings.TrimSpace(l) {
		case ".env", "/.env", ".env*", "*.env", ".env.*", "/.env*":
			return false, nil
		}
	}
	add := "# 1Key: keep env files out of git\n.env\n"
	if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
		add = "\n" + add
	}
	return true, writeFileAtomic(path, append(b, []byte(add)...), 0o644)
}

// ---- doctor key scan ----

// Finding is one suspected real key in a project file. It never carries the
// key value: only location, provider guess and length.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Var      string `json:"var,omitempty"` // env variable holding it, when the line is an assignment
	Provider string `json:"provider"`
	Length   int    `json:"length"`
	EnvFile  bool   `json:"env_file"`
	// Importable is true only when doctor --fix may move it into 1Key: it is in
	// a real env file (not a template) AND its variable is that provider's own
	// variable (e.g. OPENAI_API_KEY). Everything else is report-only, so a
	// look-alike key (DEEPSEEK_API_KEY=sk-...) is never misfiled.
	Importable bool `json:"importable"`
}

type keyPattern struct {
	provider string
	re       *regexp.Regexp
}

// Order matters: more specific prefixes first.
var keyPatterns = []keyPattern{
	{"anthropic", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"openrouter", regexp.MustCompile(`sk-or-v1-[A-Za-z0-9]{20,}`)},
	{"openai", regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`)},
	{"gemini", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, ".venv": true, "venv": true, "__pycache__": true, ".next": true, "target": true, ".worktrees": true}

func isEnvFile(name string) bool {
	return name == ".env" || strings.HasPrefix(name, ".env.") || strings.HasSuffix(name, ".env")
}

// isTemplateFile reports example/sample/template files, which are usually
// committed and hold dummy values: doctor never rewrites them.
func isTemplateFile(name string) bool {
	l := strings.ToLower(name)
	for _, suf := range []string{".example", ".sample", ".template", ".dist", ".defaults"} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return false
}

func importable(envFile, template bool, varName, provider string) bool {
	spec, ok := builtinSpecs[provider]
	return envFile && !template && ok && varName == spec.EnvKey
}

// matchKeys returns provider and [start,end) offsets of key-like strings.
func matchKeys(line string) [][3]int {
	var out [][3]int
	taken := make([]bool, len(line)+1)
	for pi, p := range keyPatterns {
		for _, m := range p.re.FindAllStringIndex(line, -1) {
			if taken[m[0]] {
				continue
			}
			for i := m[0]; i < m[1]; i++ {
				taken[i] = true
			}
			out = append(out, [3]int{pi, m[0], m[1]})
		}
	}
	return out
}

// ScanProject walks dir and reports suspected real API keys.
func ScanProject(dir string) ([]Finding, error) {
	root, err := NormalizeProject(dir)
	if err != nil {
		return nil, err
	}
	var out []Finding
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		all := strings.Split(string(b), "\n")
		assigns := topLevelAssignments(all)
		for i, line := range all {
			env, tmpl := isEnvFile(d.Name()), isTemplateFile(d.Name())
			v := ""
			if env {
				v = assigns[i].name
			}
			for _, m := range matchKeys(line) {
				prov := keyPatterns[m[0]].provider
				out = append(out, Finding{File: rel, Line: i + 1, Var: v, Provider: prov, Length: m[2] - m[1], EnvFile: env,
					Importable: importable(env, tmpl, v, prov)})
			}
		}
		return nil
	})
	return out, err
}

// FixResult reports what ImportProjectKeys did (or would do).
type FixResult struct {
	Plan     []Finding `json:"plan"`     // importable findings (what --fix moves)
	Imported []string  `json:"imported"` // key names created (empty for a dry run)
	Files    []string  `json:"files"`    // env files rewritten
	Skipped  int       `json:"skipped"`  // report-only findings left for the user
	Applied  bool      `json:"applied"`
	Warning  string    `json:"warning,omitempty"`
}

// ImportProjectKeys moves real keys from the project's env files into 1Key
// and replaces each with a placeholder for that project. Only Importable
// findings are touched (see Finding). With apply=false it only returns the
// plan, so callers can show it and ask for confirmation first.
func (s *Service) ImportProjectKeys(ctx context.Context, dir string, proxyPort int, apply bool) (FixResult, error) {
	root, err := NormalizeProject(dir)
	if err != nil {
		return FixResult{}, err
	}
	findings, err := ScanProject(root)
	if err != nil {
		return FixResult{}, err
	}
	res := FixResult{Plan: []Finding{}, Imported: []string{}, Files: []string{}}
	byFile := map[string]map[int]bool{}
	for _, f := range findings {
		if !f.Importable {
			res.Skipped++
			continue
		}
		res.Plan = append(res.Plan, f)
		if byFile[f.File] == nil {
			byFile[f.File] = map[int]bool{}
		}
		byFile[f.File][f.Line] = true
	}
	if !apply || len(res.Plan) == 0 {
		return res, nil
	}
	imported := map[string]string{} // secret digest -> key name (this run)
	tokens := map[string]string{}   // key name -> placeholder (one per key+project)
	// Undo everything this run did if any step fails, so a retry starts
	// clean.
	type pending struct{ rel, orig, next string }
	var plan []pending
	var rollbackProblems []string
	rollback := func(written int) {
		for i := 0; i < written; i++ {
			if err := writeFileAtomic(filepath.Join(root, plan[i].rel), []byte(plan[i].orig), 0o600); err != nil {
				rollbackProblems = append(rollbackProblems, "could not restore "+plan[i].rel)
			}
		}
		for _, name := range res.Imported {
			if err := s.RemoveKey(ctx, name); err != nil {
				rollbackProblems = append(rollbackProblems, "could not remove key "+name)
			}
		}
		res.Imported, res.Files = []string{}, []string{}
	}
	// undo rolls back and says so if that did not work completely.
	undo := func(written int, err error) error {
		rollback(written)
		if len(rollbackProblems) == 0 {
			return err
		}
		return fmt.Errorf("%w; rollback was INCOMPLETE (%s): check those by hand", err, strings.Join(rollbackProblems, "; "))
	}
	var rels []string
	for f := range byFile {
		rels = append(rels, f)
	}
	sort.Strings(rels)
	// Phase 1: import keys and compute every file's new content.
	for _, rel := range rels {
		path := filepath.Join(root, rel)
		b, err := os.ReadFile(path)
		if err != nil {
			err = undo(0, errors.New("could not read "+rel))
			return res, err
		}
		orig := string(b)
		lines := strings.Split(orig, "\n")
		assigns := topLevelAssignments(lines)
		baseVars := map[string]string{}
		for i, line := range lines {
			if !byFile[rel][i+1] {
				continue
			}
			v := assigns[i].name
			var sb strings.Builder
			last := 0
			for _, m := range matchKeys(line) {
				provider := keyPatterns[m[0]].provider
				if !importable(true, false, v, provider) {
					continue
				}
				secret := line[m[1]:m[2]]
				dg := tokenDigest(secret)
				name, ok := imported[dg]
				if !ok {
					name, err = s.freeKeyName(ctx, provider)
					if err == nil {
						_, err = s.AddKey(ctx, AddKeyRequest{Name: name, Provider: provider, Secret: []byte(secret)})
					}
					if err != nil {
						err = undo(0, err)
						return res, err
					}
					imported[dg] = name
					res.Imported = append(res.Imported, name)
				}
				tok, ok := tokens[name]
				if !ok {
					tok, _, err = s.IssuePlaceholder(ctx, name, root, 0)
					if err != nil {
						err = undo(0, err)
						return res, err
					}
					tokens[name] = tok
				}
				k, found, err := s.loadKey(ctx, name)
				if err != nil || !found {
					err = undo(0, ErrInternal)
					return res, err
				}
				spec := SpecForKey(k)
				baseVars[spec.EnvBase] = ProxyBaseURL(proxyPort, k)
				sb.WriteString(line[last:m[1]])
				sb.WriteString(tok)
				last = m[2]
			}
			sb.WriteString(line[last:])
			lines[i] = sb.String()
		}
		next, err := renderEnvVars(path, strings.Join(lines, "\n"), baseVars)
		if err != nil {
			err = undo(0, err)
			return res, err
		}
		plan = append(plan, pending{rel, orig, next})
	}
	// Phase 2: one atomic write per file; restore earlier files on failure.
	for i, p := range plan {
		if err := writeFileAtomic(filepath.Join(root, p.rel), []byte(p.next), 0o600); err != nil {
			err = undo(i, errors.New("could not rewrite "+p.rel+" (is it open in another program?); nothing was imported"))
			return res, err
		}
		res.Files = append(res.Files, p.rel)
	}
	if len(res.Files) > 0 {
		if _, err := ensureGitignored(root); err != nil {
			// Keys are imported and files rewritten: report, don't fail.
			res.Warning = "could not add .env to .gitignore: " + err.Error()
		}
	}
	res.Applied = true
	return res, nil
}

func (s *Service) freeKeyName(ctx context.Context, base string) (string, error) {
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = base + "-" + strconv.Itoa(i)
		}
		_, found, err := s.loadKey(ctx, name)
		if err != nil {
			return "", ErrInternal
		}
		if !found {
			return name, nil
		}
	}
	return "", ErrKeyExists
}
