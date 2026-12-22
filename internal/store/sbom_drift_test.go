package store

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// (DEF-1): these tests parse go.mod and go.sum with the standard library
// only (no new module dependencies) and fail on any drift between the pinned
// dependency set and docs/SBOM.md or README.md.
//
// hardened to close residual loopholes:
//   - go.mod `replace`/`exclude`/`retract` and any unknown directive fail the
//     test instead of being silently ignored;
//   - go.sum h1 checksum presence is required for every go.mod-selected module
//     (direct and indirect);
//   - duplicate/conflicting go.sum lines (including `/go.mod` lines) fail
//     instead of silently overwriting;
//   - every Go toolchain/version token and toolchain table row in SBOM/README
//     is scanned (not just a substring/first match), so stale duplicate rows,
//     stale `Go X.Y.Z` prose and extra toolchain rows fail.
//
// F-06 trade-offs / residual limitations (not claimed closed):
//   - backticked toolchain table rows are not matched by the row regex; SBOM
//     toolchain rows are expected as plain markdown table lines;
//   - go.sum `h1:` presence is checked by prefix only; actual hash content is
//     validated elsewhere by the Go toolchain (not recomputed here);
//   - `go.work`/`go.work.sum` files are not considered;
//   - uppercase `Go X.Y.Z` is treated as a toolchain claim while lowercase
//     `go X.Y.Z` is treated as the language minimum (`go` directive);
//   - unknown go.mod directives (for example a future `godebug`) fail closed
//     by design until explicitly supported and verified against the SBOM.

var (
	sbomVersionRe    = regexp.MustCompile(`^v[0-9][A-Za-z0-9.+-]*$`)
	sbomModVersionRe = regexp.MustCompile(`([A-Za-z0-9][A-Za-z0-9._~-]*(?:\.[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+)+)\s+(v[0-9][A-Za-z0-9.+-]*)`)
	sbomToolchainRe  = regexp.MustCompile(`Toolchain:\s*Go\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	// Toolchain/version token scanners (F-06). Lowercase `go 1.27.1` is the
	// language minimum; uppercase `Go 1.27.5`, `| Go | 1.27.5 |`, `go1.27.5`
	// and `Toolchain: Go 1.27.5` are toolchain version mentions.
	sbomUppercaseGoRe = regexp.MustCompile(`\bGo\s+([0-9]+\.[0-9]+\.[0-9]+)\b`)
	sbomGoTableRowRe  = regexp.MustCompile(`\|\s*Go\s*\|\s*([0-9]+\.[0-9]+\.[0-9]+)\s*\|`)
	sbomGo1Re         = regexp.MustCompile(`\bgo([0-9]+\.[0-9]+\.[0-9]+)\b`)
	sbomLowercaseGoRe = regexp.MustCompile(`\bgo\s+([0-9]+\.[0-9]+\.[0-9]+)\b`)
)

// driftSink is the minimal testing surface used by the drift checks so the
// same checker can run against a real *testing.T and against a synthetic
// capture sink for negative tests.
type driftSink interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

type driftFatal struct{}

type driftCapture struct {
	errs []string
}

func (c *driftCapture) Helper() {}

func (c *driftCapture) Errorf(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func (c *driftCapture) Fatalf(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
	panic(driftFatal{})
}

// checkSBOMAndREADMEDrift runs the full drift check against root and returns
// all recorded failure messages. It never calls testing.T directly.
func checkSBOMAndREADMEDrift(root string) (errs []string) {
	c := &driftCapture{}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(driftFatal); !ok {
					panic(r)
				}
			}
		}()
		runSBOMAndREADMEDriftChecks(c, root)
	}()
	return c.errs
}

// storeModuleRoot walks up from the test working directory until it finds the
// 1Key core go.mod, so documentation tests do not depend on a fixed relative
// depth or on which package directory the test binary runs in.
func storeModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		modPath := filepath.Join(dir, "go.mod")
		if data, err := os.ReadFile(modPath); err == nil {
			if strings.Contains(string(data), "module 1api.local/core") {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("could not locate 1api.local/core module root (go.mod) from working directory")
	return ""
}

type goModPins struct {
	module    string
	goVersion string
	toolchain string
	direct    map[string]string
	indirect  map[string]string
}

func parseGoModForDriftTest(t driftSink, data []byte) goModPins {
	t.Helper()
	pins := goModPins{
		direct:   map[string]string{},
		indirect: map[string]string{},
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	inRequire := false
	lineNo := 0
	addRequire := func(fields []string, comment string, lineno int) {
		if len(fields) < 2 {
			t.Errorf("go.mod:%d malformed require line", lineno)
			return
		}
		mod, ver := fields[0], fields[1]
		if _, dup := pins.direct[mod]; dup {
			t.Errorf("go.mod:%d duplicate module %q", lineno, mod)
		}
		if _, dup := pins.indirect[mod]; dup {
			t.Errorf("go.mod:%d duplicate module %q", lineno, mod)
		}
		if !sbomVersionRe.MatchString(ver) {
			t.Errorf("go.mod:%d module %s has malformed version %q", lineno, mod, ver)
		}
		if strings.Contains(comment, "indirect") {
			pins.indirect[mod] = ver
		} else {
			pins.direct[mod] = ver
		}
	}
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		code := raw
		comment := ""
		if idx := strings.Index(raw, "//"); idx >= 0 {
			code = raw[:idx]
			comment = raw[idx+2:]
		}
		line := strings.TrimSpace(code)
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			addRequire(strings.Fields(line), comment, lineNo)
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "module":
			if len(fields) != 2 {
				t.Errorf("go.mod:%d malformed module directive", lineNo)
				continue
			}
			if pins.module != "" {
				t.Errorf("go.mod:%d duplicate module directive", lineNo)
			}
			pins.module = fields[1]
		case "go":
			if len(fields) != 2 {
				t.Errorf("go.mod:%d malformed go directive", lineNo)
				continue
			}
			if pins.goVersion != "" {
				t.Errorf("go.mod:%d duplicate go directive", lineNo)
			}
			pins.goVersion = fields[1]
		case "toolchain":
			if len(fields) != 2 {
				t.Errorf("go.mod:%d malformed toolchain directive", lineNo)
				continue
			}
			if pins.toolchain != "" {
				t.Errorf("go.mod:%d duplicate toolchain directive", lineNo)
			}
			pins.toolchain = fields[1]
		case "require":
			if len(fields) == 2 && fields[1] == "(" {
				inRequire = true
				continue
			}
			if len(fields) < 3 {
				t.Errorf("go.mod:%d malformed require line", lineNo)
				continue
			}
			addRequire(fields[1:], comment, lineNo)
		case "replace", "exclude", "retract":
			// F-06: these directives can redirect or remove pinned module
			// sources without being visible in docs/SBOM.md. Fail closed until
			// the SBOM drift test explicitly supports and verifies them.
			t.Errorf("go.mod:%d contains unsupported %q directive; replace/exclude/retract are rejected by the SBOM drift test and must be explicitly reviewed/documented", lineNo, fields[0])
		default:
			t.Errorf("go.mod:%d contains unsupported directive %q; SBOM drift test only accepts module/go/toolchain/require", lineNo, fields[0])
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go.mod: %v", err)
	}
	if inRequire {
		t.Errorf("go.mod: unterminated require block")
	}
	if pins.module == "" || pins.goVersion == "" || pins.toolchain == "" {
		t.Fatalf("go.mod parsing incomplete: module=%q go=%q toolchain=%q", pins.module, pins.goVersion, pins.toolchain)
	}
	if len(pins.direct) == 0 {
		t.Fatalf("go.mod parsing found no direct requirements")
	}
	return pins
}

type goSumPins struct {
	h1      map[string]string // "module version" -> "h1:..."
	goModH1 map[string]string // "module version" -> "h1:..."
	pairs   map[string]string // "module version" -> module
}

func parseGoSumForDriftTest(t driftSink, data []byte) goSumPins {
	t.Helper()
	sum := goSumPins{
		h1:      map[string]string{},
		goModH1: map[string]string{},
		pairs:   map[string]string{},
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	seen := map[string]int{}      // raw "module version" key -> first line
	hashes := map[string]string{} // raw key -> first hash (conflict detection)
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "h1:") {
			t.Errorf("go.sum:%d malformed line %q", lineNo, line)
			continue
		}
		mod, ver, hash := fields[0], fields[1], fields[2]
		rawKey := mod + " " + ver
		if prevLine, dup := seen[rawKey]; dup {
			kind := "duplicate"
			if hashes[rawKey] != hash {
				kind = "conflicting duplicate"
			}
			t.Errorf("go.sum:%d %s checksum line for %q (first at line %d)", lineNo, kind, rawKey, prevLine)
			continue
		}
		seen[rawKey] = lineNo
		hashes[rawKey] = hash
		if base, ok := strings.CutSuffix(ver, "/go.mod"); ok {
			sum.goModH1[mod+" "+base] = hash
			continue
		}
		key := mod + " " + ver
		if _, dup := sum.pairs[key]; dup {
			t.Errorf("go.sum:%d duplicate entry %q", lineNo, key)
		}
		sum.pairs[key] = mod
		sum.h1[key] = hash
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go.sum: %v", err)
	}
	if len(sum.pairs) == 0 {
		t.Fatalf("go.sum parsing found no module entries")
	}
	return sum
}

type docModulePin struct {
	module   string
	version  string
	checksum string
}

func looksLikeModulePath(s string) bool {
	if s == "" || !strings.Contains(s, ".") || !strings.Contains(s, "/") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '~', r == '-', r == '/':
		default:
			return false
		}
	}
	return true
}

func cleanDocCell(s string) string {
	return strings.Trim(strings.TrimSpace(s), "`")
}

// parseMarkdownModuleEntries extracts `module version` pairs from markdown
// table rows and bullet items. Code fences and prose are ignored.
func parseMarkdownModuleEntries(lines []string) []docModulePin {
	var pins []docModulePin
	inFence := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" {
			continue
		}
		add := func(mod, ver, checksum string) {
			if !looksLikeModulePath(mod) || !sbomVersionRe.MatchString(ver) {
				return
			}
			pins = append(pins, docModulePin{module: mod, version: ver, checksum: checksum})
		}
		switch {
		case strings.HasPrefix(trimmed, "|"):
			if strings.HasPrefix(trimmed, "|---") || strings.HasPrefix(trimmed, "| ---") {
				continue
			}
			cells := strings.Split(strings.Trim(trimmed, "|"), "|")
			if len(cells) < 2 {
				continue
			}
			checksum := ""
			if len(cells) >= 3 {
				checksum = cleanDocCell(cells[2])
			}
			add(cleanDocCell(cells[0]), cleanDocCell(cells[1]), checksum)
		case strings.HasPrefix(trimmed, "- "):
			content := strings.ReplaceAll(strings.TrimPrefix(trimmed, "- "), "`", "")
			fields := strings.Fields(content)
			if len(fields) < 2 {
				continue
			}
			add(fields[0], fields[1], "")
		}
	}
	return pins
}

func indexModulePins(t driftSink, label string, pins []docModulePin) map[string]docModulePin {
	t.Helper()
	out := make(map[string]docModulePin, len(pins))
	for _, p := range pins {
		if prev, ok := out[p.module]; ok {
			t.Errorf("docs/SBOM.md %s section lists module %s more than once (%s and %s)", label, p.module, prev.version, p.version)
			continue
		}
		out[p.module] = p
	}
	return out
}

func parseSBOMDocForDriftTest(t driftSink, doc string) (map[string]docModulePin, map[string]docModulePin, map[string]docModulePin) {
	t.Helper()
	type section struct {
		heading string
		lines   []string
	}
	var sections []section
	for _, line := range strings.Split(strings.ReplaceAll(doc, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "## ") {
			sections = append(sections, section{heading: strings.TrimSpace(strings.TrimPrefix(line, "## "))})
			continue
		}
		if len(sections) == 0 {
			continue
		}
		sections[len(sections)-1].lines = append(sections[len(sections)-1].lines, line)
	}
	var directPins, indirectPins, graphPins []docModulePin
	directFound, indirectFound, graphFound := 0, 0, 0
	for _, sec := range sections {
		h := strings.ToLower(sec.heading)
		pins := parseMarkdownModuleEntries(sec.lines)
		switch {
		// Check indirect/transitive before direct: "indirect" contains "direct".
		case strings.Contains(h, "indirect") || strings.Contains(h, "transitive"):
			indirectFound++
			indirectPins = append(indirectPins, pins...)
		case strings.Contains(h, "direct"):
			directFound++
			directPins = append(directPins, pins...)
		case strings.Contains(h, "go.sum") && (strings.Contains(h, "not selected") || strings.Contains(h, "additional")):
			graphFound++
			graphPins = append(graphPins, pins...)
		}
	}
	if directFound != 1 {
		t.Errorf("docs/SBOM.md: expected exactly 1 direct dependency section, found %d", directFound)
	}
	if indirectFound != 1 {
		t.Errorf("docs/SBOM.md: expected exactly 1 indirect dependency section, found %d", indirectFound)
	}
	if graphFound != 1 {
		t.Errorf("docs/SBOM.md: expected exactly 1 go.sum-only module-graph section, found %d", graphFound)
	}
	return indexModulePins(t, "direct", directPins),
		indexModulePins(t, "indirect", indirectPins),
		indexModulePins(t, "go.sum-only module-graph", graphPins)
}

func compareModulePins(t driftSink, label string, want map[string]string, got map[string]docModulePin, requireChecksum bool, sum goSumPins) {
	t.Helper()
	for mod, wantVer := range want {
		pin, ok := got[mod]
		if !ok {
			t.Errorf("docs/SBOM.md %s section is missing module %q (go.mod pins %s)", label, mod, wantVer)
			continue
		}
		if pin.version != wantVer {
			t.Errorf("docs/SBOM.md %s section pins %s %s, but go.mod pins %s", label, mod, pin.version, wantVer)
		}
		if requireChecksum {
			key := mod + " " + wantVer
			wantH1, ok := sum.h1[key]
			if !ok {
				t.Errorf("go.sum has no h1 checksum for %s", key)
			} else if pin.checksum == "" {
				t.Errorf("docs/SBOM.md %s section does not record the go.sum h1 checksum for %s", label, key)
			} else if pin.checksum != wantH1 {
				t.Errorf("docs/SBOM.md %s checksum for %s = %s, want go.sum %s", label, mod, pin.checksum, wantH1)
			}
		}
	}
	for mod, pin := range got {
		if _, ok := want[mod]; !ok {
			t.Errorf("docs/SBOM.md %s section lists unexpected/stale module %s %s not in go.mod %s set", label, mod, pin.version, label)
		}
	}
}

func checkNoStaleModuleVersions(t driftSink, label, doc string, allowed map[string]bool) {
	t.Helper()
	for _, m := range sbomModVersionRe.FindAllStringSubmatch(doc, -1) {
		key := m[1] + " " + m[2]
		if !allowed[key] {
			t.Errorf("%s references module version %q that is not pinned in go.mod or recorded in go.sum", label, key)
		}
	}
}

// checkToolchainMentions scans ALL toolchain/version mentions in a document.
// Any mention that disagrees with go.mod fails (stale prose, stale duplicate
// table rows, stale go1.X.Y tokens). Lowercase `go X.Y.Z` is reserved for the
// language minimum (`go` directive) and must equal go.mod's `go` version.
func checkToolchainMentions(t driftSink, label, doc, goVersion, toolchainVersion string, minTableRows, maxTableRows int) {
	t.Helper()
	for _, m := range sbomUppercaseGoRe.FindAllStringSubmatch(doc, -1) {
		if m[1] != toolchainVersion {
			t.Errorf("%s mentions Go toolchain version %q, want go.mod toolchain %s", label, m[1], toolchainVersion)
		}
	}
	rows := sbomGoTableRowRe.FindAllStringSubmatch(doc, -1)
	if len(rows) < minTableRows || len(rows) > maxTableRows {
		t.Errorf("%s has %d '| Go | <version> |' toolchain table row(s), want between %d and %d", label, len(rows), minTableRows, maxTableRows)
	}
	for _, m := range rows {
		if m[1] != toolchainVersion {
			t.Errorf("%s toolchain table row '| Go | %s |' does not match go.mod toolchain %s", label, m[1], toolchainVersion)
		}
	}
	for _, m := range sbomGo1Re.FindAllStringSubmatch(doc, -1) {
		if m[1] != toolchainVersion {
			t.Errorf("%s mentions toolchain token go%s, want go.mod toolchain %s", label, m[1], toolchainVersion)
		}
	}
	for _, m := range sbomLowercaseGoRe.FindAllStringSubmatch(doc, -1) {
		if m[1] != goVersion {
			t.Errorf("%s mentions lowercase language minimum 'go %s', want go.mod go directive %s", label, m[1], goVersion)
		}
	}
}

func runSBOMAndREADMEDriftChecks(t driftSink, root string) {
	t.Helper()

	goModData, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	pins := parseGoModForDriftTest(t, goModData)
	if pins.module != "1api.local/core" {
		t.Errorf("go.mod module = %q, want 1api.local/core", pins.module)
	}
	if !strings.HasPrefix(pins.toolchain, "go") {
		t.Fatalf("go.mod toolchain %q does not have go prefix", pins.toolchain)
	}
	toolchainVersion := strings.TrimPrefix(pins.toolchain, "go")

	goSumData, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatalf("read go.sum: %v", err)
	}
	sum := parseGoSumForDriftTest(t, goSumData)

	// F-06: every module selected in go.mod (direct and indirect) must have an
	// h1 module checksum in go.sum.
	for mod, ver := range pins.direct {
		key := mod + " " + ver
		if _, ok := sum.h1[key]; !ok {
			t.Errorf("go.sum has no h1 checksum for go.mod-selected module %s", key)
		}
	}
	for mod, ver := range pins.indirect {
		key := mod + " " + ver
		if _, ok := sum.h1[key]; !ok {
			t.Errorf("go.sum has no h1 checksum for go.mod-selected indirect module %s", key)
		}
	}

	sbomBytes, err := os.ReadFile(filepath.Join(root, "docs", "SBOM.md"))
	if err != nil {
		t.Fatalf("read docs/SBOM.md: %v", err)
	}
	sbom := string(sbomBytes)

	// Toolchain: derive both values from go.mod so any toolchain/go directive
	// bump fails until SBOM and README are updated.
	for _, want := range []string{
		"go " + pins.goVersion,
		"toolchain " + pins.toolchain,
		"Go " + toolchainVersion,
		"| Go | " + toolchainVersion + " |",
	} {
		if !strings.Contains(sbom, want) {
			t.Errorf("docs/SBOM.md missing %q derived from go.mod (go %s, toolchain %s)", want, pins.goVersion, pins.toolchain)
		}
	}
	decls := sbomToolchainRe.FindAllStringSubmatch(sbom, -1)
	if len(decls) == 0 {
		t.Errorf("docs/SBOM.md missing 'Toolchain: Go <version>' declaration")
	}
	for _, m := range decls {
		if m[1] != toolchainVersion {
			t.Errorf("docs/SBOM.md 'Toolchain: Go %s' does not match go.mod toolchain %s", m[1], pins.toolchain)
		}
	}
	checkToolchainMentions(t, "docs/SBOM.md", sbom, pins.goVersion, toolchainVersion, 1, 1)

	readmeBytes, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)
	for _, want := range []string{
		"go " + pins.goVersion,
		"toolchain " + pins.toolchain,
		"Go " + toolchainVersion,
		"docs/SBOM.md",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q derived from go.mod (go %s, toolchain %s)", want, pins.goVersion, pins.toolchain)
		}
	}
	checkToolchainMentions(t, "README.md", readme, pins.goVersion, toolchainVersion, 0, 1)
	lowerReadme := strings.ToLower(readme)
	if !strings.Contains(lowerReadme, "indirect") {
		t.Errorf("README.md does not explain that indirect dependencies are pinned/recorded")
	}
	for _, stale := range []string{
		"no other external module dependencies are used",
		"no external module dependencies are used",
		"module dependencies are limited to",
	} {
		if strings.Contains(lowerReadme, stale) {
			t.Errorf("README.md still contains stale dependency claim %q", stale)
		}
	}
	for mod, ver := range pins.direct {
		want := mod + " " + ver
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing direct dependency %q from go.mod", want)
		}
	}

	sbomDirect, sbomIndirect, sbomGraph := parseSBOMDocForDriftTest(t, sbom)
	compareModulePins(t, "direct", pins.direct, sbomDirect, true, sum)
	compareModulePins(t, "indirect", pins.indirect, sbomIndirect, false, sum)

	// Every go.sum module not selected in go.mod must be listed in the
	// go.sum-only module-graph section, with no stale entries.
	wantGraph := map[string]string{}
	for key, mod := range sum.pairs {
		if _, ok := pins.direct[mod]; ok {
			continue
		}
		if _, ok := pins.indirect[mod]; ok {
			continue
		}
		fields := strings.SplitN(key, " ", 2)
		wantGraph[fields[0]] = fields[1]
	}
	compareModulePins(t, "go.sum-only module-graph", wantGraph, sbomGraph, false, sum)

	// Direct pins and the driver-required libc pin must be recorded with the
	// exact go.sum h1 checksum.
	for mod, ver := range pins.direct {
		key := mod + " " + ver
		wantLine := key + " " + sum.h1[key]
		if !strings.Contains(sbom, wantLine) {
			t.Errorf("docs/SBOM.md missing exact go.sum checksum record %q", wantLine)
		}
	}
	libcVer, ok := pins.indirect["modernc.org/libc"]
	if !ok {
		t.Errorf("go.mod does not pin modernc.org/libc as indirect; store pins assume it")
	} else {
		key := "modernc.org/libc " + libcVer
		wantLine := key + " " + sum.h1[key]
		if !strings.Contains(sbom, wantLine) {
			t.Errorf("docs/SBOM.md missing exact go.sum checksum record %q for required driver libc pin", wantLine)
		}
	}

	// Store version constants must also stay aligned with go.mod.
	if got := pins.direct["modernc.org/sqlite"]; got != PinnedModerncSQLiteVersion {
		t.Errorf("go.mod pins modernc.org/sqlite %s, but PinnedModerncSQLiteVersion = %s", got, PinnedModerncSQLiteVersion)
	}
	if got := pins.indirect["modernc.org/libc"]; got != PinnedModerncLibcVersion {
		t.Errorf("go.mod pins modernc.org/libc %s, but PinnedModerncLibcVersion = %s", got, PinnedModerncLibcVersion)
	}

	// No document may reference a module version not pinned in go.mod or
	// recorded in go.sum (catches stale versions in prose or notes).
	allowed := map[string]bool{}
	for mod, ver := range pins.direct {
		allowed[mod+" "+ver] = true
	}
	for mod, ver := range pins.indirect {
		allowed[mod+" "+ver] = true
	}
	for key := range sum.pairs {
		allowed[key] = true
	}
	checkNoStaleModuleVersions(t, "docs/SBOM.md", sbom, allowed)
	checkNoStaleModuleVersions(t, "README.md", readme, allowed)
}

func TestSBOMAndREADMEDriftAgainstGoModAndGoSum(t *testing.T) {
	t.Helper()
	root := storeModuleRoot(t)
	for _, msg := range checkSBOMAndREADMEDrift(root) {
		t.Error(msg)
	}
}

// (F-06): negative evidence for each closed loophole. Each case copies
// the real module docs/go.mod/go.sum into a temporary directory, introduces one
// drift/misconfiguration that the old test silently accepted, and asserts the
// hardened checker fails with a matching message. The baseline copy must pass.
func TestSBOMDriftHardeningNegativeCases(t *testing.T) {
	root := storeModuleRoot(t)

	copyTree := func(t *testing.T) string {
		t.Helper()
		dst := t.TempDir()
		for _, rel := range []string{"go.mod", "go.sum", filepath.Join("docs", "SBOM.md"), "README.md"} {
			data, err := os.ReadFile(filepath.Join(root, rel))
			if err != nil {
				t.Fatalf("read baseline %s: %v", rel, err)
			}
			target := filepath.Join(dst, rel)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatalf("mkdir for %s: %v", rel, err)
			}
			if err := os.WriteFile(target, data, 0o644); err != nil {
				t.Fatalf("write baseline %s: %v", rel, err)
			}
		}
		return dst
	}
	appendFile := func(t *testing.T, path, text string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if err := os.WriteFile(path, append(data, []byte(text)...), 0o644); err != nil {
			t.Fatalf("append %s: %v", path, err)
		}
	}
	replaceInFile := func(t *testing.T, path, old, new string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(data), old) {
			t.Fatalf("baseline file %s does not contain %q needed for mutation", path, old)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	removeLinePrefix := func(t *testing.T, path, prefix string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		lines := strings.Split(string(data), "\n")
		var out []string
		removed := false
		for _, line := range lines {
			if strings.HasPrefix(line, prefix) {
				removed = true
				continue
			}
			out = append(out, line)
		}
		if !removed {
			t.Fatalf("baseline file %s has no line starting with %q", path, prefix)
		}
		if err := os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	baseline := copyTree(t)
	if errs := checkSBOMAndREADMEDrift(baseline); len(errs) != 0 {
		t.Fatalf("baseline copy unexpectedly fails drift checks: %v", errs)
	}

	cases := []struct {
		name string
		want string
		// mutate applies the loophole to a fresh copy and returns the copy root.
		mutate func(t *testing.T, dir string)
	}{
		{
			name: "go_mod_replace_directive_rejected",
			want: "unsupported \"replace\" directive",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "go.mod"), "\nreplace golang.org/x/crypto => example.com/fake/crypto v0.0.1\n")
			},
		},
		{
			name: "go_mod_exclude_directive_rejected",
			want: "unsupported \"exclude\" directive",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "go.mod"), "\nexclude modernc.org/sqlite v1.64.0\n")
			},
		},
		{
			name: "go_mod_retract_directive_rejected",
			want: "unsupported \"retract\" directive",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "go.mod"), "\nretract v0.0.0\n")
			},
		},
		{
			name: "indirect_module_missing_go_sum_h1",
			want: "go.sum has no h1 checksum for go.mod-selected indirect module github.com/dustin/go-humanize v1.1.0",
			mutate: func(t *testing.T, dir string) {
				removeLinePrefix(t, filepath.Join(dir, "go.sum"), "github.com/dustin/go-humanize v1.1.0 h1:")
			},
		},
		{
			name: "duplicate_go_sum_go_mod_line_rejected",
			want: "duplicate checksum line for \"github.com/dustin/go-humanize v1.1.0/go.mod\"",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "go.sum"), "\ngithub.com/dustin/go-humanize v1.1.0/go.mod h1:hc1CvRkJMsgxqjmjMQF3QNRAZBwY8AXBAzKYoSX9sFI=\n")
			},
		},
		{
			name: "conflicting_duplicate_go_sum_line_rejected",
			want: "conflicting duplicate checksum line for \"github.com/dustin/go-humanize v1.1.0/go.mod\"",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "go.sum"), "\ngithub.com/dustin/go-humanize v1.1.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
			},
		},
		{
			name: "stale_duplicate_toolchain_row_in_sbom",
			want: "docs/SBOM.md toolchain table row '| Go | 1.27.1 |' does not match go.mod toolchain 1.27.5",
			mutate: func(t *testing.T, dir string) {
				replaceInFile(t, filepath.Join(dir, "docs", "SBOM.md"),
					"| Go | 1.27.5 |",
					"| Go | 1.27.5 |\n| Go | 1.27.1 |")
			},
		},
		{
			name: "extra_correct_toolchain_row_in_sbom_rejected",
			want: "docs/SBOM.md has 2 '| Go | <version> |' toolchain table row(s), want between 1 and 1",
			mutate: func(t *testing.T, dir string) {
				replaceInFile(t, filepath.Join(dir, "docs", "SBOM.md"),
					"| Go | 1.27.5 |",
					"| Go | 1.27.5 |\n| Go | 1.27.5 |")
			},
		},
		{
			name: "stale_toolchain_declaration_in_sbom",
			want: "docs/SBOM.md 'Toolchain: Go 1.27.4' does not match go.mod toolchain go1.27.5",
			mutate: func(t *testing.T, dir string) {
				replaceInFile(t, filepath.Join(dir, "docs", "SBOM.md"),
					"Toolchain: Go 1.27.5",
					"Toolchain: Go 1.27.4")
			},
		},
		{
			name: "stale_go_version_prose_in_readme",
			want: "README.md mentions Go toolchain version \"1.27.4\", want go.mod toolchain 1.27.5",
			mutate: func(t *testing.T, dir string) {
				replaceInFile(t, filepath.Join(dir, "README.md"),
					"A stable Go 1.27.5 or newer is required",
					"A stable Go 1.27.4 or newer is required")
			},
		},
		{
			name: "stale_go1_token_in_readme",
			want: "README.md mentions toolchain token go1.27.4, want go.mod toolchain 1.27.5",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "README.md"), "\nStale note: built with go1.27.4.\n")
			},
		},
		{
			name: "stale_lowercase_language_minimum_in_readme",
			want: "README.md mentions lowercase language minimum 'go 1.27.4', want go.mod go directive 1.27.1",
			mutate: func(t *testing.T, dir string) {
				appendFile(t, filepath.Join(dir, "README.md"), "\nStale note: language minimum go 1.27.4.\n")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := copyTree(t)
			tc.mutate(t, dir)
			errs := checkSBOMAndREADMEDrift(dir)
			if len(errs) == 0 {
				t.Fatalf("mutated copy passed drift checks; expected failure containing %q", tc.want)
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tc.want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("drift checks failed without expected message %q; got:\n%s", tc.want, strings.Join(errs, "\n"))
			}
		})
	}
}
