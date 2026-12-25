// The tests look at the open connections of the running program again and again.
// One that opens and closes between two looks can be missed; the search of the
// code is there for that. TestSocketCaptureDetectsUnexpectedEgress proves that a
// real connection is noticed.
package egress

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// socketEntry is one TCP or UDP socket row owned by a process.
type socketEntry struct {
	Proto  string
	Local  string
	Remote string
	State  string
	PID    int
}

// lockedBuffer is a concurrency-safe output capture buffer for the child
// process stdout/stderr.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found at module root %s: %v", root, err)
	}
	return root
}

// isLoopbackHost reports whether host is a literal loopback address or
// "localhost". An empty host or wildcard is not loopback.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// splitAddrHostPort splits an OS-reported address such as "127.0.0.1:8080",
// "[::1]:8080" or "0.0.0.0:0" into host and numeric port.
func splitAddrHostPort(addr string) (host, port string, ok bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", false
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", "", false
	}
	return host, port, true
}

// isAllowedListener reports whether a socket row is an expected
// loopback TCP listener. 1Key itself binds no UDP
// sockets. A TCP listener has a zero remote port and a loopback local host.
func isAllowedListener(e socketEntry) bool {
	if !strings.EqualFold(e.Proto, "TCP") {
		return false
	}
	localHost, _, ok := splitAddrHostPort(e.Local)
	if !ok || !isLoopbackHost(localHost) {
		return false
	}
	_, remotePort, ok := splitAddrHostPort(e.Remote)
	if !ok {
		return false
	}
	return remotePort == "0"
}

// classifySockets partitions socket rows into expected loopback TCP listeners
// and unexpected sockets. Any UDP socket, any TCP connection (non-zero remote
// port), any wildcard/non-loopback listener and any unparseable address is a
// violation: it is evidence of egress or an unlisted socket.
func classifySockets(entries []socketEntry) (allowed []socketEntry, violations []socketEntry) {
	for _, e := range entries {
		if isAllowedListener(e) {
			allowed = append(allowed, e)
			continue
		}
		violations = append(violations, e)
	}
	return allowed, violations
}

// parseMarkdownTableAfterHeading extracts the first markdown table that follows
// the exact heading, skipping the header and separator rows. It returns the
// data rows as trimmed cells.
func parseMarkdownTableAfterHeading(doc, heading string) ([][]string, error) {
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == heading {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return nil, fmt.Errorf("heading %q not found", heading)
	}
	seenHeader := false
	seenTable := false
	var rows [][]string
	for i := start; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "#") {
			break
		}
		if !strings.HasPrefix(line, "|") {
			if seenTable {
				break
			}
			continue
		}
		seenTable = true
		trimmed := strings.Trim(line, "|")
		rawCells := strings.Split(trimmed, "|")
		if len(rawCells) < 2 {
			return nil, fmt.Errorf("malformed table row under %q: %q", heading, line)
		}
		cells := make([]string, len(rawCells))
		for j, c := range rawCells {
			cells[j] = strings.TrimSpace(c)
		}
		isSeparator := true
		for _, c := range cells {
			if strings.Trim(c, "-: ") != "" {
				isSeparator = false
				break
			}
		}
		if isSeparator {
			continue
		}
		if !seenHeader {
			seenHeader = true
			continue
		}
		rows = append(rows, cells)
	}
	if !seenHeader {
		return nil, fmt.Errorf("no table found under heading %q", heading)
	}
	return rows, nil
}

// The list of allowed connections exists, names exactly the two destinations that the
// program itself contacts, and every file that may use the network.
func TestEgressInventoryManifest_PRVR01(t *testing.T) {
	root := moduleRoot(t)
	manifestPath := filepath.Join(root, "docs", "EGRESS_INVENTORY.md")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("egress inventory manifest missing at docs/EGRESS_INVENTORY.md: %v (every connection must be listed)", err)
	}
	doc := string(data)
	if !strings.Contains(strings.ToLower(doc), "no telemetry") {
		t.Error("egress inventory must say that there is no telemetry")
	}

	// Exactly two: the allow-listed provider host of a key, off until the
	// user's own agent calls the proxy, and 1Key's own website for updates, off
	// until the user asks for them.
	currentRows, err := parseMarkdownTableAfterHeading(doc, "## What 1Key connects to")
	if err != nil {
		t.Fatalf("parse current egress table: %v", err)
	}
	if len(currentRows) != 2 || len(currentRows[0]) < 5 || len(currentRows[1]) < 5 {
		t.Fatalf("current egress table must have exactly two 5-cell rows (allow-listed provider host, 1Key's website), got %v", currentRows)
	}
	row := strings.ToLower(strings.Join(currentRows[0], " | "))
	for _, want := range []string{"allow-listed provider host", "443", "tls", "never any other key", "telemetry", "redirects are never followed"} {
		if !strings.Contains(row, want) {
			t.Errorf("current egress row must state %q: %q", want, row)
		}
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.Trim(currentRows[0][3], "*"))), "off") {
		t.Errorf("current egress default must start with Off: %q", currentRows[0][3])
	}
	row = strings.ToLower(strings.Join(currentRows[1], " | "))
	for _, want := range []string{"1key-app.vercel.app", "443", "tls", "nothing you saved", "not its version", "signature", "redirects are never followed"} {
		if !strings.Contains(row, want) {
			t.Errorf("the row for updates must state %q: %q", want, row)
		}
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.Trim(currentRows[1][3], "*"))), "off") {
		t.Errorf("updates must start with Off: %q", currentRows[1][3])
	}
	for file := range allowedOutboundFiles {
		if !strings.Contains(doc, file) {
			t.Errorf("egress inventory must name the outbound-primitive file %s", file)
		}
	}
}

// forbiddenNetSelectors and forbiddenHTTPSSelectors are Go outbound-network
// primitives banned from production code. Plain listeners and
// http.Server types are allowed; anything that dials, resolves names or acts as
// an HTTP client must not exist until the egress inventory explicitly lists the
// destination and this test is deliberately updated.
var forbiddenNetSelectors = map[string]bool{
	"Dial": true, "DialTimeout": true, "DialContext": true,
	"DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
	"LookupHost": true, "LookupIP": true, "LookupIPAddr": true,
	"LookupAddr": true, "LookupCNAME": true, "LookupMX": true,
	"LookupNS": true, "LookupPort": true, "LookupSRV": true,
	"LookupTXT": true, "Dialer": true, "Resolver": true,
	"ListenPacket": true, "ListenMulticastUDP": true,
}

var forbiddenHTTPSSelectors = map[string]bool{
	"Get": true, "Head": true, "Post": true, "PostForm": true,
	"Client": true, "DefaultClient": true, "DefaultTransport": true,
	"Transport": true, "RoundTripper": true,
}

// forbiddenTLSSelectors dial on their own (crypto/tls.Dial etc.).
var forbiddenTLSSelectors = map[string]bool{"Dial": true, "DialWithDialer": true, "Dialer": true}

// forbiddenNetworkPackages are client-only network packages that may not be
// imported by production code at all.
var forbiddenNetworkPackages = map[string]bool{
	"net/http/httputil": true, "net/smtp": true, "net/rpc": true, "net/rpc/jsonrpc": true, "net/http/cgi": true, "net/http/fcgi": true,
}

// allowedOutboundFiles are the ONLY production files allowed to use outbound
// network primitives (1Key v1). Each must be named in docs/EGRESS_INVENTORY.md
// and must actually contain primitives (so the allowance cannot go stale).
var allowedOutboundFiles = map[string]string{
	"internal/gateway/upstream.go": "upstream provider host (allow-listed per key, TLS, :443 only)",
	"internal/onekey/updatenet.go": "1Key's own website, for updates the user asked for (one fixed host, TLS, :443 only)",
	"internal/onekey/localnet.go":  "loopback control client and doctor self-reachability check (never leaves the machine)",
}

// TestProductionCodeHasNoOutboundNetworkPrimitives is a deterministic static
// complement to the runtime capture test: production Go files must not use Go
// outbound network client primitives while the egress inventory lists no
// destinations.
func TestProductionCodeHasNoOutboundNetworkPrimitives(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	scanned := 0
	var findings []string
	allowedHits := map[string]int{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "docs" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		scanned++

		aliases := make(map[string]string)
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return fmt.Errorf("unquote import in %s: %w", rel, err)
			}
			// Whole packages whose only purpose is network clients.
			if forbiddenNetworkPackages[importPath] || importPath == "golang.org/x/net" || strings.HasPrefix(importPath, "golang.org/x/net/") {
				findings = append(findings, fmt.Sprintf("%s: imports network-client package %s", rel, importPath))
				continue
			}
			if importPath != "net" && importPath != "net/http" && importPath != "crypto/tls" {
				continue
			}
			local := importPath
			if idx := strings.LastIndex(importPath, "/"); idx >= 0 {
				local = importPath[idx+1:]
			}
			if imp.Name != nil {
				local = imp.Name.Name
			}
			switch local {
			case "_":
				continue
			case ".":
				findings = append(findings, fmt.Sprintf("%s: dot-import of %s obscures outbound-network checks", rel, importPath))
				continue
			}
			aliases[local] = importPath
		}
		if len(aliases) == 0 {
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			importPath, ok := aliases[ident.Name]
			if !ok {
				return true
			}
			switch importPath {
			case "net":
				if forbiddenNetSelectors[sel.Sel.Name] && allowedOutboundFiles[rel] != "" {
					allowedHits[rel]++
				} else if forbiddenNetSelectors[sel.Sel.Name] {
					findings = append(findings, fmt.Sprintf("%s:%d: forbidden outbound network primitive %s.%s", rel, fset.Position(sel.Pos()).Line, ident.Name, sel.Sel.Name))
				}
			case "crypto/tls":
				if forbiddenTLSSelectors[sel.Sel.Name] && allowedOutboundFiles[rel] != "" {
					allowedHits[rel]++
				} else if forbiddenTLSSelectors[sel.Sel.Name] {
					findings = append(findings, fmt.Sprintf("%s:%d: forbidden outbound TLS primitive %s.%s", rel, fset.Position(sel.Pos()).Line, ident.Name, sel.Sel.Name))
				}
			case "net/http":
				if forbiddenHTTPSSelectors[sel.Sel.Name] && allowedOutboundFiles[rel] != "" {
					allowedHits[rel]++
				} else if forbiddenHTTPSSelectors[sel.Sel.Name] {
					findings = append(findings, fmt.Sprintf("%s:%d: forbidden outbound HTTP primitive %s.%s", rel, fset.Position(sel.Pos()).Line, ident.Name, sel.Sel.Name))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan production Go files: %v", err)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 production Go files; egress source check would pass vacuously")
	}
	if len(findings) > 0 {
		t.Fatalf("production code uses outbound network primitives outside the inventoried files (INV-11/PRV-01):\n%s", strings.Join(findings, "\n"))
	}
	for file := range allowedOutboundFiles {
		if allowedHits[file] == 0 {
			t.Errorf("allowed outbound file %s has no outbound primitives; remove the stale allowance", file)
		}
	}
	t.Logf("source scan OK: %d production Go files, zero Go outbound network client primitives (INV-11/PRV-01)", scanned)
}

// setEnv replaces any existing key (case-insensitively on Windows) or appends.
func setEnv(env []string, key, value string) []string {
	prefix := strings.ToUpper(key) + "="
	out := env[:0]
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, key+"="+value)
}

// unsetEnv removes any existing key (case-insensitively on Windows).
func unsetEnv(env []string, key string) []string {
	prefix := strings.ToUpper(key) + "="
	out := env[:0]
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), prefix) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// freshInstallEnv builds a clean temporary install environment with fresh
// home/config/data/cache/temp directories and proxy variables removed.
func freshInstallEnv(t *testing.T, root string) []string {
	t.Helper()
	dirs := map[string]string{
		"HOME":            filepath.Join(root, "home"),
		"USERPROFILE":     filepath.Join(root, "home"),
		"APPDATA":         filepath.Join(root, "appdata"),
		"LOCALAPPDATA":    filepath.Join(root, "localappdata"),
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_DATA_HOME":   filepath.Join(root, "data"),
		"XDG_CACHE_HOME":  filepath.Join(root, "cache"),
		"TMP":             filepath.Join(root, "tmp"),
		"TEMP":            filepath.Join(root, "tmp"),
	}
	env := os.Environ()
	for _, key := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
	} {
		env = unsetEnv(env, key)
	}
	for key, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create fresh install dir %s: %v", dir, err)
		}
		env = setEnv(env, key, dir)
	}
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatalf("create fresh install work dir: %v", err)
	}
	return env
}

// TestSocketCaptureDetectsUnexpectedEgress is the negative self-check proving
// the capture classifier flags TCP connections, UDP sockets and non-loopback
// listeners, and that the live OS socket observer sees a real outbound
// connection from a helper process.
func TestSocketCaptureDetectsUnexpectedEgress(t *testing.T) {
	allowed, bad := classifySockets([]socketEntry{
		{Proto: "TCP", Local: "127.0.0.1:8080", Remote: "0.0.0.0:0", State: "LISTENING", PID: 42},
		{Proto: "TCP", Local: "127.0.0.1:50000", Remote: "203.0.113.10:443", State: "ESTABLISHED", PID: 42},
		{Proto: "UDP", Local: "127.0.0.1:5353", Remote: "*:*", State: "UDP", PID: 42},
		{Proto: "TCP", Local: "0.0.0.0:8080", Remote: "0.0.0.0:0", State: "LISTENING", PID: 42},
	})
	if len(allowed) != 1 || allowed[0].Local != "127.0.0.1:8080" {
		t.Errorf("allowed sockets = %+v, want only the loopback TCP listener", allowed)
	}
	if len(bad) != 3 {
		t.Fatalf("violations = %d (%+v), want 3 (outbound TCP, UDP, wildcard listener)", len(bad), bad)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start local canary listener: %v", err)
	}
	defer func() { _ = ln.Close() }()

	helper := exec.Command(os.Args[0], "-test.run=^TestEgressHelperProcess$")
	helper.Env = append(os.Environ(),
		"GO_WANT_EGRESS_HELPER=1",
		"EGRESS_HELPER_ADDR="+ln.Addr().String(),
	)
	helper.Stdout = io.Discard
	helper.Stderr = io.Discard
	if err := helper.Start(); err != nil {
		t.Fatalf("start egress helper process: %v", err)
	}
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_, _ = helper.Process.Wait()
	})

	deadline := time.Now().Add(5 * time.Second)
	var lastEntries []socketEntry
	var detectorErr error
	for time.Now().Before(deadline) {
		entries, err := listProcessSockets(helper.Process.Pid)
		if err != nil {
			detectorErr = err
		} else {
			lastEntries = entries
			if _, bad := classifySockets(entries); len(bad) > 0 {
				t.Logf("negative self-check OK: detector flagged live helper egress socket(s): %+v", bad)
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("detector failed to flag unexpected live egress from helper pid=%d (observerErr=%v, lastSockets=%+v)",
		helper.Process.Pid, detectorErr, lastEntries)
}

// TestEgressHelperProcess is not a real test: it is the child-process helper
// for TestSocketCaptureDetectsUnexpectedEgress. It opens one outbound TCP
// connection and holds it open so the OS socket observer must flag it.
func TestEgressHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_EGRESS_HELPER") != "1" {
		return
	}
	addr := os.Getenv("EGRESS_HELPER_ADDR")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "egress helper dial failed: %v\n", err)
		os.Exit(2)
	}
	_, _ = fmt.Fprintln(conn, "egress-canary")
	time.Sleep(10 * time.Second)
	_ = conn.Close()
	os.Exit(0)
}
