package onekey

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testExe = `C:\Tools & more\1key.exe`

func mcpKind(t *testing.T, id string) agentKind {
	t.Helper()
	for _, k := range agentKinds("windows") {
		if k.id == id {
			return k
		}
	}
	t.Fatal(id)
	return agentKind{}
}

// Everything that is not 1Key's stays byte for byte, and connecting and
// disconnecting brings back the file from before.
func TestConnectKeepsTheRest(t *testing.T) {
	k := mcpKind(t, "cursor")
	for name, in := range map[string]string{
		"empty object":    `{}`,
		"other settings":  "{\n  \"theme\": \"dark\",\n  \"n\": 12345678901234567890,\n  \"esc\": \"\\u00e9 \\/ <&>\"\n}\n",
		"no servers":      "{\n  \"mcpServers\": {}\n}",
		"another server":  "{\n\t\"mcpServers\": {\n\t\t\"other\": {\"command\": \"x\", \"args\": [\"}\", \"\\\"1key\\\"\"]}\n\t},\n\t\"z\": [1, 2]\n}\n",
		"servers on top":  `{"a":{"mcpServers":{"1key":{"command":"not this"}}},"mcpServers":{"b":{}},"c":1.0e5}`,
		"windows endings": "{\r\n  \"mcpServers\": {\r\n    \"b\": {}\r\n  }\r\n}\r\n",
	} {
		on, err := jsonPut([]byte(in), k, testExe, true)
		if err != nil || !json.Valid(on) {
			t.Errorf("%s: %v\n%s", name, err, on)
			continue
		}
		if jsonState(on, k, testExe) != "on" || jsonState([]byte(in), k, testExe) != "off" || jsonState(on, k, "other.exe") != "moved" {
			t.Errorf("%s: state %s\n%s", name, jsonState(on, k, testExe), on)
		}
		// Taking the added text out leaves the original.
		var before, after map[string]any
		_ = json.Unmarshal([]byte(in), &before)
		_ = json.Unmarshal(on, &after)
		servers := after["mcpServers"].(map[string]any)
		delete(servers, "1key")
		if before["mcpServers"] == nil {
			before["mcpServers"] = map[string]any{}
		}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: changed something else\n%s", name, on)
		}
		if again, err := jsonPut(on, k, testExe, true); err != nil || string(again) != string(on) {
			t.Errorf("%s: connecting twice changed it\n%s", name, again)
		}
		off, err := jsonPut(on, k, testExe, false)
		if err != nil || jsonState(off, k, testExe) != "off" {
			t.Errorf("%s: %v\n%s", name, err, off)
		}
		if strings.Contains(in, `"mcpServers"`) && string(off) != in {
			t.Errorf("%s: not as before:\n%s\nbut\n%s", name, in, off)
		}
	}
	// 1Key first, last and in the middle.
	for in, want := range map[string]string{
		`{"mcpServers":{"1key":{"command":"old"}, "b":1}}`:         `{"mcpServers":{"b":1}}`,
		`{"mcpServers":{"a":1, "1key":{"command":"old"}, "b":1}}`:  `{"mcpServers":{"a":1, "b":1}}`,
		`{"mcpServers":{"a":1, "1key":{"command":"old"}}, "z":""}`: `{"mcpServers":{"a":1}, "z":""}`,
		`{"mcpServers":{"1key":[]}}`:                               `{"mcpServers":{}}`,
	} {
		if off, err := jsonPut([]byte(in), k, testExe, false); err != nil || string(off) != want {
			t.Errorf("%s -> %s %v", in, off, err)
		}
		on, err := jsonPut([]byte(in), k, testExe, true)
		if err != nil || jsonState(on, k, testExe) != "on" || strings.Count(string(on), `"1key"`) != 1 {
			t.Errorf("repair %s -> %s %v", in, on, err)
		}
	}
}

func TestConnectRefusesWhatItCannotRead(t *testing.T) {
	k := mcpKind(t, "vscode")
	for _, in := range []string{
		"{ // a comment\n}", `{"servers": {},}`, `{"servers": []}`, `{"servers": "x"}`, `[]`, `"x"`, `{`, "\ufeff{}", `{} {}`,
		`{"servers":{},"servers":{}}`, `{"servers":{"1key":{},"1key":{}}}`, `{"servers":null}`,
	} {
		for _, on := range []bool{true, false} {
			if out, err := jsonPut([]byte(in), k, testExe, on); err == nil {
				t.Errorf("%q became %q", in, out)
			}
		}
		if st := jsonState([]byte(in), k, testExe); st != "manual" {
			t.Errorf("%q: %s", in, st)
		}
	}
	for _, in := range []string{
		"x = \"\"\"\n[mcp_servers.1key]\n\"\"\"\n", "mcp_servers = { a = 1 }\n", "mcp_servers.1key.command = 'x'\n", "[mcp_servers]\n1key = { command = 'x' }\n",
		"[mcp_servers.1key]\n[mcp_servers.1key]\n", "[mcp_servers.1key]\ncommand='x'\n[mcp_servers.1key.env]\nA='b'\n",
	} {
		if out, err := tomlPut([]byte(in), testExe, true); err == nil {
			t.Errorf("%q became %q", in, out)
		}
		if st := tomlState([]byte(in), testExe); st != "manual" {
			t.Errorf("%q: %s", in, st)
		}
	}
}

func TestConnectCodex(t *testing.T) {
	for _, in := range []string{"", "model = \"x\"\n", "model = \"x\"", "[mcp_servers.other]\ncommand = \"y\"\nargs = [\n  \"a\",\n]\n\n[profiles.a]\nb = 1\n"} {
		on, err := tomlPut([]byte(in), testExe, true)
		if err != nil || tomlState(on, testExe) != "on" || tomlState([]byte(in), testExe) != "off" || tomlState(on, "x") != "moved" || !strings.HasPrefix(string(on), in) {
			t.Errorf("%q -> %q %v", in, on, err)
		}
		if again, _ := tomlPut(on, testExe, true); string(again) != string(on) {
			t.Errorf("twice: %q", again)
		}
		if off, err := tomlPut(on, testExe, false); err != nil || strings.TrimSpace(string(off)) != strings.TrimSpace(in) {
			t.Errorf("%q -> off %q %v", in, off, err)
		}
	}
	in := "a = 1\n\n[mcp_servers.\"1key\"] # mine\r\ncommand = 'old'\r\nargs = ['mcp']\n\n[z]\nb = 2\n"
	if tomlState([]byte(in), "old") != "on" {
		t.Error("does not read its entry written another way")
	}
	on, err := tomlPut([]byte(in), testExe, true)
	if err != nil || tomlState(on, testExe) != "on" || !strings.HasPrefix(string(on), "a = 1\n\n[") || !strings.HasSuffix(string(on), "\n\n[z]\nb = 2\n") {
		t.Errorf("%q %v", on, err)
	}
}

func TestConnectAgentFiles(t *testing.T) {
	home := t.TempDir()
	state := func(id string) CodingAgent {
		for _, a := range CodingAgents(home, testExe) {
			if a.ID == id {
				return a
			}
		}
		t.Fatal(id)
		return CodingAgent{}
	}
	for _, a := range CodingAgents(home, testExe) {
		if a.Found || a.State != "off" || !strings.HasPrefix(a.File, home) || a.Paste == "" {
			t.Errorf("%+v", a)
		}
		if err := ConnectAgent(home, testExe, a.ID, false); err != nil {
			t.Errorf("%s: %v", a.ID, err)
		}
	}
	if kids, _ := os.ReadDir(home); len(kids) != 0 {
		t.Fatal("looking or disconnecting made files")
	}
	for _, a := range CodingAgents(home, testExe) {
		if err := ConnectAgent(home, testExe, a.ID, true); err != nil || state(a.ID).State != "on" {
			t.Errorf("%s: %v %+v", a.ID, err, state(a.ID))
		}
	}
	// A comment file next to it would win over ours.
	if err := os.WriteFile(state("opencode").File+"c", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ConnectAgent(home, testExe, "opencode", true) == nil || state("opencode").State != "manual" {
		t.Error("opencode.jsonc ignored")
	}
	broken := state("claude").File
	if err := os.WriteFile(broken, []byte(`{"a":1,}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ConnectAgent(home, testExe, "claude", true) == nil {
		t.Error("changed a file it cannot read")
	}
	if b, _ := os.ReadFile(broken); string(b) != `{"a":1,}` {
		t.Errorf("%s", b)
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".1key-*")); len(left) > 0 {
		t.Error(left)
	}
	if ConnectAgent(home, testExe, "../x", true) == nil {
		t.Error("unknown agent accepted")
	}
}

// The file an agent starts was moved or replaced by a newer version: starting
// 1Key once mends the entry, and only the path in it. Everything else stays.
func TestRepairAgentsWhoseFileIsGone(t *testing.T) {
	home, bin := t.TempDir(), t.TempDir()
	gone, here, exe := filepath.Join(bin, "old & gone.exe"), filepath.Join(bin, "here.exe"), filepath.Join(bin, "new.exe")
	if err := os.WriteFile(here, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RepairAgents(home, exe, exe); err != nil {
		t.Fatal(err)
	}
	if kids, _ := os.ReadDir(home); len(kids) != 0 {
		t.Fatal("repairing made files")
	}
	agents := CodingAgents(home, exe)
	each := func(from string) {
		for _, a := range agents {
			_ = os.Remove(a.File)
			if err := ConnectAgent(home, from, a.ID, true); err != nil {
				t.Fatal(a.ID, err)
			}
		}
	}
	each(gone)
	if err := RepairAgents(home, exe, exe); err != nil {
		t.Fatal(err)
	}
	for _, a := range CodingAgents(home, exe) {
		if a.State != "on" {
			t.Errorf("%s: %s", a.ID, a.State)
		}
	}
	each(here)
	if err := RepairAgents(home, exe, exe); err != nil {
		t.Fatal(err)
	}
	for _, a := range CodingAgents(home, exe) {
		if a.State != "moved" {
			t.Errorf("%s: took over a 1Key that still works (%s)", a.ID, a.State)
		}
	}

	// The file that is running now, before it had a copy for the agents.
	if err := RepairAgents(home, exe, here); err != nil {
		t.Fatal(err)
	}
	for _, a := range CodingAgents(home, exe) {
		if a.State != "on" {
			t.Errorf("%s: still depends on the downloaded file (%s)", a.ID, a.State)
		}
	}

	k, old, now := mcpKind(t, "claude"), string(plainJSON(gone)), string(plainJSON(exe))
	in := `{"x": ` + old + `, "mcpServers": {"b": {"command": ` + old + `}, "1key": {"args": ["mcp"], "timeout": 9, "command": ` + old + `}}}`
	at := strings.LastIndex(in, old)
	if got := string(repoint([]byte(in), k, exe, exe)); got != in[:at]+now+in[at+len(old):] {
		t.Errorf("more than the path changed: %s", got)
	}
	for name, entry := range map[string]string{
		"turned off":       `{"command": ` + old + `, "args": ["mcp"], "enabled": false}`,
		"another use":      `{"command": ` + old + `, "args": ["mcp", "--x"]}`,
		"no full path":     `{"command": "1key", "args": ["mcp"]}`,
		"another computer": `{"command": "\\\\192.0.2.1\\x\\1key.exe", "args": ["mcp"]}`,
		"path twice":       `{"command": ` + old + `, "args": ["mcp"], "note": ` + old + `}`,
		"not an entry":     `7`,
	} {
		in := `{"mcpServers": {"1key": ` + entry + `}}`
		if got := string(repoint([]byte(in), k, exe, exe)); got != in {
			t.Errorf("%s: changed to %s", name, got)
		}
	}
}

// Agents that start a downloaded 1Key are moved to the copy that stays: also
// one from another download, and those Claude Code keeps for a single project.
func TestRepairAgentsOfAnotherDownload(t *testing.T) {
	bin := t.TempDir()
	other, exe, gone, foreign := filepath.Join(bin, "1key-v0.0.1.exe"), filepath.Join(bin, "kept.exe"), filepath.Join(bin, "gone.exe"), filepath.Join(bin, "foreign.exe")
	if out, err := exec.Command("go", "build", "-o", other, "1api.local/core/cmd/1key").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := os.WriteFile(foreign, []byte("my own script"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := mcpKind(t, "claude")
	entry := func(p string) string {
		return `{"type": "stdio", "command": ` + string(plainJSON(p)) + `, "args": ["mcp"], "env": {}}`
	}
	file := func(a, b, c, d string) string {
		return `{"numStartups": 3, "projects": {"C:/a": {"allowedTools": [], "mcpServers": {"x": {"command": "x"}, "1key": ` + entry(a) + `}}, "C:/b": {"mcpServers": {}}, "C:/c": 7,` +
			` "C:/d": {"mcpServers": {"1key": ` + entry(b) + `}}, "C:/e": {"mcpServers": {"1key": ` + entry(c) + `}}}, "mcpServers": {"1key": ` + entry(d) + `}, "last": true}`
	}
	if got, want := string(repoint([]byte(file(other, gone, foreign, other)), k, exe, exe)), file(exe, exe, foreign, exe); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if in := file(exe, exe, foreign, exe); string(repoint([]byte(in), k, exe, exe)) != in {
		t.Error("changed settings that were right")
	}
	// Other agents have no such entries: what looks like one is not theirs.
	in := `{"projects": {"C:/a": {"mcpServers": {"1key": ` + entry(gone) + `}}}}`
	if got := string(repoint([]byte(in), mcpKind(t, "cursor"), exe, exe)); got != in {
		t.Errorf("changed %s", got)
	}
}
