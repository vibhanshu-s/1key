package onekey

// Connecting coding agents: one click adds 1Key to the MCP settings of an
// agent that is installed here, another takes it out. Only 1Key's own entry is
// written; every other byte of the file stays as it was. A file 1Key does not
// fully understand (comments, damage) is left alone and the user gets the text
// to paste instead.

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// CodingAgent is a program that can use 1Key over MCP.
type CodingAgent struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Found bool   `json:"found"` // installed, as far as its settings folder tells
	// State: "on", "off", "moved" (added, but for a 1Key at another place) or
	// "manual" (its settings cannot be changed by 1Key).
	State string `json:"state"`
	File  string `json:"file"`
	Paste string `json:"paste"` // what 1Key writes, for doing it by hand

	section string // of the settings file
}

const connectName = "1key"

type agentKind struct {
	id, name, dir, file, section string
}

// An agent counts as installed when dir exists. All paths are below the user's
// home folder.
func agentKinds(goos string) []agentKind {
	code := ".config/Code/User"
	switch goos {
	case "windows":
		code = "AppData/Roaming/Code/User"
	case "darwin":
		code = "Library/Application Support/Code/User"
	}
	return []agentKind{
		{"claude", "Claude Code", ".claude", ".claude.json", "mcpServers"},
		{"codex", "Codex", ".codex", ".codex/config.toml", "mcp_servers"},
		{"cursor", "Cursor", ".cursor", ".cursor/mcp.json", "mcpServers"},
		{"vscode", "VS Code", code, code + "/mcp.json", "servers"},
		{"opencode", "OpenCode", ".config/opencode", ".config/opencode/opencode.json", "mcp"},
		{"gemini", "Gemini CLI", ".gemini", ".gemini/settings.json", "mcpServers"},
		{"windsurf", "Windsurf", ".codeium/windsurf", ".codeium/windsurf/mcp_config.json", "mcpServers"},
	}
}

var (
	errAgentFile  = errors.New("1Key cannot safely change this settings file, so nothing was changed. Add the text by hand")
	errAgentWrite = errors.New("the settings file could not be written, so nothing was changed")
)

func (k agentKind) entry(exe string) []byte {
	var v any
	switch k.id {
	case "opencode":
		v = struct {
			Type    string   `json:"type"`
			Command []string `json:"command"`
			Enabled bool     `json:"enabled"`
		}{"local", []string{exe, "mcp"}, true}
	case "claude", "vscode":
		v = struct {
			Type    string   `json:"type"`
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}{"stdio", exe, []string{"mcp"}}
	default:
		v = struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}{exe, []string{"mcp"}}
	}
	return plainJSON(v)
}

// plainJSON is JSON with & < > as they are.
func plainJSON(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}

func tomlEntry(exe string) string {
	return "[mcp_servers." + connectName + "]\ncommand = " + string(plainJSON(exe)) + "\nargs = [\"mcp\"]\n"
}

// CodingAgents lists the agents 1Key can connect.
func CodingAgents(home, exe string) []CodingAgent {
	out := []CodingAgent{}
	for _, k := range agentKinds(runtime.GOOS) {
		a := CodingAgent{ID: k.id, Name: k.name, File: filepath.Join(home, filepath.FromSlash(k.file)), State: "off", section: k.section}
		if fi, err := os.Stat(filepath.Join(home, filepath.FromSlash(k.dir))); err == nil && fi.IsDir() {
			a.Found = true
		}
		if k.id == "codex" {
			a.Paste = tomlEntry(exe)
		} else {
			a.Paste = "\"" + k.section + "\": {\n  \"" + connectName + "\": " + string(k.entry(exe)) + "\n}"
		}
		src, err := readAgentFile(a.File)
		switch {
		case err != nil || k.id == "opencode" && exists(a.File+"c"):
			a.State = "manual"
		case k.id == "codex":
			a.State = tomlState(src, exe)
		default:
			a.State = jsonState(src, k, exe)
		}
		out = append(out, a)
	}
	return out
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func readAgentFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<20 {
		return nil, errAgentFile
	}
	return os.ReadFile(path)
}

// ConnectAgent adds 1Key to an agent's settings, or takes it out.
func ConnectAgent(home, exe, id string, on bool) error {
	for _, k := range agentKinds(runtime.GOOS) {
		if k.id == id {
			return changeAgentFile(home, k, func(src []byte) ([]byte, error) {
				if id == "codex" {
					return tomlPut(src, exe, on)
				}
				return jsonPut(src, k, exe, on)
			})
		}
	}
	return errors.New("unknown agent")
}

// RepairAgents points the entries of agents that were connected before to exe,
// if the file they start is gone, or is a downloaded 1Key (self, which is
// running now, or an earlier one), which may be moved or deleted any day.
// Otherwise the agent could no longer start 1Key. An entry with another program
// that is still there may be meant so and stays.
func RepairAgents(home, exe, self string) error {
	var errs []error
	for _, k := range agentKinds(runtime.GOOS) {
		if err := changeAgentFile(home, k, func(src []byte) ([]byte, error) { return repoint(src, k, exe, self), nil }); err != nil && !errors.Is(err, errAgentFile) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// repoint changes only the path in 1Key's entries, and nothing when in doubt.
func repoint(src []byte, k agentKind, exe, self string) []byte {
	all := ownEntries(src, k)
	for i := len(all) - 1; i >= 0; i-- { // from the end: the places before it stay right
		src = repointOne(src, all[i], exe, self)
	}
	return src
}

func repointOne(src []byte, own ownEntry, exe, self string) []byte {
	from, to, cmd := own.from, own.to, own.cmd
	if len(cmd) != 2 || cmd[1] != "mcp" || !filepath.IsAbs(cmd[0]) || !filepath.IsAbs(exe) || strings.EqualFold(filepath.Clean(cmd[0]), filepath.Clean(exe)) {
		return src
	}
	if strings.HasPrefix(filepath.ToSlash(cmd[0]), "//") {
		return src // looking there would call another computer
	}
	if _, err := os.Stat(cmd[0]); !errors.Is(err, fs.ErrNotExist) && !strings.EqualFold(filepath.Clean(cmd[0]), filepath.Clean(self)) && !IsOneKey(cmd[0]) {
		return src
	}
	old := plainJSON(cmd[0])
	at := bytes.Index(src[from:to], old)
	if at < 0 || bytes.Count(src[from:to], old) != 1 {
		return src
	}
	return splice(src, from+at, from+at+len(old), string(plainJSON(exe)))
}

// IsOneKey reports whether a file is the 1Key program, of any version.
func IsOneKey(path string) bool {
	in, err := buildinfo.ReadFile(path)
	return err == nil && in.Path == "1api.local/core/cmd/1key"
}

// ownEntry is an entry of 1Key in a settings file. The command is empty if the
// entry is turned off or not understood.
type ownEntry struct {
	from, to int
	cmd      []string
}

// ownEntries finds 1Key's entries, in the order of the file. Claude Code also
// keeps servers for single projects in its settings: `claude mcp add` puts them
// there unless told otherwise.
func ownEntries(src []byte, k agentKind) []ownEntry {
	if k.id == "codex" {
		from, to, ok := tomlFind(src)
		if !ok || from < 0 {
			return nil
		}
		return []ownEntry{{from, to, tomlCommand(src[from:to])}}
	}
	if !json.Valid(src) {
		return nil
	}
	var out []ownEntry
	within := func(top []jsonMember) {
		sec, _ := findMember(top, k.section)
		if sec == nil {
			return
		}
		list, _, _ := jsonMembers(src, sec.value)
		if own, _ := findMember(list, connectName); own != nil {
			out = append(out, ownEntry{own.value, own.stop, jsonCommand(src[own.value:own.stop])})
		}
	}
	top, _, _ := jsonMembers(src, 0)
	within(top)
	if projects, _ := findMember(top, "projects"); k.id == "claude" && projects != nil {
		list, _, _ := jsonMembers(src, projects.value)
		for _, p := range list {
			in, _, _ := jsonMembers(src, p.value)
			within(in)
		}
	}
	slices.SortFunc(out, func(a, b ownEntry) int { return a.from - b.from })
	return out
}

// changeAgentFile replaces an agent's settings file by what change makes of it.
func changeAgentFile(home string, k agentKind, change func(src []byte) ([]byte, error)) error {
	path := filepath.Join(home, filepath.FromSlash(k.file))
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // a linked settings file stays a link
	}
	src, err := readAgentFile(path)
	if err != nil || k.id == "opencode" && exists(path+"c") {
		return errAgentFile
	}
	out, err := change(src)
	if err != nil {
		return err
	}
	if bytes.Equal(out, src) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errAgentWrite
	}
	// The agent may be running and have saved something meanwhile.
	if now, err := readAgentFile(path); err != nil || !bytes.Equal(now, src) {
		return errors.New("the settings file was changed by another program just now. Try again")
	}
	perm := fs.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
	}
	if err := writeFileAtomic(path, out, perm); err != nil {
		return errAgentWrite
	}
	return nil
}

// ---- JSON ----

type jsonMember struct {
	key                string
	start, value, stop int // of the key, its value, and the end of the value
}

// jsonMembers reads the object at src[at:]; end is just before its closing }.
func jsonMembers(src []byte, at int) (list []jsonMember, end int, ok bool) {
	d := json.NewDecoder(bytes.NewReader(src[at:]))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, 0, false
	}
	for d.More() {
		before := at + int(d.InputOffset())
		t, err := d.Token()
		name, isKey := t.(string)
		if err != nil || !isKey {
			return nil, 0, false
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, 0, false
		}
		stop := at + int(d.InputOffset())
		list = append(list, jsonMember{name, before + bytes.IndexByte(src[before:], '"'), stop - len(raw), stop})
	}
	if _, err := d.Token(); err != nil {
		return nil, 0, false
	}
	return list, at + int(d.InputOffset()) - 1, true
}

func findMember(list []jsonMember, key string) (found *jsonMember, ok bool) {
	for i := range list {
		if list[i].key == key {
			if found != nil {
				return nil, false // twice: programs differ in which one counts
			}
			found = &list[i]
		}
	}
	return found, true
}

func jsonState(src []byte, k agentKind, exe string) string {
	if len(bytes.TrimSpace(src)) == 0 {
		return "off"
	}
	if !json.Valid(src) {
		return "manual"
	}
	top, _, ok := jsonMembers(src, 0)
	sec, once := findMember(top, k.section)
	if !ok || !once {
		return "manual"
	}
	if sec == nil {
		return "off"
	}
	list, _, ok := jsonMembers(src, sec.value)
	own, once := findMember(list, connectName)
	switch {
	case !ok || !once:
		return "manual"
	case own == nil:
		return "off"
	}
	if cmd := jsonCommand(src[own.value:own.stop]); len(cmd) == 2 && cmd[0] == exe && cmd[1] == "mcp" {
		return "on"
	}
	return "moved"
}

// jsonCommand is what an entry starts; empty if it is turned off or unclear.
// Other fields (a timeout, say) may be the user's own.
func jsonCommand(entry []byte) []string {
	var have struct {
		Command json.RawMessage `json:"command"`
		Args    []string        `json:"args"`
		Enabled *bool           `json:"enabled"`
	}
	if json.Unmarshal(entry, &have) != nil || have.Enabled != nil && !*have.Enabled {
		return nil
	}
	var cmd []string
	if json.Unmarshal(have.Command, &cmd) != nil {
		var one string
		_ = json.Unmarshal(have.Command, &one)
		cmd = append([]string{one}, have.Args...)
	}
	return cmd
}

func splice(src []byte, from, to int, with string) []byte {
	return append(append(append([]byte(nil), src[:from]...), with...), src[to:]...)
}

// addMember appends "key": value to the object whose members and end are given.
func addMember(src []byte, list []jsonMember, end int, key, value string) []byte {
	text := string(plainJSON(key)) + ": " + value
	if len(list) == 0 {
		return splice(src, end, end, text)
	}
	first := list[0].start
	i := first
	for i > 0 && strings.IndexByte(" \t\r\n", src[i-1]) >= 0 {
		i--
	}
	last := list[len(list)-1].stop
	return splice(src, last, last, ","+string(src[i:first])+text) // laid out like the others
}

func jsonPut(src []byte, k agentKind, exe string, on bool) ([]byte, error) {
	if len(bytes.TrimSpace(src)) == 0 {
		if !on {
			return src, nil
		}
		return []byte("{\n  " + string(plainJSON(k.section)) + ": {\n    " + string(plainJSON(connectName)) + ": " + string(k.entry(exe)) + "\n  }\n}\n"), nil
	}
	if !json.Valid(src) {
		return nil, errAgentFile
	}
	top, end, ok := jsonMembers(src, 0)
	sec, once := findMember(top, k.section)
	if !ok || !once {
		return nil, errAgentFile
	}
	if sec == nil {
		if !on {
			return src, nil
		}
		return addMember(src, top, end, k.section, `{"`+connectName+`": `+string(k.entry(exe))+"}"), nil
	}
	list, end, ok := jsonMembers(src, sec.value)
	own, once := findMember(list, connectName)
	if !ok || !once {
		return nil, errAgentFile
	}
	switch {
	case on && own == nil:
		return addMember(src, list, end, connectName, string(k.entry(exe))), nil
	case on:
		return splice(src, own.value, own.stop, string(k.entry(exe))), nil
	case own == nil:
		return src, nil
	}
	for i := range list {
		if list[i].key != connectName {
			continue
		}
		switch {
		case i > 0:
			return splice(src, list[i-1].stop, list[i].stop, ""), nil
		case len(list) > 1:
			return splice(src, list[0].start, list[1].start, ""), nil
		}
	}
	return splice(src, own.start, own.stop, ""), nil
}

// ---- TOML (Codex) ----

var (
	tomlOwn    = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*mcp_servers[ \t]*\.[ \t]*(?:1key|"1key"|'1key')[ \t]*\][^\n]*(?:\n|\z)`)
	tomlTable  = regexp.MustCompile(`(?m)^[ \t]*\[`)
	tomlOther  = regexp.MustCompile(`(?m)^[ \t]*(?:mcp_servers[ \t]*[.=]|(?:1key|"1key"|'1key')[ \t]*[.=]|\[[ \t]*mcp_servers[ \t]*\.[ \t]*["']?1key["']?[ \t]*\.)`)
	tomlString = regexp.MustCompile(`(?m)^[ \t]*command[ \t]*=[ \t]*("(?:[^"\\\n]|\\.)*"|'[^'\n]*')[ \t]*\r?$`)
	tomlArgs   = regexp.MustCompile(`(?m)^[ \t]*args[ \t]*=[ \t]*\[[ \t]*["']mcp["'][ \t]*,?[ \t]*\][ \t]*\r?$`)
)

// tomlFind returns 1Key's table. ok is false for ways of writing it, or text
// (multi-line strings), that these patterns cannot be trusted with.
func tomlFind(src []byte) (from, to int, ok bool) {
	if tomlOther.Match(src) || bytes.Contains(src, []byte(`"""`)) || bytes.Contains(src, []byte("'''")) {
		return 0, 0, false
	}
	all := tomlOwn.FindAllIndex(src, -1)
	if len(all) == 0 {
		return -1, -1, true
	}
	if len(all) > 1 {
		return 0, 0, false
	}
	from, to = all[0][0], len(src)
	if next := tomlTable.FindIndex(src[all[0][1]:]); next != nil {
		to = all[0][1] + next[0]
	}
	return from, to, true
}

func tomlState(src []byte, exe string) string {
	from, to, ok := tomlFind(src)
	switch {
	case !ok:
		return "manual"
	case from < 0:
		return "off"
	}
	if cmd := tomlCommand(src[from:to]); len(cmd) == 2 && cmd[0] == exe {
		return "on"
	}
	return "moved"
}

// tomlCommand is what 1Key's table starts; empty if it is unclear.
func tomlCommand(table []byte) []string {
	m := tomlString.FindSubmatch(table)
	if m == nil || !tomlArgs.Match(table) {
		return nil
	}
	have := string(m[1][1 : len(m[1])-1])
	if m[1][0] == '"' && json.Unmarshal(m[1], &have) != nil {
		return nil
	}
	return []string{have, "mcp"}
}

func tomlPut(src []byte, exe string, on bool) ([]byte, error) {
	from, to, ok := tomlFind(src)
	if !ok {
		return nil, errAgentFile
	}
	if from < 0 {
		if !on {
			return src, nil
		}
		sep := ""
		if len(src) > 0 {
			sep = "\n"
			if src[len(src)-1] != '\n' {
				sep = "\n\n"
			}
		}
		return splice(src, len(src), len(src), sep+tomlEntry(exe)), nil
	}
	if !on {
		return splice(src, from, to, ""), nil
	}
	with := tomlEntry(exe)
	if to < len(src) {
		with += "\n"
	}
	return splice(src, from, to, with), nil
}
