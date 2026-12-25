// Command 1key is the 1Key CLI: a local-only API-key manager that lets coding
// agents use keys without seeing them. See README.md and docs/QUICKSTART.md.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"1api.local/core/internal/frame"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
	"1api.local/core/internal/redaction"
)

var (
	// runCtx is cancelled on Ctrl+C; prompts select on it.
	runCtx           = context.Background()
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
	stdin            = bufio.NewReader(os.Stdin)
)

const usageHead = `1Key — let coding agents use your API keys without seeing them.

Usage: 1key <command> [options]

`

const usageDesktop = `The app (easiest):
  1key                   Open 1Key: one window, one passphrase. Double-clicking works too
  mcp                    The MCP server an agent starts to use what you saved

In a terminal:
`

const usageTerminal = `The menu (easiest):
  1key                   Open 1Key: arrow keys, one passphrase

Agents over MCP:
  mcp                    The MCP server an agent starts to use what you saved
  allow [id]             Let a waiting agent use a key (asks for your passphrase)
  deny [id]              Refuse it

Start:
`

const usage = `  init                   Set up 1Key (choose a passphrase)
  run                    Start 1Key (proxy + dashboard) in this terminal; keep it open
  add <provider>         Add a real key: openai, anthropic, gemini, openrouter, custom
  use [dir]              Connect a project for this session: writes virtual keys to <dir>/.env

Strict mode (no .env, keys locked to one program):
  exec -- <program>      Run <program> with run-only keys: in memory only, refused
                         to other programs (OS process check), gone when it exits
                         (--max-requests N, --rate N/min, --expires 2h).
                         With --ask --key <name>, 1Key asks in its own window
                         instead of here; agents start your projects that way
                         Not a sandbox: see "Strict mode" in README.md
  wrap <program>         Print a shell function so typing <program> uses exec

Everyday:
  list                   Show keys (masked) — add --placeholders to see projects
  rotate <name>          Replace the real key behind <name> (projects keep working)
  revoke <name>          Expire <name>: 1Key stops using it at once, for good
  revoke --placeholder <id>  Stop one project's placeholder
  revoke --run <id>      Stop one strict-mode run (ids in: 1key status)
  remove <name>          Revoke and delete <name> from 1Key
  lock / unlock          Wipe keys from memory / load them again
  status                 Is 1Key running, locked, and what does it hold?
  audit                  Recent activity (add --verify to check the signed log)
  dashboard              Print a fresh one-time link to the local dashboard
  doctor [dir]           Health check; scans [dir] for real keys (--fix to import them)
  port <number>          Use another port, if a different program has 1Key's
  version

` + dataHelp + `
1Key never sends anything anywhere except your agent's own requests to the
key's provider. It asks its website for a new version only if you want that. Run '1key <command> -h' for command options.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

// theirEnv is what onekey.CleanEnv took out. The user's own projects get it back.
var theirEnv []string

func run(args []string) int {
	if len(args) == 0 {
		args = []string{"app"}
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		start := usageDesktop
		if !desktop {
			start = usageTerminal
		}
		fmt.Fprint(stdout, usageHead+start+usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runCtx = ctx
	var err error
	// Before any secret is read. Not for exec: the program it starts would
	// inherit the protection, and exec itself never holds a real key.
	if cmd == "app" || cmd == "run" || cmd == "start" || cmd == "mcp" {
		if err := prepareBrowserProtection(); err != nil && cmd != "mcp" { // it only opens the app
			fmt.Fprintln(stderr, "1key: could not prepare the browser window")
			return 1
		}
	}
	if cmd != "exec" && cmd != "pick-folder" { // that one holds no secret, and loads what other programs add to folder windows
		theirEnv = onekey.CleanEnv()
		protect := onekey.ProtectProcess
		if cmd == "mcp" {
			protect = onekey.ProtectMCP
		}
		if err := protect(); err != nil {
			fmt.Fprintln(stderr, "1key: "+err.Error())
			return 1
		}
		if err := onekey.KeepForeignCodeOut(); err != nil {
			fmt.Fprintln(stderr, "1key: "+err.Error())
			return 1
		}
	}
	if desktop && (cmd == "allow" || cmd == "deny") {
		return unknownCommand(cmd) // the window asks
	}
	switch cmd {
	case "allow", "deny":
		err = cmdAnswer(ctx, cmd, rest)
	case "app":
		if !desktop {
			err = cmdMenu(ctx)
		} else if err = cmdApp(ctx); err != nil {
			showProblem(redaction.Scrub(err.Error()))
		}
	case "window":
		err = frame.Main(rest) // started by the app only
	case "pick-folder":
		err = pickFolderMain(rest) // started by the app only
	case "mcp":
		err = serveMCP(ctx, os.Stdin, os.Stdout)
	case "init":
		err = cmdInit(ctx, rest)
	case "run", "start":
		err = cmdRun(ctx, rest)
	case "port":
		err = cmdPort(ctx, rest)
	case "add":
		err = cmdAdd(ctx, rest)
	case "list", "ls":
		err = cmdList(ctx, rest)
	case "rotate":
		err = cmdRotate(ctx, rest)
	case "revoke":
		err = cmdRevoke(ctx, rest)
	case "remove", "rm":
		err = cmdRemove(ctx, rest)
	case "use":
		err = cmdUse(ctx, rest)
	case "exec":
		err = cmdExec(ctx, rest)
	case "wrap":
		err = cmdWrap(ctx, rest)
	case "lock":
		err = cmdLock(ctx)
	case "unlock":
		err = cmdUnlock(ctx)
	case "status":
		err = cmdStatus(ctx)
	case "audit":
		err = cmdAudit(ctx, rest)
	case "dashboard", "ui":
		err = cmdDashboard(ctx)
	case "doctor":
		err = cmdDoctor(ctx, rest)
	case "version", "--version":
		fmt.Fprintln(stdout, "1key", onekey.Version)
		if len(rest) > 0 && rest[0] != onekey.Version { // asked by an update: is it this one?
			return 1
		}
	default:
		return unknownCommand(cmd)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var code exitCodeError
		if errors.As(err, &code) {
			return int(code)
		}
		// Defence in depth: error text passes through the redaction registry.
		fmt.Fprintln(stderr, "1key: "+redaction.Scrub(err.Error()))
		return 1
	}
	return 0
}

func unknownCommand(cmd string) int {
	fmt.Fprintf(stderr, "Unknown command %q. Run '1key help' to see what 1Key can do.\n", cmd)
	return 2
}

func newFlags(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: 1key %s\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseInterleaved lets flags appear after positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func dataDir() (string, error) { return onekey.DefaultDataDir() }

// ---- secret input ----

// echoOff is withEchoOff, swappable in tests to observe echo restore.
var echoOff = withEchoOff

// readSecret reads one line without echo (terminal) or from piped stdin.
// Secrets are never accepted on the command line.
func readSecret(prompt string) ([]byte, error) {
	tty := isTerminal(os.Stdin)
	if tty {
		fmt.Fprint(stderr, prompt)
	}
	var line []byte
	type result struct {
		b   []byte
		err error
	}
	err := echoOff(os.Stdin, func() error {
		ch := make(chan result, 1)
		in, ctx := stdin, runCtx // capture: the goroutine may outlive this call
		go func() {
			b, rerr := in.ReadBytes('\n')
			ch <- result{b, rerr}
		}()
		select {
		case <-ctx.Done():
			// Returning restores terminal echo; the reader goroutine is
			// abandoned (the process is exiting).
			return errors.New("cancelled: nothing was changed. Run the command again when you are ready")
		case r := <-ch:
			line = r.b
			if r.err != nil && !(errors.Is(r.err, io.EOF) && len(line) > 0) {
				return errors.New("no input received (type it at the prompt, or pipe it on stdin)")
			}
			return nil
		}
	})
	if tty {
		fmt.Fprintln(stderr)
	}
	if err != nil {
		return nil, err
	}
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line, nil
}

func readPassphrase(prompt string) ([]byte, error) {
	p, err := readSecret(prompt)
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New("passphrase cannot be empty")
	}
	return p, nil
}

// ---- backend: running process (preferred) or direct local access ----

type backend struct {
	cl  *onekey.Client  // set when `1key run` is running
	svc *onekey.Service // set otherwise (opened locally)
	cfg onekey.Config
	dir string
	ri  onekey.RunInfo
}

func (b *backend) close() {
	if b.svc != nil {
		_ = b.svc.Close()
	}
}

// openBackend connects to the running 1Key, or opens the data directory
// directly. needUnlock prompts for the passphrase in direct mode.
func openBackend(ctx context.Context, needUnlock bool) (*backend, error) {
	dir, err := dataDir()
	if err != nil {
		return nil, err
	}
	cfg, err := onekey.LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	b := &backend{dir: dir, cfg: cfg}
	if ri, ok := onekey.ReadRunInfo(dir); ok {
		cl, err := onekey.NewClient(ri)
		if err == nil && cl.Ping(ctx) {
			b.cl, b.ri = cl, ri
			return b, nil
		}
	}
	if err := onekey.SettleReplace(dir); err != nil {
		return nil, err
	}
	if onekey.HasRemains(dir) {
		return nil, onekey.ErrDamaged
	}
	if !onekey.IsInitialized(dir) {
		return nil, onekey.ErrNotInitialized
	}
	svc, err := onekey.Open(ctx, dir, onekey.Options{})
	if err != nil {
		return nil, err
	}
	b.svc = svc
	if needUnlock {
		pass, err := readPassphrase("1Key passphrase: ")
		if err != nil {
			svc.Close()
			return nil, err
		}
		err = svc.Unlock(ctx, pass)
		redaction.Wipe(pass)
		if err != nil {
			svc.Close()
			return nil, err
		}
	}
	return b, nil
}

// confirmPassphrase is called before anything secret is sent to the running
// process. It asks for the passphrase and uses it to prove, in both
// directions, that this is the 1Key that owns this vault (channel.go). In
// direct mode openBackend already unlocked with it.
func (b *backend) confirmPassphrase(ctx context.Context) (string, error) {
	if b.cl == nil {
		return "", nil
	}
	p, err := readPassphrase("1Key passphrase: ")
	if err != nil {
		return "", err
	}
	defer redaction.Wipe(p)
	if err := b.cl.Authenticate(ctx, b.dir, p); err != nil {
		return "", err
	}
	return string(p), nil
}

// ---- commands ----

func cmdInit(ctx context.Context, args []string) error {
	fs := newFlags("init", "init [--port 4777]")
	port := fs.Int("port", onekey.DefaultProxyPort, "loopback port for the proxy (written into project .env files)")
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	if *port < 1024 || *port > 65535 {
		return errors.New("--port must be between 1024 and 65535")
	}
	dir, err := dataDir()
	if err != nil {
		return err
	}
	if onekey.IsInitialized(dir) {
		return onekey.ErrAlreadyInitialized
	}
	if err := onekey.SettleReplace(dir); err != nil { // puts back what an interrupted replacement moved
		return err
	}
	if onekey.IsInitialized(dir) {
		return onekey.ErrAlreadyInitialized
	}
	if onekey.HasRemains(dir) {
		return onekey.ErrDamaged
	}
	fmt.Fprintln(stdout, "Setting up 1Key in", dir)
	fmt.Fprintln(stdout, "Choose a passphrase (8+ characters). It encrypts your keys; 1Key cannot recover it if lost.")
	p1, err := readPassphrase("New passphrase: ")
	if err != nil {
		return err
	}
	defer redaction.Wipe(p1)
	p2, err := readPassphrase("Repeat passphrase: ")
	if err != nil {
		return err
	}
	defer redaction.Wipe(p2)
	if !bytes.Equal(p1, p2) {
		return errors.New("passphrases did not match; run 1key init again")
	}
	if err := onekey.Init(ctx, dir, p1); err != nil {
		return err
	}
	if err := onekey.SaveConfig(dir, onekey.Config{ProxyPort: *port}); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "\n✔ 1Key is set up.")
	fmt.Fprintln(stdout, "Next: start it with `1key run` (keep that terminal open), then in another terminal:")
	fmt.Fprintln(stdout, "  1key add openai        # paste your key when asked")
	fmt.Fprintln(stdout, "  1key use .             # connect the current project")
	return nil
}

// cmdPort changes the port in the settings file; 1Key must not be running.
func cmdPort(ctx context.Context, args []string) error {
	port := 0
	if len(args) == 1 {
		port, _ = strconv.Atoi(args[0])
	}
	if port < 1024 || port > 65535 {
		return errors.New("give a port between 1024 and 65535, e.g. 1key port 4778")
	}
	dir, err := dataDir()
	if err != nil {
		return err
	}
	if ri, ok := onekey.ReadRunInfo(dir); ok {
		if cl, err := onekey.NewClient(ri); err == nil && cl.Ping(ctx) {
			return errors.New("1Key is running. Close it first")
		}
	}
	if err := onekey.ChangePort(dir, port); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✔ 1Key will use port %d. Run `1key use .` again in projects that use 1Key.\n", port)
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := newFlags("run", "run")
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	dir, err := dataDir()
	if err != nil {
		return err
	}
	cfg, err := onekey.LoadConfig(dir)
	if err != nil {
		return err
	}
	if ri, ok := onekey.ReadRunInfo(dir); ok {
		if cl, err := onekey.NewClient(ri); err == nil && cl.Ping(ctx) {
			return errors.New("1Key is already running (pid " + strconv.Itoa(ri.PID) + "). Use `1key dashboard` or `1key status`")
		}
	}
	if err := onekey.SettleReplace(dir); err != nil {
		return err
	}
	lg, _ := logx.New(stderr, logx.Options{Level: logx.LevelWarn})
	svc, err := onekey.Open(ctx, dir, onekey.Options{Logger: lg})
	if err != nil {
		return err
	}
	defer svc.Close()
	pass, err := readPassphrase("1Key passphrase: ")
	if err != nil {
		return err
	}
	err = svc.Unlock(ctx, pass)
	redaction.Wipe(pass)
	if err != nil {
		return err
	}
	var srv *server
	var onAsk func()
	if !desktop {
		onAsk = askNotice(func() *onekey.Service { return srv.svc.Load() })
	}
	_, err = newServer(dir, cfg, lg, svc, onAsk, nil, func(s *server) { srv = s })
	if err != nil {
		return err
	}
	defer srv.close()
	ri, ctl, errc := srv.ri, srv.ctl, srv.errc

	fmt.Fprintln(stdout, "✔ 1Key is running and unlocked.")
	fmt.Fprintln(stdout, "  Proxy:     http://"+ri.ProxyAddr+"  (loopback only)")
	fmt.Fprintln(stdout, "  Dashboard: "+ctl.NewLoginURL())
	fmt.Fprintln(stdout, "             (one-time link; run `1key dashboard` for a new one)")
	fmt.Fprintln(stdout, "Keep this terminal open. Press Ctrl+C to stop (keys are wiped from memory).")

	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, "1key: a listener stopped unexpectedly; shutting down")
		}
	}
	fmt.Fprintln(stdout, "\n1Key stopped. Keys wiped from memory.")
	return nil
}

func cmdAdd(ctx context.Context, args []string) error {
	fs := newFlags("add", "add <openai|anthropic|gemini|openrouter|custom> [--name N] [--host api.example.com] [--auth bearer|basic|x-api-key|x-goog-api-key|authorization[:<Word>]|header:<Name>|query:<param>]")
	name := fs.String("name", "", "key name (default: the provider name)")
	host := fs.String("host", "", "custom provider only: the ONLY host this key may be sent to")
	auth := fs.String("auth", "", "custom provider only: bearer (default), basic (enter username:key), x-api-key, x-goog-api-key, authorization (the key alone), authorization:<Word>, header:<Header-Name> or query:<param>")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return errors.New("tell 1Key which provider, e.g. 1key add openai")
	}
	provider := strings.ToLower(pos[0])
	known := false
	for _, p := range onekey.Providers() {
		known = known || p == provider
	}
	if !known {
		return onekey.ErrBadProvider
	}
	if provider == "custom" && *host == "" {
		return errors.New("custom keys need --host, e.g. 1key add custom --name mycorp --host api.example.com")
	}
	if *name == "" {
		*name = provider
	}
	b, err := openBackend(ctx, true)
	if err != nil {
		return err
	}
	defer b.close()
	if _, err := b.confirmPassphrase(ctx); err != nil {
		return err
	}
	secret, err := readSecret("Paste your " + provider + " API key (input hidden): ")
	if err != nil {
		return err
	}
	var k onekey.KeyInfo
	if b.cl != nil {
		body := map[string]string{"name": *name, "provider": provider, "host": *host, "auth": *auth, "secret": string(secret)}
		redaction.Wipe(secret)
		err = b.cl.Do(ctx, http.MethodPost, "keys", body, &k)
		body["secret"] = ""
	} else {
		k, err = b.svc.AddKey(ctx, onekey.AddKeyRequest{Name: *name, Provider: provider, Host: *host, Auth: *auth, Secret: secret})
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✔ Added %s (%s). It will only ever be sent to https://%s\n", k.Name, k.Provider, k.UpstreamHost)
	fmt.Fprintln(stdout, "Next: 1key exec -- <your agent>   (gives it a temporary key; or: 1key use <project folder>)")
	return nil
}

func cmdList(ctx context.Context, args []string) error {
	fs := newFlags("list", "list [--placeholders]")
	showPH := fs.Bool("placeholders", false, "list project placeholders instead of keys")
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	defer tw.Flush()
	if *showPH {
		var ps []onekey.PlaceholderInfo
		if b.cl != nil {
			err = b.cl.Do(ctx, http.MethodGet, "placeholders", nil, &ps)
		} else {
			ps, err = b.svc.ListPlaceholders(ctx)
		}
		if err != nil {
			return err
		}
		if len(ps) == 0 {
			fmt.Fprintln(stdout, "No projects connected yet. Run: 1key use <project folder>")
			return nil
		}
		fmt.Fprintln(tw, "ID\tPLACEHOLDER\tKEY\tSTATUS\tEXPIRES\tPROJECT")
		for _, p := range ps {
			exp := p.ExpiresAt
			if exp == "" {
				exp = "never"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.Hint, p.KeyName, p.Status, exp, p.Project)
		}
		return nil
	}
	var ks []onekey.KeyInfo
	if b.cl != nil {
		err = b.cl.Do(ctx, http.MethodGet, "keys", nil, &ks)
	} else {
		ks, err = b.svc.ListKeys(ctx)
	}
	if err != nil {
		return err
	}
	if len(ks) == 0 {
		fmt.Fprintln(stdout, "No keys yet. Add one: 1key add openai")
		return nil
	}
	fmt.Fprintln(tw, "NAME\tPROVIDER\tSENDS TO\tKEY\tPROJECTS\tSTATUS")
	for _, k := range ks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", k.Name, k.Provider, k.UpstreamHost, k.Masked, k.Placeholders, k.Status)
	}
	return nil
}

func oneName(fs *flag.FlagSet, args []string, what string) (string, error) {
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return "", err
	}
	if len(pos) != 1 {
		fs.Usage()
		return "", errors.New("which key? e.g. 1key " + what + " openai (see names with 1key list)")
	}
	return pos[0], nil
}

func cmdRotate(ctx context.Context, args []string) error {
	name, err := oneName(newFlags("rotate", "rotate <name>"), args, "rotate")
	if err != nil {
		return err
	}
	b, err := openBackend(ctx, true)
	if err != nil {
		return err
	}
	defer b.close()
	var keys []onekey.KeyInfo
	if b.cl != nil {
		err = b.cl.Do(ctx, http.MethodGet, "keys", nil, &keys)
	} else {
		keys, err = b.svc.ListKeys(ctx)
	}
	if err != nil {
		return err
	}
	host := ""
	for _, k := range keys {
		if strings.EqualFold(k.Name, name) {
			host = k.UpstreamHost
		}
	}
	if host == "" {
		return onekey.ErrKeyNotFound
	}
	fmt.Fprintf(stdout, "The new key will only be sent to https://%s. Stop here if that is not right.\n", host)
	pass, err := b.confirmPassphrase(ctx)
	if err != nil {
		return err
	}
	secret, err := readSecret("Paste the NEW key for " + name + " (input hidden): ")
	if err != nil {
		return err
	}
	if b.cl != nil {
		body := map[string]string{"secret": string(secret), "passphrase": pass, "host": host}
		redaction.Wipe(secret)
		err = b.cl.Do(ctx, http.MethodPost, "keys/"+name+"/rotate", body, nil)
	} else {
		err = b.svc.RotateKey(ctx, name, host, secret)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✔ Replaced the key behind %s. Connected projects use it from their next call.\n", name)
	return nil
}

func cmdRevoke(ctx context.Context, args []string) error {
	fs := newFlags("revoke", "revoke <name> | revoke --placeholder <id>")
	ph := fs.String("placeholder", "", "revoke a single project placeholder by id (see 1key list --placeholders)")
	runID := fs.String("run", "", "end one strict-mode run by id (see 1key status)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if *runID != "" {
		if *ph != "" || len(pos) != 0 {
			return errors.New("give only --run <id>")
		}
		if !onekey.ValidRunID(*runID) {
			return errors.New("run ids look like run_0123456789abcdef; see them with: 1key status")
		}
		b, err := openBackend(ctx, false)
		if err != nil {
			return err
		}
		defer b.close()
		if b.cl == nil {
			return errors.New("1Key is not running, so there are no active runs (they live only in memory)")
		}
		if _, err := b.confirmPassphrase(ctx); err != nil {
			return err
		}
		if err := b.cl.Do(ctx, http.MethodPost, "runs/"+*runID+"/revoke", nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "✔ Run ended. That program can no longer use any key.")
		return nil
	}
	if (*ph == "") == (len(pos) != 1) {
		fs.Usage()
		return errors.New("give either a key name or --placeholder <id>")
	}
	b, err := openBackend(ctx, true)
	if err != nil {
		return err
	}
	defer b.close()
	// The reply is then proof that it was really done (channel.go).
	if _, err := b.confirmPassphrase(ctx); err != nil {
		return err
	}
	if *ph != "" {
		if b.cl != nil {
			err = b.cl.Do(ctx, http.MethodPost, "placeholders/"+*ph+"/revoke", nil, nil)
		} else {
			err = b.svc.RevokePlaceholder(ctx, *ph)
		}
		if err == nil {
			fmt.Fprintln(stdout, "✔ Placeholder revoked. That project can no longer use the key.")
		}
		return err
	}
	if b.cl != nil {
		err = b.cl.Do(ctx, http.MethodPost, "keys/"+pos[0]+"/revoke", nil, nil)
	} else {
		err = b.svc.RevokeKey(ctx, pos[0])
	}
	if err == nil {
		fmt.Fprintf(stdout, "✔ Revoked %s. Every project placeholder for it stopped working.\n", pos[0])
		fmt.Fprintln(stdout, "Tip: also revoke or delete the key in your provider's dashboard if you think it leaked.")
	}
	return err
}

func cmdRemove(ctx context.Context, args []string) error {
	name, err := oneName(newFlags("remove", "remove <name>"), args, "remove")
	if err != nil {
		return err
	}
	b, err := openBackend(ctx, true)
	if err != nil {
		return err
	}
	defer b.close()
	pass, err := b.confirmPassphrase(ctx)
	if err != nil {
		return err
	}
	if b.cl != nil {
		err = b.cl.Do(ctx, http.MethodPost, "keys/"+name+"/remove", map[string]string{"passphrase": pass}, nil)
	} else {
		err = b.svc.RemoveKey(ctx, name)
	}
	if err == nil {
		fmt.Fprintf(stdout, "✔ Removed %s from 1Key.\n", name)
	}
	return err
}

// parseTTL parses 30m, 12h, 7d.
func parseTTL(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return 0, errors.New("--expires must look like 30m, 12h or 7d")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, errors.New("--expires must look like 30m, 12h or 7d")
	}
	return d, nil
}

var errNotRunning = errors.New("1Key is not running. Start it in another terminal with: 1key run")

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdUse(ctx context.Context, args []string) error {
	fs := newFlags("use", "use [dir] [--key name]... [--expires 7d]")
	var keys multiFlag
	fs.Var(&keys, "key", "only connect this key (repeatable; default: all active keys)")
	expires := fs.String("expires", "", "how long the virtual keys last at most, e.g. 2h (default 12h, max 7d; they also end when 1Key locks or stops)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	dirArg := "."
	if len(pos) == 1 {
		dirArg = pos[0]
	} else if len(pos) > 1 {
		return errors.New("give one project folder")
	}
	ttl, err := parseTTL(*expires)
	if err != nil {
		return err
	}
	proj, err := filepath.Abs(dirArg)
	if err != nil {
		return onekey.ErrBadProject
	}
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		return errNotRunning // virtual keys last only as long as a running 1Key
	}
	if _, err := b.confirmPassphrase(ctx); err != nil {
		return err
	}
	var res onekey.UseResult
	err = b.cl.Do(ctx, http.MethodPost, "use", map[string]any{"project": proj, "keys": []string(keys), "ttl_seconds": int64(ttl / time.Second)}, &res)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "✔ Connected %s to: %s\n", res.Project, strings.Join(res.Keys, ", "))
	fmt.Fprintf(stdout, "  Wrote %s (placeholders + local base URLs, no real keys):\n", res.EnvFile)
	var names []string
	for k := range res.Vars {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := res.Vars[k]
		if strings.HasPrefix(v, gateway.PlaceholderPrefix) {
			v = v[:7] + "…"
		}
		fmt.Fprintf(stdout, "    %s=%s\n", k, v)
	}
	if res.GitignoreSet {
		fmt.Fprintln(stdout, "  Added .env to .gitignore.")
	}
	if res.Warning != "" {
		fmt.Fprintln(stdout, "  ! "+res.Warning+" (add .env to .gitignore yourself)")
	}
	fmt.Fprintln(stdout, "Restart your agent (or reload .env) to pick these up.")
	fmt.Fprintln(stdout, "These virtual keys stop working when 1Key locks or stops; run this again then.")
	return nil
}

func cmdLock(ctx context.Context) error {
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		fmt.Fprintln(stdout, "1Key isn't running, so nothing is unlocked. (Start it with `1key run`.)")
		return nil
	}
	if err := b.cl.Do(ctx, http.MethodPost, "lock", nil, nil); err != nil {
		return err
	}
	// No passphrase here, so locking stays instant, but the answer is not proof.
	fmt.Fprintln(stdout, "Lock sent. Agent calls fail until `1key unlock`. To be certain, press Ctrl+C in the `1key run` window.")
	return nil
}

func cmdUnlock(ctx context.Context) error {
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		fmt.Fprintln(stdout, "1Key isn't running. Start it with `1key run` (it asks for your passphrase).")
		return nil
	}
	var r struct {
		Status onekey.Status `json:"status"`
	}
	if err := b.cl.Do(ctx, http.MethodGet, "status", nil, &r); err != nil {
		return err
	}
	if !r.Status.Locked {
		fmt.Fprintln(stdout, "1Key is already unlocked. Nothing to do.")
		return nil
	}
	pass, err := b.confirmPassphrase(ctx)
	if err != nil {
		return err
	}
	body := map[string]string{"passphrase": pass}
	if err := b.cl.Do(ctx, http.MethodPost, "unlock", body, nil); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "✔ Unlocked.")
	return nil
}

func cmdStatus(ctx context.Context) error {
	dir, err := dataDir()
	if err != nil {
		return err
	}
	if !onekey.IsInitialized(dir) && !onekey.HasRemains(dir) {
		fmt.Fprintln(stdout, "1Key is not set up yet. Run: 1key init")
		return nil
	}
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	var st onekey.Status
	if b.cl != nil {
		var r struct {
			Status onekey.Status `json:"status"`
		}
		err = b.cl.Do(ctx, http.MethodGet, "status", nil, &r)
		st = r.Status
	} else {
		st, err = b.svc.Status(ctx)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "1Key", onekey.Version)
	fmt.Fprintln(stdout, "  Data folder:  ", st.DataDir)
	if b.cl != nil {
		state := "unlocked"
		if st.Locked {
			state = "LOCKED (run 1key unlock)"
		}
		fmt.Fprintf(stdout, "  Running:       yes (pid %d), %s\n", b.ri.PID, state)
		fmt.Fprintln(stdout, "  Proxy:         http://"+b.ri.ProxyAddr)
	} else {
		fmt.Fprintln(stdout, "  Running:       no (start with: 1key run)")
		fmt.Fprintf(stdout, "  Proxy port:    %d\n", b.cfg.ProxyPort)
	}
	fmt.Fprintln(stdout, "  Protection:   ", st.KEKLabel)
	fmt.Fprintf(stdout, "  Keys:          %d   Active placeholders: %d   Active runs: %d\n", st.Keys, st.Placeholders, st.Runs)
	if b.cl != nil && st.Runs > 0 {
		var runs []onekey.RunStatus
		if err := b.cl.Do(ctx, http.MethodGet, "runs", nil, &runs); err == nil {
			printRuns(runs)
		}
	}
	return nil
}

func cmdAudit(ctx context.Context, args []string) error {
	fs := newFlags("audit", "audit [--limit 50] [--verify]")
	limit := fs.Int("limit", 50, "how many recent entries")
	verify := fs.Bool("verify", false, "verify every signature and hash link (needs unlock)")
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	b, err := openBackend(ctx, *verify)
	if err != nil {
		return err
	}
	defer b.close()
	if *verify {
		var n int
		if b.cl != nil {
			var r struct {
				N int `json:"rows_verified"`
			}
			err = b.cl.Do(ctx, http.MethodPost, "audit/verify", nil, &r)
			n = r.N
		} else {
			n, err = b.svc.VerifyAudit(ctx)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "✔ Audit log verified: %d entries, signatures and hash chain intact.\n", n)
		return nil
	}
	var es []onekey.AuditEntry
	if b.cl != nil {
		err = b.cl.Do(ctx, http.MethodGet, "audit?limit="+strconv.Itoa(*limit), nil, &es)
	} else {
		es, err = b.svc.Audit(ctx, *limit)
	}
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintln(tw, "#\tTIME\tEVENT\tDETAILS")
	for _, e := range es {
		var parts []string
		var keys []string
		for k := range e.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := fmt.Sprint(e.Details[k])
			if v == "" || v == "0" {
				continue
			}
			parts = append(parts, k+"="+v)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", e.Seq, e.Timestamp, strings.TrimPrefix(e.Event, "onekey."), strings.Join(parts, " "))
	}
	return nil
}

func cmdDashboard(ctx context.Context) error {
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		return errors.New("1Key isn't running. Start it with `1key run`; it prints a dashboard link")
	}
	var r struct {
		URL string `json:"url"`
	}
	if _, err := b.confirmPassphrase(ctx); err != nil {
		return err
	}
	if err := b.cl.Do(ctx, http.MethodPost, "dashboard-link", nil, &r); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Open this one-time link in your browser:")
	fmt.Fprintln(stdout, "  "+r.URL)
	return nil
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := newFlags("doctor", "doctor [dir] [--fix [--yes]]")
	fix := fs.Bool("fix", false, "show which real keys in .env files can be moved into 1Key (replaced by placeholders)")
	yes := fs.Bool("yes", false, "with --fix: actually move them (otherwise --fix only shows the plan)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	proj := "."
	if len(pos) == 1 {
		proj = pos[0]
	}
	problems := 0
	ok := func(msg string) { fmt.Fprintln(stdout, "  ✔ "+msg) }
	bad := func(msg string) { problems++; fmt.Fprintln(stdout, "  ✖ "+msg) }
	fmt.Fprintln(stdout, "1Key doctor")

	dir, err := dataDir()
	if err != nil {
		return err
	}
	var b *backend
	defer func() {
		if b != nil {
			b.close()
		}
	}()
	if !onekey.IsInitialized(dir) && !onekey.HasRemains(dir) {
		bad("not set up yet — run: 1key init")
	} else if b, err = openBackend(ctx, false); err != nil {
		bad("vault could not be opened: " + err.Error())
		b = nil
	} else {
		ok("vault opens (" + dir + ")")
		if b.cl != nil {
			ok("1Key is running (pid " + strconv.Itoa(b.ri.PID) + ")")
			for _, item := range [][2]string{{"proxy", b.ri.ProxyAddr}, {"dashboard", b.ri.ControlAddr}} {
				name, addr := item[0], item[1]
				host, portS, _ := net.SplitHostPort(addr)
				ip := net.ParseIP(host)
				if ip == nil || !ip.IsLoopback() {
					bad(name + " listens on non-loopback " + addr)
					continue
				}
				port, _ := strconv.Atoi(portS)
				exposed, err := onekey.ReachableFromNetwork(port)
				switch {
				case err != nil:
					bad("could not check " + name + " exposure: " + err.Error())
				case len(exposed) > 0:
					bad(name + " is reachable from the network at " + strings.Join(exposed, ", "))
				default:
					ok(name + " listens on " + addr + " only (not reachable from this machine's network addresses)")
				}
			}
		} else {
			fmt.Fprintln(stdout, "  • 1Key is not running (start it with: 1key run)")
		}
	}

	findings, err := onekey.ScanProject(proj)
	if err != nil {
		bad("could not scan " + proj + ": " + err.Error())
	} else if len(findings) == 0 {
		ok("no real API keys found in " + proj)
	} else {
		movable := 0
		for _, f := range findings {
			where := fmt.Sprintf("%s:%d", f.File, f.Line)
			if f.Var != "" {
				where += " (" + f.Var + ")"
			}
			if f.Importable {
				movable++
				bad(fmt.Sprintf("real-looking %s key in %s, %d chars  → --fix moves it into 1Key", f.Provider, where, f.Length))
			} else {
				bad(fmt.Sprintf("real-looking %s key in %s, %d chars  (fix by hand)", f.Provider, where, f.Length))
			}
		}
		fmt.Fprintf(stdout, "    %d of these can be moved into 1Key automatically (provider's own variable in a .env file).\n", movable)
		fmt.Fprintln(stdout, "    The others (other variable names, templates, source files) must be fixed by hand.")
		if *fix && movable > 0 && b != nil {
			abs, _ := filepath.Abs(proj)
			if !*yes {
				fmt.Fprintln(stdout, "    Plan: each of those values is encrypted into 1Key and replaced by a placeholder,")
				fmt.Fprintln(stdout, "    and a base URL line is added. Run again with --fix --yes to do it.")
				return errors.New("doctor found problems (see above)")
			}
			if b.cl == nil {
				return errNotRunning
			}
			var res onekey.FixResult
			pass, perr := b.confirmPassphrase(ctx)
			if perr != nil {
				return perr
			}
			err = b.cl.Do(ctx, http.MethodPost, "import", map[string]any{"project": abs, "apply": true, "passphrase": pass}, &res)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "  ✔ moved %d key(s) into 1Key: %s; rewrote %s\n", len(res.Imported), strings.Join(res.Imported, ", "), strings.Join(res.Files, ", "))
			if res.Warning != "" {
				fmt.Fprintln(stdout, "  ! "+res.Warning)
			}
			fmt.Fprintln(stdout, "    Consider rotating those keys at the provider: they were stored in plain text.")
			problems -= len(res.Plan)
		} else if !*fix && movable > 0 {
			fmt.Fprintln(stdout, "    See the plan with: 1key doctor "+proj+" --fix")
		}
	}
	if problems <= 0 {
		fmt.Fprintln(stdout, "All good.")
		return nil
	}
	return errors.New("doctor found problems (see above)")
}
