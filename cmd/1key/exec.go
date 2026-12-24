package main

// Strict mode: `1key exec -- <program>` and `1key wrap <program>`.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"1api.local/core/internal/onekey"
	"1api.local/core/internal/redaction"
)

// exitCodeError makes run() exit with the launched program's own code.
type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("program exited with code %d", int(e)) }

type execFlags struct {
	keys        multiFlag
	expires     *string
	maxRequests *int64
	rate        *int
	ask, hold   *bool // exec only
}

func addExecFlags(fs *flag.FlagSet) *execFlags {
	f := &execFlags{}
	fs.Var(&f.keys, "key", "only give the program this key (repeatable; default: all active keys)")
	f.expires = fs.String("expires", "", "end the run after this long even if the program is still running, e.g. 2h (default 12h, max 7d)")
	f.maxRequests = fs.Int64("max-requests", 0, "stop after this many requests per key (0 = no limit)")
	f.rate = fs.Int("rate", 0, "at most this many requests per minute per key (0 = no limit)")
	return f
}

// splitDashDash separates 1Key's own arguments from the program's.
func splitDashDash(args []string) ([]string, []string, bool) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

// childEnv returns env with every variable named in vars replaced.
func childEnv(env []string, vars map[string]string) []string {
	norm := func(s string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(s)
		}
		return s
	}
	drop := map[string]bool{}
	for k := range vars {
		drop[norm(k)] = true
	}
	out := make([]string, 0, len(env)+len(vars))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name != "" && drop[norm(name)] {
			continue
		}
		out = append(out, kv)
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, k+"="+vars[k])
	}
	return out
}

// askRun gets run keys with the user's permission, given in 1Key.
func askRun(ctx context.Context, cl *onekey.Client, req onekey.RunProject) (res onekey.RunResult, err error) {
	var c struct {
		Agent string `json:"agent"`
	}
	if err := cl.Do(ctx, http.MethodPost, "agent/connect", map[string]string{"name": "1key-exec"}, &c); err != nil {
		return res, err
	}
	defer func() {
		ectx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = cl.Do(ectx, http.MethodPost, "agent/end", map[string]string{"agent": c.Agent}, nil)
	}()
	where := "Answer in the 1Key window"
	if !desktop {
		where = "Answer with `1key allow` in another terminal"
	}
	fmt.Fprintf(stderr, "1key: may %s use %s? %s (waiting up to 5 minutes).\n", req.Project.CommandLine(), strings.Join(req.Project.Keys, ", "), where)
	for end := time.Now().Add(5 * time.Minute); ; {
		err = cl.Do(ctx, http.MethodPost, "agent/run", map[string]any{"agent": c.Agent, "run": req}, &res)
		if err == nil {
			return res, checkVars(res.Vars)
		}
		if err.Error() != onekey.ErrAskPending.Error() || ctx.Err() != nil {
			return res, err
		}
		if time.Now().After(end) {
			return res, errors.New("nobody answered. Start it again when you are at the computer")
		}
	}
}

// checkVars: without the passphrase nothing proves that the real 1Key answered.
// Whatever did may set these variables of the program, and no others.
func checkVars(vars map[string]string) error {
	for k, v := range vars {
		u, err := url.Parse(v)
		here := err == nil && u.Scheme == "http" && u.User == nil && u.Hostname() == "127.0.0.1"
		if !strings.HasSuffix(k, "_API_KEY") && !(strings.HasSuffix(k, "_BASE_URL") && here) {
			return errors.New("what answered is not 1Key, so nothing was started")
		}
	}
	return nil
}

// findProgram returns the full path of what name starts in the folder dir.
func findProgram(dir, name string) (string, error) {
	at := name
	if strings.ContainsAny(name, `/`+string(filepath.Separator)) && !filepath.IsAbs(name) {
		at = filepath.Join(dir, name)
	}
	path, err := exec.LookPath(at)
	if errors.Is(err, exec.ErrDot) {
		return "", fmt.Errorf("%s is in this folder, not on your PATH. If you mean that one, write .%c%s", name, filepath.Separator, name)
	}
	if err == nil {
		path, err = filepath.Abs(path)
	}
	if err != nil {
		return "", errors.New("could not find program " + name + " on your PATH")
	}
	return path, nil
}

func cmdExec(ctx context.Context, args []string) (err error) {
	own, prog, ok := splitDashDash(args)
	fs := newFlags("exec", "exec [--ask] [--key name]... [--expires 2h] [--max-requests N] [--rate N] -- <program> [args...]")
	f := addExecFlags(fs)
	f.ask = fs.Bool("ask", false, "ask for permission in 1Key instead of for the passphrase here (needs --key); for agents")
	f.hold = fs.Bool("hold", false, "wait for Enter at the end, so that the window stays")
	var pos []string
	if ok {
		if pos, err = parseInterleaved(fs, own); err != nil {
			return err
		}
	} else {
		// Without --, 1Key's flags end at the program name; everything after
		// it belongs to the program (1key exec opencode --model x).
		if err := fs.Parse(own); err != nil {
			return err
		}
		prog = fs.Args()
	}
	if *f.hold && !headless() {
		defer func() {
			var code exitCodeError
			if errors.As(err, &code) {
				fmt.Fprintf(stderr, "\nThe program ended with code %d.", int(code))
			} else if err != nil {
				fmt.Fprintf(stderr, "\n1key: %s", redaction.Scrub(err.Error()))
			}
			fmt.Fprint(stderr, "\nPress Enter to close this window.")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}
	if len(pos) > 0 || len(prog) == 0 {
		fs.Usage()
		return errors.New("give the program to run after --, for example: 1key exec -- opencode")
	}
	ttl, err := parseTTL(*f.expires)
	if err != nil {
		return err
	}
	if *f.maxRequests < 0 || *f.rate < 0 {
		return errors.New("--max-requests and --rate must be 0 (no limit) or positive")
	}
	if *f.ask && len(f.keys) == 0 {
		return errors.New("--ask needs to know which key: 1key exec --ask --key openai -- npm run dev")
	}
	dir, err := os.Getwd()
	if err != nil {
		return errors.New("could not find out which folder this is")
	}
	path, err := findProgram(dir, prog[0])
	if err != nil {
		return err
	}
	b, err := openBackend(ctx, false)
	if err != nil {
		return err
	}
	defer b.close()
	if b.cl == nil {
		return errNotRunning
	}
	var res onekey.RunResult
	if *f.ask {
		res, err = askRun(ctx, b.cl, onekey.RunProject{Project: onekey.Project{Folder: dir, Command: prog, Keys: f.keys}, Program: path,
			TTLSeconds: int64(ttl / time.Second), MaxRequests: *f.maxRequests, PerMinute: *f.rate})
	} else if _, err = b.confirmPassphrase(ctx); err != nil {
		return err
	} else {
		err = b.cl.Do(ctx, http.MethodPost, "runs", map[string]any{
			"keys": []string(f.keys), "ttl_seconds": int64(ttl / time.Second), "max_requests": *f.maxRequests,
			"per_minute": *f.rate, "label": strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)),
		}, &res)
	}
	if err != nil {
		return err
	}
	// End the run however we leave (normal exit, error, Ctrl+C). The run
	// also dies on its own once this process is gone.
	defer func() {
		ectx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = b.cl.Do(ectx, http.MethodPost, "runs/"+res.RunID+"/end", nil, nil)
	}()
	fmt.Fprintf(stderr, "1key: %s gets run-only keys for %s (no files written; they stop when it exits).\n",
		filepath.Base(path), strings.Join(res.Keys, ", "))

	cmd := exec.Command(path, prog[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = childEnv(os.Environ(), res.Vars)
	// The console delivers Ctrl+C to the program itself; we just wait.
	if err := cmd.Start(); err != nil {
		return errors.New("could not start " + prog[0])
	}
	// Something that stops `1key exec` (kill, timeout, a service) means the
	// program: pass that on, and leave when it does.
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	defer signal.Stop(term)
	go func() {
		for sig := range term {
			_ = cmd.Process.Signal(sig)
		}
	}()
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code := ee.ExitCode()
		if code < 0 { // killed by a signal
			code = 1
		}
		return exitCodeError(code)
	}
	if err != nil {
		return errors.New("lost track of " + prog[0])
	}
	return nil
}

var progNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// cmdWrap prints a shell function so typing <program> runs it through
// `1key exec`. It changes nothing on disk: you paste it into your profile.
func cmdWrap(ctx context.Context, args []string) error {
	_ = ctx
	fs := newFlags("wrap", "wrap <program> [--key name]... [--expires 2h] [--max-requests N] [--rate N]")
	f := addExecFlags(fs)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || !progNameRE.MatchString(pos[0]) {
		fs.Usage()
		return errors.New("give one program name, for example: 1key wrap opencode")
	}
	name := pos[0]
	self, err := os.Executable()
	if err != nil {
		self = "1key"
	}
	var extra []string
	for _, k := range f.keys {
		extra = append(extra, "--key", k)
	}
	if *f.expires != "" {
		if _, err := parseTTL(*f.expires); err != nil {
			return err
		}
		extra = append(extra, "--expires", *f.expires)
	}
	if *f.maxRequests > 0 {
		extra = append(extra, "--max-requests", fmt.Sprint(*f.maxRequests))
	}
	if *f.rate > 0 {
		extra = append(extra, "--rate", fmt.Sprint(*f.rate))
	}
	var ps, sh []string
	for _, e := range extra {
		ps = append(ps, psQuote(e))
		sh = append(sh, shQuote(e))
	}
	psFlags, shFlags := strings.Join(ps, " "), strings.Join(sh, " ")
	if psFlags != "" {
		psFlags += " "
		shFlags += " "
	}
	fmt.Fprintf(stdout, "Paste this into your shell profile so typing %s always runs it in 1Key strict mode.\n", name)
	fmt.Fprintln(stdout, "1Key changes nothing on disk; you stay in control of your profile.")
	fmt.Fprintln(stdout, "\nPowerShell (add to the file shown by: echo $PROFILE):")
	fmt.Fprintf(stdout, "  function %s { & %s exec %s-- (Get-Command %s -CommandType Application | Select-Object -First 1).Source @args }\n",
		name, psQuote(self), psFlags, psQuote(name))
	fmt.Fprintln(stdout, "\nbash / zsh (add to ~/.bashrc or ~/.zshrc):")
	fmt.Fprintf(stdout, "  %s() { %s exec %s-- \"$(type -P %s 2>/dev/null || whence -p %s)\" \"$@\"; }\n",
		name, shQuote(self), shFlags, shQuote(name), shQuote(name))
	fmt.Fprintln(stdout, "\nKeep `1key run` open in another terminal while you work.")
	return nil
}

func printRuns(runs []onekey.RunStatus) {
	if len(runs) == 0 {
		return
	}
	fmt.Fprintln(stdout, "  Strict-mode runs (memory only):")
	for _, r := range runs {
		lim := ""
		if r.MaxRequests > 0 {
			lim += fmt.Sprintf(" budget %d/%d", r.Used, r.MaxRequests)
		} else {
			lim += fmt.Sprintf(" used %d", r.Used)
		}
		if r.PerMinute > 0 {
			lim += fmt.Sprintf(", %d/min", r.PerMinute)
		}
		fmt.Fprintf(stdout, "    %s  %s (pid %d)  key %s,%s, until %s\n", r.RunID, r.Label, r.PID, r.Key, lim, r.ExpiresAt)
	}
}
