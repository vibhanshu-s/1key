package egress

// 1Key v1 network-silence test (promise 3): with a fresh install, running
// init, run, add, use, list, status and dashboard WITHOUT any proxied agent
// call must produce zero outbound connections. The release binary is built
// (no test tags) and the long-running `1key run` process's OS socket table is
// sampled continuously; only loopback listeners and loopback<->loopback
// connections (CLI and browser talking to the local control API) are allowed.
// Short-lived CLI processes are additionally run with HTTP(S)_PROXY pointed at
// a local trap listener that must see zero connections.

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func isLoopbackConn(e socketEntry) bool {
	if !strings.EqualFold(e.Proto, "TCP") {
		return false
	}
	lh, _, ok1 := splitAddrHostPort(e.Local)
	rh, _, ok2 := splitAddrHostPort(e.Remote)
	return ok1 && ok2 && isLoopbackHost(lh) && isLoopbackHost(rh)
}

func TestOneKeyNetworkSilence_PRVR01(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the 1key binary")
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no socket observer on this OS")
	}
	root := moduleRoot(t)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "1key")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/1key")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build 1key: %v\n%s", err, out)
	}

	// Trap: any client honouring proxy env vars would connect here.
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	var trapped atomic.Int32
	go func() {
		for {
			c, err := trap.Accept()
			if err != nil {
				return
			}
			trapped.Add(1)
			c.Close()
		}
	}()
	env := freshInstallEnv(t, tmp)
	env = setEnv(env, "ONEKEY_HOME", filepath.Join(tmp, "onekey-home"))
	env = setEnv(env, "HTTPS_PROXY", "http://"+trap.Addr().String())
	env = setEnv(env, "HTTP_PROXY", "http://"+trap.Addr().String())
	env = setEnv(env, "ALL_PROXY", "http://"+trap.Addr().String())
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	port := pl.Addr().(*net.TCPAddr).Port
	pl.Close()
	pass := "silence-test-passphrase"
	run := func(stdin string, args ...string) string {
		t.Helper()
		c := exec.Command(bin, args...)
		c.Env = env
		c.Stdin = strings.NewReader(stdin)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("1key %v: %v\n%s", args, err, out)
		}
		return string(out)
	}

	run(pass+"\n"+pass+"\n", "init", "--port", fmt.Sprint(port))
	daemon := exec.Command(bin, "run")
	daemon.Env = env
	daemon.Stdin = strings.NewReader(pass + "\n")
	out := &lockedBuffer{}
	daemon.Stdout, daemon.Stderr = out, out
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Process.Kill(); _, _ = daemon.Process.Wait() }()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(out.String(), "is running") {
		if time.Now().After(deadline) {
			t.Fatalf("1key run did not start:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	var mu sync.Mutex
	var violations []socketEntry
	samples, listeners := 0, 0
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			entries, err := listProcessSockets(daemon.Process.Pid)
			mu.Lock()
			if err == nil {
				samples++
				for _, e := range entries {
					switch {
					case isAllowedListener(e):
						listeners++
					case isLoopbackConn(e):
					default:
						violations = append(violations, e)
					}
				}
			}
			mu.Unlock()
			select {
			case <-stop:
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()

	run(pass+"\nsk-silence-test-not-a-real-key-000000\n", "add", "openai")
	proj := filepath.Join(tmp, "proj")
	_ = os.MkdirAll(proj, 0o755)
	run(pass+"\n", "use", proj)
	run("", "list")
	run("", "list", "--placeholders")
	run("", "status")
	dash := run(pass+"\n", "dashboard")
	// Open the dashboard like a browser would (loopback only).
	var link string
	sc := bufio.NewScanner(strings.NewReader(dash))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, "http://127.0.0.1:") {
			link = l
		}
	}
	if link == "" {
		t.Fatalf("no dashboard link in: %s", dash)
	}
	jarClient := &http.Client{Transport: &http.Transport{Proxy: nil}}
	if resp, err := jarClient.Get(link); err == nil {
		resp.Body.Close()
	} else {
		t.Fatalf("open dashboard: %v", err)
	}
	time.Sleep(time.Second) // a few more idle samples
	close(stop)
	<-done

	mu.Lock()
	defer mu.Unlock()
	if samples < 3 || listeners == 0 {
		t.Fatalf("socket observer saw %d samples / %d listener rows; test would pass vacuously", samples, listeners)
	}
	if len(violations) > 0 {
		t.Fatalf("1key made non-loopback network activity with no proxied call: %+v", violations)
	}
	if n := trapped.Load(); n != 0 {
		t.Fatalf("%d connection(s) to the proxy-env trap: something honoured HTTP(S)_PROXY", n)
	}
	t.Logf("network silence OK: %d samples, only loopback listeners/connections, 0 proxy-trap hits", samples)
}
