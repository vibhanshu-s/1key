//go:build !windows

package browser

import (
	"io"
	"os"
	"os/exec"
	"time"
)

// Find returns an installed Chromium browser, or "".
func Find() string { return firstFile(candidates()) }

// findEdge: only Windows can hold a browser to Microsoft-signed code.
func findEdge() string { return "" }

func candidates() []string {
	return []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge", "/usr/bin/brave-browser",
	}
}

// closeGrace is the time a browser gets to end its helpers itself.
const closeGrace = 3 * time.Second

type unixProc struct{ cmd *exec.Cmd }

func (p unixProc) Wait() error { return p.cmd.Wait() }
func (p unixProc) Kill() error { return p.cmd.Process.Kill() }
func (p unixProc) Pid() int    { return p.cmd.Process.Pid }

func start(exe string, args []string, _, _ bool) (process, io.ReadCloser, io.WriteCloser, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, nil, nil, err
	}
	defer inR.Close()
	defer outW.Close()
	cmd := exec.Command(exe, append([]string{"--remote-debugging-pipe"}, args...)...)
	cmd.ExtraFiles = []*os.File{inR, outW} // the browser reads fd 3 and writes fd 4
	if err := cmd.Start(); err != nil {
		inW.Close()
		outR.Close()
		return nil, nil, nil, err
	}
	return unixProc{cmd}, outR, inW, nil
}
