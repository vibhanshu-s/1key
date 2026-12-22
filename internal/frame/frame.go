// Package frame is the frame of the 1Key window: a title bar with two buttons,
// the icon in the system tray, and a wish to Windows to leave the window out
// of screenshots. The browser's window, which shows the page and takes what is
// typed, lies inside it.
//
// It runs as a process of its own (`1key window`), started by the app. A
// process that owns a window can be made to load other programs' code, so the
// process that holds the keys owns none. The frame never gets a secret.
package frame

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// One line of JSON each way.
type message struct {
	Do     string `json:"do"`
	PID    uint32 `json:"pid,omitempty"`    // take: the browser whose window to hold
	Locked bool   `json:"locked,omitempty"` // state
}

const (
	doTake  = "take"  // hold this browser's window, still unseen
	doShow  = "show"  // bring it to the front
	doHide  = "hide"  // the browser has gone
	doState = "state" // for the tray

	saysReady  = "ready"
	saysTaken  = "taken"
	saysFailed = "failed"
	// Events: what the user wants.
	Closed = "closed" // the close button
	Open   = "open"   // from the tray
	Lock   = "lock"
	Quit   = "quit"
	Lost   = "lost" // another program took the browser's window out of the frame
)

var errFrame = errors.New("the frame of the 1Key window did not answer")

// Frame is the app's side of it.
type Frame struct {
	mu    sync.Mutex
	w     io.WriteCloser
	kill  func() error
	pid   int
	reply chan string
	done  chan struct{}
}

func newFrame(r io.Reader, w io.WriteCloser, pid int, kill func() error, on func(event string)) *Frame {
	f := &Frame{w: w, pid: pid, kill: kill, reply: make(chan string, 4), done: make(chan struct{})}
	events := make(chan string, 16)
	go func() {
		for e := range events {
			on(e)
		}
	}()
	go func() {
		defer close(f.done)
		defer close(events)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			var m message
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			switch m.Do {
			case saysReady, saysTaken, saysFailed:
				select {
				case f.reply <- m.Do:
				default:
				}
			case Closed, Open, Lock, Quit, Lost:
				select {
				case events <- m.Do:
				default: // someone holds a button down
				}
			}
		}
	}()
	return f
}

func (f *Frame) send(m message) {
	b, _ := json.Marshal(m)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, _ = f.w.Write(append(b, '\n'))
}

func (f *Frame) await(ctx context.Context, want string) error {
	for {
		select {
		case got := <-f.reply:
			if got == want {
				return nil
			}
			if got == saysFailed {
				return errFrame
			}
		case <-f.done:
			return errFrame
		case <-ctx.Done():
			return errFrame
		}
	}
}

// Take puts the window of the browser pid into the frame. Show then shows it.
func (f *Frame) Take(ctx context.Context, pid int) error {
	f.send(message{Do: doTake, PID: uint32(pid)})
	return f.await(ctx, saysTaken)
}

func (f *Frame) Show() { f.send(message{Do: doShow}) }
func (f *Frame) Hide() { f.send(message{Do: doHide}) }

// State tells the tray icon whether 1Key is locked.
func (f *Frame) State(locked bool) { f.send(message{Do: doState, Locked: locked}) }

// Done is closed when the frame has gone.
func (f *Frame) Done() <-chan struct{} { return f.done }

// Pid of the frame's process.
func (f *Frame) Pid() int { return f.pid }

// Close ends it. It takes its tray icon away first.
func (f *Frame) Close() {
	f.mu.Lock()
	_ = f.w.Close()
	f.mu.Unlock()
	select {
	case <-f.done:
	case <-time.After(2 * time.Second):
		_ = f.kill()
	}
}
