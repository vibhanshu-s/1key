package onekey

import (
	"fmt"
	"os"
	"testing"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/procpeer"
)

// The remote address of a private connection names a process, start time
// included. A TCP connection can never have such an address.
func TestCallerNamedBySystem(t *testing.T) {
	self, err := procpeer.Info(os.Getpid())
	if err != nil {
		t.Skip(err)
	}
	if p, err := (osBinder{}).Owner(gateway.Peer{Remote: processAddr(self).String()}); err != nil || p.PID != self.PID {
		t.Fatalf("%+v, %v", p, err)
	}
	for _, bad := range []string{
		processAddr{PID: self.PID, Start: self.Start + 1}.String(), "process:", "process:0:0", "process:-1:5",
		fmt.Sprintf("process:%d", self.PID), fmt.Sprintf("process:%d:x", self.PID), fmt.Sprintf(" process:%d:%d", self.PID, self.Start),
	} {
		if _, err := (osBinder{}).Owner(gateway.Peer{Remote: bad, Local: bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
