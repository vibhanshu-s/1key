package main

// Someone downloads a newer 1Key and opens it while the old one still runs,
// which it does with its window closed. Only showing the old one's window would
// look like an update that did not work.

import (
	"context"
	"errors"
	"net/http"

	"1api.local/core/internal/onekey"
)

var errOldStays = errors.New("the 1Key that is running could not be closed. Right-click its icon in the system tray, choose Quit, and open this file again")

// replaceOlder ends an older 1Key that has the data in dir open, if the user
// agrees. Otherwise it stays, and its window is shown as usual.
func replaceOlder(ctx context.Context, dir string) error {
	ri, ok := onekey.ReadRunInfo(dir)
	if !ok {
		return nil
	}
	cl, err := onekey.NewClient(ri)
	if err != nil || !cl.Ping(ctx) {
		return nil
	}
	var st struct {
		Version string `json:"version"`
	}
	if cl.Do(ctx, http.MethodGet, "status", nil, &st) != nil || !onekey.NewerVersion(onekey.Version, st.Version) {
		return nil
	}
	if !userAgrees("1Key " + st.Version + " is still running. Close it and open 1Key " + onekey.Version + "?\n\nWhat you saved stays. You enter your passphrase again. Agents and projects that are using 1Key are interrupted.") {
		return nil
	}
	// Locked, it has nothing left to write.
	if cl.Do(ctx, http.MethodPost, "lock", nil, nil) != nil || endOneKey(ri.PID) != nil {
		return errOldStays
	}
	return nil
}
