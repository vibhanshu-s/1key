//go:build !windows && !linux && !darwin

package egress

import "errors"

func listProcessSockets(pid int) ([]socketEntry, error) {
	return nil, errors.New("egress socket capture is implemented for windows, linux and darwin only")
}
