package store

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// MinSQLiteVersion is the minimum acceptable compiled SQLite version.
	MinSQLiteVersion = "3.51.3"

	// PinnedModerncSQLiteVersion is the exact pinned pure-Go SQLite driver
	// version recorded in docs/SBOM.md and go.mod.
	PinnedModerncSQLiteVersion = "v1.64.0"

	// PinnedModerncLibcVersion is the exact pinned modernc.org/libc version
	// required by the driver; it must match the driver's go.mod pin.
	PinnedModerncLibcVersion = "v1.80.1"
)

// checkSQLiteVersion returns ErrSQLiteVersionUnsupported when actual is not a
// valid three-part version or is older than MinSQLiteVersion.
func checkSQLiteVersion(actual string) error {
	got, ok := parseSQLiteVersion(actual)
	if !ok {
		return fmt.Errorf("%w: malformed sqlite_version %q", ErrSQLiteVersionUnsupported, actual)
	}
	min, _ := parseSQLiteVersion(MinSQLiteVersion)
	for i := 0; i < len(min); i++ {
		if got[i] < min[i] {
			return fmt.Errorf("%w: got %s, require >= %s", ErrSQLiteVersionUnsupported, actual, MinSQLiteVersion)
		}
		if got[i] > min[i] {
			return nil
		}
	}
	return nil
}

func parseSQLiteVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, part := range parts {
		if part == "" {
			return out, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
