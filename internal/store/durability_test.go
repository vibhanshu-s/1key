package store

// Phase 1 close-out tests for AC-OPS-01 / PT-OPS-01 / ADR-005 durability
// and schema-version evidence (not a true
// power-loss drill).
//
// These tests exercise the existing production store configuration
// (journal_mode=WAL, synchronous=FULL, BEGIN IMMEDIATE, single writer, process
// lock) by killing a real helper subprocess mid-transaction / during a commit
// stream and reopening the store. No production behavior was changed by T044.
//
// Honest limits: killing a process is NOT a power-loss simulation.
// fsync/OS/filesystem durability honesty, VM/block-device fault injection and
// power-cut drills remain NOT RUN/DEFERRED. replaced the zero-length
// DB / corrupt-or-truncated-WAL residual tests with fail-closed expectations:
// Open now refuses those states with ErrStoreCorrupt (see fault_injection_test.go
// and docs/STORE.md). The exact crash-like WAL snapshot still recovers the
// committed row, and the durability/rollback/reopen flows below still pass.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type durabilityChild struct {
	cmd     *exec.Cmd
	lines   chan string
	stdin   io.WriteCloser
	stderr  bytes.Buffer
	waited  bool
	waitErr error
}

func startDurabilityChild(t *testing.T, mode, path string) *durabilityChild {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreDurabilityHelperProcess$")
	cmd.Env = append(os.Environ(),
		"STORE_DURABILITY_HELPER="+mode,
		"STORE_DURABILITY_PATH="+path,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		t.Fatalf("StdoutPipe: %v", err)
	}
	c := &durabilityChild{cmd: cmd, lines: make(chan string, 2048), stdin: stdin}
	cmd.Stderr = &c.stderr
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		t.Fatalf("start durability helper: %v", err)
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			c.lines <- sc.Text()
		}
		close(c.lines)
	}()
	t.Cleanup(func() {
		if !c.waited {
			_ = c.cmd.Process.Kill()
			c.waitErr = c.cmd.Wait()
			c.waited = true
		}
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
	})
	return c
}

func (c *durabilityChild) nextLine(t *testing.T, timeout time.Duration) (string, bool) {
	t.Helper()
	select {
	case line, ok := <-c.lines:
		if !ok {
			return "", false
		}
		if strings.HasPrefix(line, "HELPER_ERROR") {
			t.Fatalf("durability helper reported error: %s (stderr=%s)", line, c.stderr.String())
		}
		return line, true
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for durability helper output (stderr=%s)", c.stderr.String())
		return "", false
	}
}

func (c *durabilityChild) sendLine(t *testing.T, line string) {
	t.Helper()
	if c.stdin == nil {
		t.Fatal("durability helper stdin unavailable")
	}
	if _, err := io.WriteString(c.stdin, line+"\n"); err != nil {
		t.Fatalf("write durability helper stdin: %v (stderr=%s)", err, c.stderr.String())
	}
}

func (c *durabilityChild) killAndWait(t *testing.T) error {
	t.Helper()
	killErr := c.cmd.Process.Kill()
	if killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
		t.Fatalf("kill durability helper: %v", killErr)
	}
	c.waitErr = c.cmd.Wait()
	c.waited = true
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	return c.waitErr
}

// assertWALFrameAligned verifies that a WAL file consists of a header plus a
// whole number of frames and returns its size and frame size. It is used to
// prove that a kill happened at a deterministic frame boundary.
func assertWALFrameAligned(t *testing.T, walPath string) (size, frameSize int64) {
	t.Helper()
	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read WAL %s: %v", walPath, err)
	}
	if len(data) < walHeaderSize {
		t.Fatalf("WAL %s is shorter than its header: %d bytes", walPath, len(data))
	}
	pageSize := int64(binary.BigEndian.Uint32(data[8:12]))
	if pageSize < minSQLitePageSize || pageSize > maxSQLitePageSize || pageSize&(pageSize-1) != 0 {
		t.Fatalf("WAL %s has invalid page size %d", walPath, pageSize)
	}
	frameSize = int64(walFrameHeaderSize) + pageSize
	payload := int64(len(data)) - walHeaderSize
	if payload <= 0 || payload%frameSize != 0 {
		t.Fatalf("WAL %s is not frame-aligned: size=%d frameSize=%d payload=%d", walPath, len(data), frameSize, payload)
	}
	return int64(len(data)), frameSize
}

func durabilitySchema(t *testing.T, s *Store, table string) {
	t.Helper()
	ctx := context.Background()
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, fmt.Sprintf("CREATE TABLE %s(id INTEGER PRIMARY KEY, value TEXT NOT NULL)", table))
		return err
	}); err != nil {
		t.Fatalf("create table %s: %v", table, err)
	}
}

func queryInt(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func queryString(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	var v string
	if err := s.db.QueryRowContext(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func assertBaselineAfterReopen(t *testing.T, s *Store) {
	t.Helper()
	if got := queryString(t, s, "PRAGMA integrity_check"); got != "ok" {
		t.Fatalf("PRAGMA integrity_check after crash recovery = %q, want ok", got)
	}
	if got := queryString(t, s, "PRAGMA journal_mode"); !strings.EqualFold(got, "wal") {
		t.Fatalf("PRAGMA journal_mode after reopen = %q, want wal", got)
	}
	if got := queryInt(t, s, "PRAGMA synchronous"); got != 2 {
		t.Fatalf("PRAGMA synchronous after reopen = %d, want 2 (FULL)", got)
	}
}

// TestDurabilityCrashMidTransactionRollsBackAndKeepsCommitted kills a helper
// process while it has an uncommitted write transaction open after five
// synchronous=FULL committed rows. On reopen: the process lock is released,
// WAL recovery yields integrity_check=ok and baseline pragmas, every
// acknowledged committed row is intact, the uncommitted row is absent and the
// store is usable for new writes.
func TestDurabilityCrashMidTransactionRollsBackAndKeepsCommitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash-mid-tx.db")
	child := startDurabilityChild(t, "crash-mid-tx", path)

	var lines []string
	deadline := time.Now().Add(20 * time.Second)
	for {
		line, ok := child.nextLine(t, time.Until(deadline))
		if !ok {
			t.Fatalf("helper exited before entering the uncommitted transaction; lines=%v stderr=%s", lines, child.stderr.String())
		}
		lines = append(lines, line)
		if line == "IN_TX" {
			break
		}
	}
	for i := 1; i <= 5; i++ {
		want := fmt.Sprintf("COMMITTED %d", i)
		found := false
		for _, line := range lines {
			if line == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("helper did not acknowledge %q before IN_TX; lines=%v", want, lines)
		}
	}
	if !containsLine(lines, "OPENING_UNCOMMITTED_TX") {
		t.Fatalf("helper lines missing OPENING_UNCOMMITTED_TX marker: %v", lines)
	}

	waitErr := child.killAndWait(t)
	if waitErr == nil {
		t.Fatalf("killed helper exited with nil error; expected non-zero termination")
	}

	// The process was killed without Close, so durable WAL frames must remain.
	walInfo, err := os.Stat(path + "-wal")
	if err != nil {
		t.Fatalf("expected WAL file after process kill: %v", err)
	}
	if walInfo.Size() == 0 {
		t.Fatal("WAL file after process kill is empty; committed frames were not exercised in WAL")
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("expected process lock file after process kill: %v", err)
	}

	ctx := context.Background()
	s, err := Open(ctx, Config{Path: path, BusyTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen after process kill failed (lock/WAL recovery): %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	assertBaselineAfterReopen(t, s)

	if got := queryInt(t, s, "SELECT count(*) FROM ledger"); got != 5 {
		t.Fatalf("committed row count after crash = %d, want 5", got)
	}
	for i := 1; i <= 5; i++ {
		got := queryString(t, s, "SELECT value FROM ledger WHERE id = ?", i)
		if want := fmt.Sprintf("committed-%d", i); got != want {
			t.Errorf("committed row %d value = %q, want %q", i, got, want)
		}
	}
	if got := queryInt(t, s, "SELECT count(*) FROM ledger WHERE id = 999999"); got != 0 {
		t.Fatal("uncommitted transaction row survived process kill")
	}

	// Recovery must leave a usable store for subsequent durable writes.
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (6, 'post-recovery')")
		return err
	}); err != nil {
		t.Fatalf("write after crash recovery: %v", err)
	}
	if got := queryString(t, s, "SELECT value FROM ledger WHERE id = 6"); got != "post-recovery" {
		t.Fatalf("post-recovery row = %q, want post-recovery", got)
	}
}

// TestDurabilityCrashDuringCommitStreamLeavesContiguousPrefix kills a helper
// process between acknowledged synchronous=FULL commits. The helper prints
// COMMITTED <n> after WriteTx returns and blocks for an explicit CONTINUE signal
// before starting the next transaction, so the parent kills it at a
// deterministic frame-boundary WAL state (no write in flight). Every
// acknowledged row must exist after reopen; rows must be a contiguous prefix
// with no gaps/corruption; the store must accept new writes.
//
// A separate subtest verifies fail-closed semantics explicitly: a torn
// trailing WAL frame (mid-frame truncation of the killed helper's WAL snapshot,
// simulating a crash/power loss during a WAL write) is refused with
// ErrStoreCorrupt and requires operator recovery (docs/STORE.md). That torn
// case is not silently accepted; the deterministic path above never races it.
func TestDurabilityCrashDuringCommitStreamLeavesContiguousPrefix(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "crash-stream.db")
	child := startDurabilityChild(t, "commit-stream", path)

	const streamed = 3
	acked := 0
	for i := 1; i <= streamed; i++ {
		line, ok := child.nextLine(t, 20*time.Second)
		if !ok {
			t.Fatalf("commit-stream helper exited before COMMITTED %d (stderr=%s)", i, child.stderr.String())
		}
		if want := fmt.Sprintf("COMMITTED %d", i); line != want {
			t.Fatalf("helper line %d = %q, want %q", i, line, want)
		}
		acked = i
		if i < streamed {
			// Only release the next transaction after observing this ack. After
			// the final ack the parent kills without continuing, while the
			// helper is blocked between transactions.
			child.sendLine(t, "CONTINUE")
		}
	}
	waitErr := child.killAndWait(t)
	if waitErr == nil {
		t.Fatalf("killed helper exited with nil error; expected non-zero termination")
	}

	walPath := path + "-wal"
	walInfo, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("expected WAL file after process kill: %v", err)
	}
	if walInfo.Size() == 0 {
		t.Fatal("WAL file after process kill is empty; committed frames were not exercised in WAL")
	}
	walSize, frameSize := assertWALFrameAligned(t, walPath)
	t.Logf("T044/T080 durability: WAL size after deterministic frame-boundary commit-stream kill = %d bytes frame=%d (acked=%d)", walSize, frameSize, acked)
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("expected process lock file after process kill: %v", err)
	}

	// Snapshot the killed helper's db+wal before reopening the source store so
	// the torn-frame subtest observes the exact durable crash WAL.
	tornDir := filepath.Join(t.TempDir(), "torn")
	if err := os.MkdirAll(tornDir, 0o700); err != nil {
		t.Fatalf("create torn dir: %v", err)
	}
	for _, name := range []string{"crash-stream.db", "crash-stream.db-wal"} {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), name))
		if err != nil {
			t.Fatalf("read %s for torn snapshot: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(tornDir, name), data, 0o600); err != nil {
			t.Fatalf("write torn snapshot %s: %v", name, err)
		}
	}
	tornPath := filepath.Join(tornDir, "crash-stream.db")

	t.Run("torn trailing frame fails closed", func(t *testing.T) {
		tornWAL := tornPath + "-wal"
		st, err := os.Stat(tornWAL)
		if err != nil {
			t.Fatalf("stat torn WAL: %v", err)
		}
		if st.Size() <= int64(walHeaderSize)+frameSize {
			t.Fatalf("torn WAL too small to tear mid-frame: %d bytes", st.Size())
		}
		// Remove one byte from the final frame: a mid-frame torn WAL tail.
		if err := os.Truncate(tornWAL, st.Size()-1); err != nil {
			t.Fatalf("truncate torn WAL: %v", err)
		}
		before, err := os.ReadFile(tornWAL)
		if err != nil {
			t.Fatalf("read torn WAL before Open: %v", err)
		}
		s2, err := Open(ctx, Config{Path: tornPath, BusyTimeout: 200 * time.Millisecond})
		if err == nil {
			_ = s2.Close()
			t.Fatal("Open succeeded on torn trailing WAL frame; want fail-closed ErrStoreCorrupt (T046; operator recovery required)")
		}
		if !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("Open torn trailing frame error = %v, want ErrStoreCorrupt", err)
		}
		if !strings.Contains(err.Error(), "truncated mid-frame") {
			t.Fatalf("Open torn trailing frame error = %v, want WAL truncated mid-frame detail", err)
		}
		after, err := os.ReadFile(tornWAL)
		if err != nil {
			t.Fatalf("read torn WAL after refused Open: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("refused Open modified the torn WAL file")
		}
	})

	s, err := Open(ctx, Config{Path: path, BusyTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen after commit-stream kill failed: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	assertBaselineAfterReopen(t, s)

	count := queryInt(t, s, "SELECT count(*) FROM stream")
	maxID := queryInt(t, s, "SELECT COALESCE(MAX(id), 0) FROM stream")
	if count < acked {
		t.Fatalf("after crash: %d rows present, but %d commit(s) were acknowledged durable", count, acked)
	}
	if count != acked {
		t.Fatalf("after deterministic frame-boundary kill: %d rows present, want exactly %d acknowledged commit(s)", count, acked)
	}
	if maxID != count {
		t.Fatalf("after crash: rows are not a contiguous prefix from 1 (count=%d maxID=%d)", count, maxID)
	}
	for id := 1; id <= count; id++ {
		var idGot int
		var value string
		if err := s.db.QueryRowContext(ctx, "SELECT id, value FROM stream WHERE id = ?", id).Scan(&idGot, &value); err != nil {
			t.Fatalf("row %d missing after crash (gap): %v", id, err)
		}
		if idGot != id || !strings.HasPrefix(value, fmt.Sprintf("row-%d-", id)) {
			t.Fatalf("row %d corrupted after crash: id=%d value prefix=%q", id, idGot, value[:min(len(value), 16)])
		}
	}

	// Store remains usable and durable after recovery.
	nextID := maxID + 1
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO stream(id, value) VALUES (?, ?)", nextID, fmt.Sprintf("row-%d-post", nextID))
		return err
	}); err != nil {
		t.Fatalf("insert after crash recovery: %v", err)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM stream"); got != count+1 {
		t.Fatalf("row count after post-recovery insert = %d, want %d", got, count+1)
	}
}

// TestDurabilityCallbackErrorRollsBackPersistedState verifies that a
// WriteTx callback error rolls back an already-executed INSERT and that the
// store remains healthy and reopenable (fail-closed transaction behavior).
func TestDurabilityCallbackErrorRollsBackPersistedState(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Path: filepath.Join(t.TempDir(), "rollback.db"), BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	durabilitySchema(t, s, "ledger")
	err = s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (1, 'rolled-back')"); err != nil {
			return err
		}
		return ErrStoreBusy
	})
	if !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("WriteTx error = %v, want ErrStoreBusy pass-through", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()
	assertBaselineAfterReopen(t, s2)
	if got := queryInt(t, s2, "SELECT count(*) FROM ledger"); got != 0 {
		t.Fatalf("rolled-back row persisted: count=%d, want 0", got)
	}
}

// TestDurabilityCorruptOrTruncatedMainDatabaseFailsClosed verifies that a
// corrupted or truncated main SQLite database file fails closed at Open with
// ErrStoreCorrupt (not silently opened as empty).
func TestDurabilityCorruptOrTruncatedMainDatabaseFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "valid.db")
	if err := Init(ctx, Config{Path: path, BusyTimeout: time.Second}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	durabilitySchema(t, s, "ledger")
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (1, 'one')")
		return err
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read valid db: %v", err)
	}
	if len(valid) == 0 {
		t.Fatal("valid db is empty")
	}

	cases := []struct {
		name  string
		build func(string) error
	}{
		{
			name: "corrupt header",
			build: func(p string) error {
				data := append([]byte(nil), valid...)
				copy(data, []byte("THIS-IS-NOT-A-SQLITE-DATABASE-HEADER"))
				return os.WriteFile(p, data, 0o600)
			},
		},
		{
			name: "truncated main database",
			build: func(p string) error {
				return os.WriteFile(p, valid[:len(valid)/2], 0o600)
			},
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := filepath.Join(dir, fmt.Sprintf("case-%d", i))
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(d, "1api.db")
			if err := tc.build(p); err != nil {
				t.Fatal(err)
			}
			s2, err := Open(ctx, Config{Path: p, BusyTimeout: 200 * time.Millisecond})
			if err == nil {
				_ = s2.Close()
				t.Fatal("Open succeeded on corrupt/truncated database; want fail-closed error")
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open error = %v, want ErrStoreCorrupt", err)
			}
		})
	}
}

// TestDurabilityZeroLengthDatabaseFailsClosed verifies the R-02 fix:
// Open must refuse a zero-length database file (ErrStoreCorrupt) instead of
// treating it as a fresh empty database. The residual behavior (zero-
// length treated as fresh) is no longer accepted.
func TestDurabilityZeroLengthDatabaseFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("write empty db: %v", err)
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: 200 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on zero-length database; want fail-closed ErrStoreCorrupt (T046 R-02)")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open zero-length db error = %v, want ErrStoreCorrupt", err)
	}
	if info, statErr := os.Stat(path); statErr != nil || info.Size() != 0 {
		t.Fatalf("zero-length database file was modified on refused Open: info=%v err=%v", info, statErr)
	}
}

// TestDurabilityCorruptOrTruncatedWALFailsClosed verifies the R-02 fix:
// SQLite must not silently discard a corrupt/truncated/zero-length WAL and
// open the older checkpointed state. Open must pre-validate the WAL and fail
// closed with ErrStoreCorrupt. The residual behavior (WAL discarded,
// uncheckpointed state lost) is no longer accepted.
func TestDurabilityCorruptOrTruncatedWALFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "source.db")
	if err := Init(ctx, Config{Path: path, BusyTimeout: time.Second}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	durabilitySchema(t, s, "ledger")
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (1, 'one')")
		return err
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	// Copy db + wal while the store is open (durable WAL frames not yet
	// checkpointed).
	snapDir := filepath.Join(dir, "snapshot")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source.db", "source.db-wal"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s for snapshot: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, name), data, 0o600); err != nil {
			t.Fatalf("write snapshot %s: %v", name, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st, err := os.Stat(filepath.Join(snapDir, "source.db-wal")); err != nil || st.Size() == 0 {
		t.Fatalf("snapshot WAL missing/empty: err=%v", err)
	}

	copySnapshot := func(name string) string {
		d := filepath.Join(dir, name)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"source.db", "source.db-wal"} {
			data, err := os.ReadFile(filepath.Join(snapDir, f))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, f), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return filepath.Join(d, "source.db")
	}

	// Exact crash-like snapshot recovers the committed row.
	{
		p := copySnapshot("exact")
		s2, err := Open(ctx, Config{Path: p, BusyTimeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatalf("Open crash snapshot: %v", err)
		}
		if got := queryInt(t, s2, "SELECT count(*) FROM ledger"); got != 1 {
			t.Fatalf("crash snapshot row count = %d, want 1", got)
		}
		if got := queryString(t, s2, "PRAGMA integrity_check"); got != "ok" {
			t.Fatalf("crash snapshot integrity_check = %q, want ok", got)
		}
		if err := s2.Close(); err != nil {
			t.Fatalf("Close snapshot: %v", err)
		}
	}

	variants := []struct {
		name     string
		breakWAL func(walPath string) error
	}{
		{
			name: "corrupt WAL header",
			breakWAL: func(walPath string) error {
				f, err := os.OpenFile(walPath, os.O_RDWR, 0)
				if err != nil {
					return err
				}
				defer f.Close()
				_, err = f.WriteAt([]byte("GARBAGE-WAL-HEADER-0123456789"), 0)
				return err
			},
		},
		{
			name: "truncated WAL mid-frame",
			breakWAL: func(walPath string) error {
				st, err := os.Stat(walPath)
				if err != nil {
					return err
				}
				return os.Truncate(walPath, st.Size()/2)
			},
		},
		{
			name: "zero-length WAL",
			breakWAL: func(walPath string) error {
				return os.Truncate(walPath, 0)
			},
		},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			p := copySnapshot("variant-" + strings.ReplaceAll(tc.name, " ", "-"))
			if err := tc.breakWAL(p + "-wal"); err != nil {
				t.Fatalf("break WAL: %v", err)
			}
			s2, err := Open(ctx, Config{Path: p, BusyTimeout: 200 * time.Millisecond})
			if err == nil {
				_ = s2.Close()
				t.Fatalf("Open succeeded with broken WAL (%s); SQLite silently discarded corrupt/truncated WAL (T046 R-02 fail-closed required)", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open with broken WAL (%s) error = %v, want ErrStoreCorrupt", tc.name, err)
			}
		})
	}
}

// TestSchemaVersionPersistenceAcrossReopen exercises the SQLite schema-version
// foundation used by future migrations (PRAGMA user_version + schema survive
// close/reopen with baseline WAL/FULL config). No general migration framework
// exists in internal/store in Phase 1 (deferred; audit owns its own schema
// migration in internal/audit).
func TestSchemaVersionPersistenceAcrossReopen(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Path: filepath.Join(t.TempDir(), "schema.db"), BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE schema_probe(id INTEGER PRIMARY KEY, v TEXT NOT NULL)"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_probe(id, v) VALUES (1, 'v1')"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "PRAGMA user_version = 1")
		return err
	}); err != nil {
		t.Fatalf("initialize schema v1: %v", err)
	}
	if got := queryInt(t, s, "PRAGMA user_version"); got != 1 {
		t.Fatalf("user_version after v1 init = %d, want 1", got)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close v1: %v", err)
	}

	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("reopen v1: %v", err)
	}
	assertBaselineAfterReopen(t, s2)
	if got := queryInt(t, s2, "PRAGMA user_version"); got != 1 {
		t.Fatalf("user_version after reopen = %d, want 1", got)
	}
	if got := queryString(t, s2, "SELECT v FROM schema_probe WHERE id = 1"); got != "v1" {
		t.Fatalf("schema_probe v1 = %q, want v1", got)
	}
	if err := s2.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_probe(id, v) VALUES (2, 'v2')"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "PRAGMA user_version = 2")
		return err
	}); err != nil {
		t.Fatalf("migrate schema to v2: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close v2: %v", err)
	}

	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("reopen v2: %v", err)
	}
	defer func() { _ = s3.Close() }()
	assertBaselineAfterReopen(t, s3)
	if got := queryInt(t, s3, "PRAGMA user_version"); got != 2 {
		t.Fatalf("user_version after v2 reopen = %d, want 2", got)
	}
	if got := queryInt(t, s3, "SELECT count(*) FROM schema_probe"); got != 2 {
		t.Fatalf("schema_probe row count after v2 reopen = %d, want 2", got)
	}
}

func containsLine(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

// TestStoreDurabilityHelperProcess is invoked as a subprocess by the T044
// durability tests above. It is a no-op during normal test runs.
func TestStoreDurabilityHelperProcess(t *testing.T) {
	mode := os.Getenv("STORE_DURABILITY_HELPER")
	if mode == "" {
		return
	}
	path := os.Getenv("STORE_DURABILITY_PATH")
	ctx := context.Background()
	helperFail := func(stage string, err error) {
		fmt.Printf("HELPER_ERROR stage=%s err=%v\n", stage, err)
		os.Exit(2)
	}

	switch mode {
	case "crash-mid-tx":
		cfg := Config{Path: path, BusyTimeout: time.Second}
		if err := Init(ctx, cfg); err != nil {
			helperFail("init", err)
		}
		s, err := Open(ctx, cfg)
		if err != nil {
			helperFail("open", err)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "CREATE TABLE ledger(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
			return err
		}); err != nil {
			helperFail("create-table", err)
		}
		for i := 1; i <= 5; i++ {
			i := i
			if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (?, ?)", i, fmt.Sprintf("committed-%d", i))
				return err
			}); err != nil {
				helperFail("insert-committed", err)
			}
			fmt.Printf("COMMITTED %d\n", i)
		}
		fmt.Println("OPENING_UNCOMMITTED_TX")
		// This transaction is never committed; the parent kills the process
		// after IN_TX is printed.
		err = s.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO ledger(id, value) VALUES (?, ?)", 999999, strings.Repeat("X", 8192)); err != nil {
				return err
			}
			fmt.Println("IN_TX")
			time.Sleep(60 * time.Second)
			return nil
		})
		if err != nil {
			helperFail("uncommitted-tx", err)
		}
		os.Exit(0)

	case "commit-stream":
		cfg := Config{Path: path, BusyTimeout: time.Second}
		if err := Init(ctx, cfg); err != nil {
			helperFail("init", err)
		}
		s, err := Open(ctx, cfg)
		if err != nil {
			helperFail("open", err)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "CREATE TABLE stream(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
			return err
		}); err != nil {
			helperFail("create-table", err)
		}
		stdin := bufio.NewReader(os.Stdin)
		payload := strings.Repeat("P", 512)
		for i := 1; i <= 100000; i++ {
			i := i
			if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO stream(id, value) VALUES (?, ?)", i, fmt.Sprintf("row-%d-%s", i, payload))
				return err
			}); err != nil {
				helperFail("insert-stream", err)
			}
			fmt.Printf("COMMITTED %d\n", i)
			// Block until the parent observes the ack and releases the next
			// transaction; kills then land at a frame boundary.
			if _, err := stdin.ReadString('\n'); err != nil {
				helperFail("continue-read", err)
			}
		}
		os.Exit(0)
	}
}
