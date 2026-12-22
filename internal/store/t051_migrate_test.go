package store

// dedicated Migrate integration tests: a stale or malformed manifest
// fails closed before SQLite opens/migrates, and a successful migration
// refreshes the manifest for the migrated DB.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func t051MakeOlderSchemaWithStaleManifest(t *testing.T, path string) {
	t.Helper()
	db := schemaRawDB(t, path)
	schemaExec(t, db, "CREATE TABLE t051_migrate_probe(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
	schemaExec(t, db, "INSERT INTO t051_migrate_probe(id, value) VALUES (1, 'keep-me')")
	schemaExec(t, db, "UPDATE _1api_store_meta SET schema_version = 0 WHERE id = 1")
	schemaExec(t, db, "DELETE FROM _1api_schema_migrations")
	if err := db.Close(); err != nil {
		t.Fatalf("close raw schema db after stale mutation: %v", err)
	}
}

func t051AssertMigratedDataAndManifest(t *testing.T, cfg Config, path string) {
	t.Helper()
	fv, sv := schemaVersionRow(t, path)
	if fv != storeFormatVersion || sv != CurrentSchemaVersion {
		t.Fatalf("schema after Migrate = format %d schema %d, want %d/%d", fv, sv, storeFormatVersion, CurrentSchemaVersion)
	}
	count, versions, names := schemaLedgerRows(t, path)
	if count != int(CurrentSchemaVersion) || len(versions) != count || versions[0] != 1 || names[0] != "base" {
		t.Fatalf("ledger after Migrate = count=%d versions=%v names=%v", count, versions, names)
	}
	m := t051ReadManifest(t, t051ManifestPath(path))
	ps, pc := t051PageSizeFromDB(t, path)
	want := t051ExpectedDigest(t, path, ps, pc, int64(len(mustReadFile(t, path))))
	if m.PageSize != ps || m.PageCount != pc || m.Digest != want {
		t.Fatalf("manifest not refreshed for migrated DB: %+v page=%d count=%d", m, ps, pc)
	}
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open after Migrate: %v", err)
	}
	if got := s.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
		_ = s.Close()
		t.Fatalf("state after Migrate = %s, want verified", got)
	}
	if err := s.IntegrityCheck(context.Background()); err != nil {
		_ = s.Close()
		t.Fatalf("IntegrityCheck after Migrate: %v", err)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM t051_migrate_probe WHERE id = 1"); got != 1 {
		_ = s.Close()
		t.Fatalf("user data lost after Migrate: count=%d", got)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close after Migrate: %v", err)
	}
}

func TestT051MigrateVerifiesAndRefreshesIntegrityManifest(t *testing.T) {
	ctx := context.Background()

	t.Run("stale manifest refuses migrate", func(t *testing.T) {
		dir := t.TempDir()
		cfg, path := t051SeedStore(t, dir, "1api.db", 4)
		t051MakeOlderSchemaWithStaleManifest(t, path)
		manifestBytes := mustReadFile(t, t051ManifestPath(path))
		dbBytes := mustReadFile(t, path)
		before := faultDirSnapshot(t, dir)

		err := Migrate(ctx, cfg)
		if err == nil || !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("Migrate with stale manifest = %v, want ErrStoreIntegrityMismatch wrapping ErrStoreCorrupt", err)
		}
		t051AssertSafeError(t, err, dir)
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
		if !bytes.Equal(dbBytes, mustReadFile(t, path)) || !bytes.Equal(manifestBytes, mustReadFile(t, t051ManifestPath(path))) {
			t.Fatal("refused Migrate modified db or manifest")
		}
		if _, sv := schemaVersionRow(t, path); sv != 0 {
			t.Fatalf("refused Migrate changed schema_version to %d", sv)
		}
	})

	t.Run("malformed manifest refuses migrate then absent manifest allows and refresh", func(t *testing.T) {
		dir := t.TempDir()
		cfg, path := t051SeedStore(t, dir, "1api.db", 4)
		t051MakeOlderSchemaWithStaleManifest(t, path)
		malformed := []byte(`{"format_version":1,"algorithm":"sha256"`)
		if err := os.WriteFile(t051ManifestPath(path), malformed, 0o600); err != nil {
			t.Fatal(err)
		}
		dbBytes := mustReadFile(t, path)
		before := faultDirSnapshot(t, dir)

		err := Migrate(ctx, cfg)
		if err == nil || !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("Migrate with malformed manifest = %v, want ErrStoreIntegrityMismatch wrapping ErrStoreCorrupt", err)
		}
		t051AssertSafeError(t, err, dir)
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
		if !bytes.Equal(dbBytes, mustReadFile(t, path)) || !bytes.Equal(malformed, mustReadFile(t, t051ManifestPath(path))) {
			t.Fatal("refused Migrate modified db or malformed manifest")
		}
		if _, sv := schemaVersionRow(t, path); sv != 0 {
			t.Fatalf("refused Migrate changed schema_version to %d", sv)
		}

		// Absent manifest is allowed (documented upgrade/downgrade residual);
		// explicit Migrate succeeds and writes a fresh manifest for the new DB.
		t051RemoveManifest(t, path)
		if err := Migrate(ctx, Config{Path: path, BusyTimeout: time.Second}); err != nil {
			t.Fatalf("Migrate with absent manifest: %v", err)
		}
		t051AssertMigratedDataAndManifest(t, cfg, path)
	})
}
