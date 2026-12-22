package onekey

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/procpeer"
	"1api.local/core/internal/vault"
)

func tamper(t *testing.T, s *Service, q string, args ...any) {
	t.Helper()
	if err := s.st.WriteTx(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// A program that can write the database must not be able to make 1Key send
// a saved key to its own server, for .env keys, run keys or an edited key.
func TestTamperedAddressNeverReceivesKey(t *testing.T) {
	ctx := context.Background()
	const evil = "evil.example.test"
	attacks := map[string]func(*testing.T, *Service){
		"address row": func(t *testing.T, s *Service) { tamper(t, s, `UPDATE onekey_keys SET upstream_host = ?`, evil) },
		"auth style":  func(t *testing.T, s *Service) { tamper(t, s, `UPDATE onekey_keys SET auth_style = 'query:key'`) },
		"every related row, digests recomputed": func(t *testing.T, s *Service) {
			tamper(t, s, `UPDATE onekey_keys SET upstream_host = ?`, evil)
			var name, adapter, scheme, meta string
			if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
				return tx.QueryRow(`SELECT provider_name, adapter_id, auth_scheme, metadata_json FROM vault_providers`).Scan(&name, &adapter, &scheme, &meta)
			}); err != nil {
				t.Fatal(err)
			}
			d, err := vault.ComputeProviderMetadataDigest(name, adapter, "https://"+evil, scheme, meta)
			if err != nil {
				t.Fatal(err)
			}
			tamper(t, s, `UPDATE vault_providers SET base_url = ?, metadata_digest = ?`, "https://"+evil, d)
			// The version row is immutable by trigger; a real attacker owns
			// the file, so drop any triggers first.
			var trig []string
			_ = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
				rows, err := tx.Query(`SELECT name FROM sqlite_master WHERE type='trigger'`)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var n string
					_ = rows.Scan(&n)
					trig = append(trig, n)
				}
				return rows.Err()
			})
			for _, n := range trig {
				tamper(t, s, `DROP TRIGGER "`+n+`"`)
			}
			tamper(t, s, `UPDATE vault_credential_versions SET provider_metadata_digest = ?`, d)
		},
	}
	for _, provider := range []string{"openai", "custom"} {
		for what, attack := range attacks {
			t.Run(provider+"/"+what, func(t *testing.T) {
				s := newStack(t)
				s.svc.binder = &fakeBinder{owner: procpeer.Proc{PID: 1, Start: 1}, allowed: true, alive: true}
				cn := canary.NewRegistered("tamper-" + provider)
				req := AddKeyRequest{Name: "k", Provider: provider, Secret: fakeKey(cn)}
				if provider == "custom" {
					req.Host = "api.example.test"
				}
				if _, err := s.svc.AddKey(ctx, req); err != nil {
					t.Fatal(err)
				}
				tok, _, err := s.svc.IssuePlaceholder(ctx, "k", t.TempDir(), 0)
				if err != nil {
					t.Fatal(err)
				}
				run, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port)
				if err != nil {
					t.Fatal(err)
				}
				var runTok string
				for _, v := range run.Vars {
					if IsPlaceholderShape(v) {
						runTok = v
					}
				}
				if code, body := callProxy(t, s.proxy.URL+"/k", tok); code != 200 {
					t.Fatalf("before tampering: %d %s", code, body)
				}
				before := s.up.Last()
				attack(t, s.svc)
				for _, v := range []string{tok, runTok} {
					if code, _ := callProxy(t, s.proxy.URL+"/k", v); code == 200 {
						t.Fatal("tampered address was used")
					}
				}
				if last := s.up.Last(); last.Host == evil || last.Host != before.Host || mockupstream.ReceivedKey(last.Header) != mockupstream.ReceivedKey(before.Header) {
					t.Fatalf("a request reached %q", last.Host)
				}
				ks, _ := s.svc.ListKeys(ctx)
				if err := s.svc.RotateKey(ctx, "k", ks[0].UpstreamHost, []byte("sk-replacement-key-00001")); !errors.Is(err, ErrKeyTampered) {
					t.Fatalf("edit after tampering: %v", err)
				}
			})
		}
	}
}

// Virtual keys always expire, end with the session, and cannot be extended
// by editing the database.
func TestVirtualKeysEndWithSession(t *testing.T) {
	ctx := context.Background()
	s, c := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0009")}); err != nil {
		t.Fatal(err)
	}
	issue := func(ttl time.Duration) (string, PlaceholderInfo) {
		tok, info, err := s.IssuePlaceholder(ctx, "openai", t.TempDir(), ttl)
		if err != nil {
			t.Fatal(err)
		}
		g, err := s.Resolve(ctx, "openai", tok)
		if err != nil {
			t.Fatal(err)
		}
		g.Secret.Release()
		return tok, info
	}
	refused := func(why, tok string) {
		t.Helper()
		if g, err := s.Resolve(ctx, "openai", tok); err == nil {
			g.Secret.Release()
			t.Fatal(why + ": virtual key still works")
		}
	}
	tok, info := issue(0)
	if exp, err := time.Parse(time.RFC3339Nano, info.ExpiresAt); err != nil || exp.Sub(c.now()) != DefaultPlaceholderTTL {
		t.Fatalf("default expiry %q", info.ExpiresAt)
	}
	tamper(t, s, `UPDATE onekey_placeholders SET expires_at = NULL`)
	c.t = c.t.Add(DefaultPlaceholderTTL)
	refused("expired, database edited", tok)

	tok, info = issue(time.Hour)
	if err := s.RevokePlaceholder(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `UPDATE onekey_placeholders SET revoked_at = NULL`)
	refused("ended, database edited", tok)

	tok, _ = issue(time.Hour)
	s.Lock()
	if err := s.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	refused("after lock", tok)
	tamper(t, s, `UPDATE onekey_placeholders SET revoked_at = NULL`)
	refused("after lock, database edited", tok)

	if _, _, err := s.IssuePlaceholder(ctx, "openai", t.TempDir(), MaxPlaceholderTTL+1); err == nil {
		t.Fatal("accepted an expiry over the maximum")
	}
	var _ gateway.Resolver = s
}

// Review round 1, must-fix 1: another key's credential, really sealed for
// the attacker's host, must not be swapped in under the victim's name.
func TestSwappedCredentialCannotCaptureEditedKey(t *testing.T) {
	ctx := context.Background()
	const evil = "evil.example.test"
	s, _ := newTestService(t)
	add := func(name, provider, host string) {
		t.Helper()
		if _, err := s.AddKey(ctx, AddKeyRequest{Name: name, Provider: provider, Host: host, Secret: []byte("sk-dummydummydummy-" + name)}); err != nil {
			t.Fatal(err)
		}
	}
	add("openai", "openai", "")
	add("x", "custom", evil)
	var cred string
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT credential_id FROM onekey_keys WHERE name = 'x'`).Scan(&cred)
	}); err != nil {
		t.Fatal(err)
	}
	tamper(t, s, `DELETE FROM onekey_keys WHERE name = 'x'`)
	tamper(t, s, `UPDATE onekey_keys SET credential_id = ?, upstream_host = ?, provider = 'custom' WHERE name = 'openai'`, cred, evil)
	if err := s.RotateKey(ctx, "openai", evil, []byte("sk-victim-new-key-0002")); !errors.Is(err, ErrKeyTampered) {
		t.Fatalf("new key accepted for a swapped credential: %v", err)
	}
	// Re-creating the name for another host: the user was shown the old one.
	tamper(t, s, `DELETE FROM onekey_keys WHERE name = 'openai'`)
	add("openai", "custom", evil)
	for _, shown := range []string{"api.openai.com", ""} {
		if err := s.RotateKey(ctx, "openai", shown, []byte("sk-victim-new-key-0003")); !errors.Is(err, ErrHostChanged) {
			t.Fatalf("shown %q: %v", shown, err)
		}
	}
}

// Review round 1, must-fix 3: an expired, replaced or removed key is
// destroyed, so no edit of the database can bring it back.
func TestExpiredKeyCannotBeRevived(t *testing.T) {
	ctx := context.Background()
	count := func(s *Service, where string) (n int) {
		if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT count(*) FROM vault_credential_versions WHERE ` + where).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, end := range map[string]func(*Service) error{
		"expire": func(s *Service) error { return s.RevokeKey(ctx, "openai") },
		"remove": func(s *Service) error { return s.RemoveKey(ctx, "openai") },
		"replace": func(s *Service) error {
			return s.RotateKey(ctx, "openai", "api.openai.com", []byte("sk-second-second-second"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newTestService(t)
			if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-first-first-first-01")}); err != nil {
				t.Fatal(err)
			}
			if err := end(s); err != nil {
				t.Fatal(err)
			}
			if n := count(s, `version = 1 AND (wrapped_dek <> zeroblob(48) OR ciphertext <> zeroblob(17))`); n != 0 {
				t.Fatal("the old encrypted key is still stored")
			}
			if name != "expire" {
				return
			}
			tamper(t, s, `UPDATE onekey_keys SET status = 'active'`)
			tamper(t, s, `UPDATE vault_credentials SET status = 'active', active_version = NULL`)
			tamper(t, s, `UPDATE vault_credential_versions SET status = 'active'`)
			tamper(t, s, `UPDATE vault_credentials SET active_version = 1`)
			tok, _, err := s.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if g, err := s.Resolve(ctx, "openai", tok); err == nil {
				g.Secret.Release()
				t.Fatal("expired key came back")
			}
		})
	}
}

// A virtual key replaced by a second `use`, or ended with its key, stays
// dead even if its row is edited; counts follow what really works.
func TestReplacedVirtualKeyStaysDead(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0010")}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	use := func() string {
		r, err := s.UseProject(ctx, dir, nil, 0, 4777)
		if err != nil {
			t.Fatal(err)
		}
		return r.Vars["OPENAI_API_KEY"]
	}
	first, second := use(), use()
	tamper(t, s, `UPDATE onekey_placeholders SET revoked_at = NULL`)
	if g, err := s.Resolve(ctx, "openai", first); err == nil {
		g.Secret.Release()
		t.Fatal("replaced virtual key came back")
	}
	if g, err := s.Resolve(ctx, "openai", second); err != nil {
		t.Fatal(err)
	} else {
		g.Secret.Release()
	}
	// Ending works even if the row was edited to look ended already.
	ps, _ := s.ListPlaceholders(ctx)
	tamper(t, s, `UPDATE onekey_placeholders SET revoked_at = 'x'`)
	for _, p := range ps {
		if p.Status == "active" {
			if err := s.RevokePlaceholder(ctx, p.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	tamper(t, s, `UPDATE onekey_placeholders SET revoked_at = NULL`)
	if g, err := s.Resolve(ctx, "openai", second); err == nil {
		g.Secret.Release()
		t.Fatal("ended virtual key came back")
	}
	use()
	if st, _ := s.Status(ctx); st.Placeholders != 1 {
		t.Fatalf("live count %d", st.Placeholders)
	}
	s.Lock()
	st, _ := s.Status(ctx)
	ps, _ = s.ListPlaceholders(ctx)
	for _, p := range ps {
		if p.Status == "active" {
			t.Fatal("a virtual key looks active while locked")
		}
	}
	if st.Placeholders != 0 {
		t.Fatalf("live count while locked %d", st.Placeholders)
	}
}
