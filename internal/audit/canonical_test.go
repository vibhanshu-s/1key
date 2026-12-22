package audit

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestGenesisHashVector(t *testing.T) {
	want := "3d30efd509a379af76d0f086954350822dc28a298bdea0bbec988630a8eae3bc"
	got := hex.EncodeToString(GenesisHash[:])
	if got != want {
		t.Fatalf("GenesisHash = %s, want %s", got, want)
	}
}

func TestRowHashAndSigningMessageVectors(t *testing.T) {
	row := Row{
		Seq:        1,
		Timestamp:  "2026-12-16T00:00:00Z",
		EventType:  "test_event",
		Actor:      "tester",
		ScopeOrg:   "org-1",
		Purpose:    "test",
		Details:    "{}",
		PrevHash:   GenesisHash,
		SigAlg:     AlgorithmEd25519,
		KeyVersion: 1,
	}

	hash, err := ComputeRowHash(row)
	if err != nil {
		t.Fatalf("ComputeRowHash: %v", err)
	}
	wantHash := "ffc65e4218c356016c40f6754df7ee2491cc3d8e7d961e3c84f9986542e80cc8"
	if got := hex.EncodeToString(hash[:]); got != wantHash {
		t.Errorf("row_hash = %s, want %s", got, wantHash)
	}

	row.RowHash = hash
	msg, err := RowSigningMessage(row)
	if err != nil {
		t.Fatalf("RowSigningMessage: %v", err)
	}
	wantMsg := "00000011314150492d61756469742d7369672d7631" +
		"000000080000000000000001" +
		"00000020ffc65e4218c356016c40f6754df7ee2491cc3d8e7d961e3c84f9986542e80cc8" +
		"000000080000000000000001" +
		"0000000745643235353139"
	if got := hex.EncodeToString(msg); got != wantMsg {
		t.Errorf("signing message = %s, want %s", got, wantMsg)
	}
	if !bytes.HasPrefix(msg, []byte{0, 0, 0, 17}) || !strings.Contains(string(msg), SigDomainLabel) {
		t.Errorf("signing message does not carry length-prefixed domain label %q", SigDomainLabel)
	}

	// Every row field covered by row_hash must change the hash.
	tamperCases := map[string]func(*Row){
		"seq":        func(r *Row) { r.Seq = 2 },
		"timestamp":  func(r *Row) { r.Timestamp = "2026-12-16T00:00:01Z" },
		"event_type": func(r *Row) { r.EventType = "other_event" },
		"actor":      func(r *Row) { r.Actor = "other" },
		"scope_org":  func(r *Row) { r.ScopeOrg = "org-2" },
		"purpose":    func(r *Row) { r.Purpose = "other" },
		"details":    func(r *Row) { r.Details = `{"x":1}` },
		"prev_hash": func(r *Row) {
			r.PrevHash[0] ^= 0xff
		},
	}
	for name, mutate := range tamperCases {
		t.Run(name, func(t *testing.T) {
			changed := row
			mutate(&changed)
			got, err := ComputeRowHash(changed)
			if err != nil {
				t.Fatalf("ComputeRowHash: %v", err)
			}
			if got == hash {
				t.Errorf("row_hash unchanged after mutating %s", name)
			}
		})
	}
}

func TestRowValidationRejectsNonCanonicalFields(t *testing.T) {
	base := Row{
		Seq:       1,
		Timestamp: "2026-12-16T00:00:00Z",
		EventType: "test_event",
		Actor:     "tester",
		ScopeOrg:  "org-1",
		Purpose:   "test",
		Details:   "{}",
		PrevHash:  GenesisHash,
	}
	cases := map[string]func(*Row){
		"seq zero":               func(r *Row) { r.Seq = 0 },
		"empty event type":       func(r *Row) { r.EventType = "" },
		"empty timestamp":        func(r *Row) { r.Timestamp = "" },
		"non UTC timestamp":      func(r *Row) { r.Timestamp = "2026-12-16T00:00:00+01:00" },
		"bad timestamp":          func(r *Row) { r.Timestamp = "not-a-time" },
		"non canonical fraction": func(r *Row) { r.Timestamp = "2026-12-16T00:00:00.000Z" },
		"invalid utf8 actor": func(r *Row) {
			r.Actor = string([]byte{0xff, 0xfe})
		},
		"invalid utf8 details": func(r *Row) {
			r.Details = string([]byte{'a', 0xff})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			row := base
			mutate(&row)
			if _, err := ComputeRowHash(row); err == nil {
				t.Fatalf("ComputeRowHash accepted invalid row (%s)", name)
			}
			if _, err := RowSigningMessage(row); err == nil {
				t.Fatalf("RowSigningMessage accepted invalid row (%s)", name)
			}
		})
	}
}

func TestTimestampNormalizationIsUTC(t *testing.T) {
	loc := time.FixedZone("UTC+2", 2*60*60)
	ts := time.Date(2026, 12, 16, 2, 0, 0, 123000000, loc)
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	signer := &staticSigner{key: key.signingKey()}
	a := mustNewAppender(t, signer)
	row := mustAppend(t, a, st, testEvent(ts, "evt", "actor", "{}"))
	want := "2026-12-16T00:00:00.123Z"
	if row.Timestamp != want {
		t.Errorf("stored timestamp = %q, want %q", row.Timestamp, want)
	}
}
