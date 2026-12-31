package sqlite

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql/driver"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func checkpointExtent(end string, count int64) sqlStep {
	step := readSQL("WHERE accepted_at < ?", count, count)
	step.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != 1 || args[0].Value != end {
			t.Fatalf("expected exclusive cutoff %s, got %v", end, args)
		}
	}
	return step
}

func TestCheckpointSQLDailyBoundaries(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(c protocol.Checkpoint) ([]byte, error) {
		return ed25519.Sign(private, protocol.CheckpointMessage(c)), nil
	}
	// The server is already on March 2 locally, but March 1 UTC is still open.
	now := time.Date(2024, 3, 2, 0, 45, 11, 123, time.FixedZone("local", 3600))
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	const identity = "FROM registry_identity"
	const latest = "ORDER BY checkpoint_date DESC"
	const selectChain = "FROM checkpoints ORDER BY checkpoint_date"
	creation := readSQL(identity, "2024-02-28T23:59:59Z")
	first := checkpointExtent("2024-02-29T00:00:00Z", 0)
	second := checkpointExtent("2024-03-01T00:00:00Z", 2)
	head := readSQL("WHERE ledger_index = ?", "ledger-head")
	insert := writeSQL("INSERT INTO checkpoints")
	create := []sqlStep{begin, creation, readSQL(latest), first, insert, second, head, insert, commit}
	finalize := func(t *testing.T, s *Store) ([]store.CheckpointRecord, error) {
		return s.FinalizeCompletedCheckpoints(t.Context(), now, "registry", "key", sign)
	}
	records, err := finalize(t, scriptedStore(t, create...))
	if err != nil || len(records) != 2 {
		t.Fatal(records, err)
	}
	a, b := records[0].Checkpoint, records[1].Checkpoint
	if a.CheckpointDate != "2024-02-28" || a.EntryCount != 0 || a.ThroughLedgerIndex != 0 || a.LedgerHeadHash != protocol.ZeroHash || a.PreviousCheckpointHash != protocol.ZeroHash {
		t.Fatal(a)
	}
	if b.CheckpointDate != "2024-02-29" || b.EntryCount != 2 || b.ThroughLedgerIndex != 2 || b.LedgerHeadHash != "ledger-head" || b.PreviousCheckpointHash != a.CheckpointHash || b.GeneratedAt != "2024-03-01T23:45:11Z" {
		t.Fatal(b)
	}
	noop := []sqlStep{begin, creation, readSQL(latest, b.CheckpointDate, b.CheckpointHash), commit}
	if got, err := finalize(t, scriptedStore(t, noop...)); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	resumed, err := finalize(t, scriptedStore(t, begin, creation, readSQL(latest, a.CheckpointDate, a.CheckpointHash), second, head, insert, commit))
	if err != nil || !reflect.DeepEqual(resumed, records[1:]) {
		t.Fatal(resumed, err)
	}
	for name, steps := range map[string][]sqlStep{"create": create, "noop": noop} {
		t.Run(name, func(t *testing.T) {
			checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
				got, err := finalize(t, s)
				if len(got) != 0 {
					t.Fatal("uncommitted checkpoints escaped")
				}
				return err
			})
		})
	}
	for name, steps := range map[string][]sqlStep{
		"missing identity": {begin, readSQL(identity), rollback},
		"invalid creation": {begin, readSQL(identity, "bad"), rollback},
		"invalid date":     {begin, creation, readSQL(latest, "2024-02-30", "hash"), rollback},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := finalize(t, scriptedStore(t, steps...)); !errors.Is(err, store.ErrInconsistentState) || len(got) != 0 {
				t.Fatal(got, err)
			}
		})
	}
	s := scriptedStore(t, append(slices.Clone(create[:7]), rollback)...)
	if got, err := s.FinalizeCompletedCheckpoints(t.Context(), now, "registry", "key", func(c protocol.Checkpoint) ([]byte, error) {
		if c.CheckpointDate == b.CheckpointDate {
			return nil, sqlFailure
		}
		return sign(c)
	}); !errors.Is(err, sqlFailure) || len(got) != 0 {
		t.Fatal(got, err)
	}

	values := func(i int) []driver.Value {
		c := records[i].Checkpoint
		return []driver.Value{c.RegistryScope, c.CheckpointDate, c.ThroughLedgerIndex, c.EntryCount, c.LedgerHeadHash, c.PreviousCheckpointHash, c.CheckpointHash, c.GeneratedAt, c.RegistryKeyID, records[i].Signature}
	}
	lookup := readSQL("WHERE checkpoint_date = ?", values(1)...)
	s = scriptedStore(t, lookup, readSQL(lookup.match), sqlStep{match: lookup.match, err: sqlFailure})
	if got, err := s.Checkpoint(t.Context(), b.CheckpointDate); err != nil || !reflect.DeepEqual(got, records[1]) {
		t.Fatal(got, err)
	}
	if _, err := s.Checkpoint(t.Context(), "2024-03-01"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.Checkpoint(t.Context(), a.CheckpointDate); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	verify := func(t *testing.T, steps ...sqlStep) error {
		return scriptedStore(t, steps...).VerifyCheckpoints(t.Context(), public, "key", "registry")
	}
	chain := sqlStep{match: selectChain, rows: [][]driver.Value{values(0), values(1)}}
	if err := verify(t, chain, first, second, head); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		column int
		value  driver.Value
		reason string
	}{
		{"date", 1, "bad", "invalid date"},
		{"gap", 1, "2024-03-01", "date gap"},
		{"key", 8, "other", "key ID"},
		{"scope", 0, "other", "registry scope"},
		{"previous", 5, "other", "previous checkpoint hash"},
		{"digest", 6, "other", "hash verification failed"},
		{"signature", 9, []byte("other"), "signature verification failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := values(1)
			bad[tc.column] = tc.value
			err := verify(t, sqlStep{match: selectChain, rows: [][]driver.Value{values(0), bad}}, first)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(err)
			}
		})
	}
	for name, steps := range map[string][]sqlStep{
		"index":  {chain, first, readSQL(second.match, 2, 0)},
		"count":  {chain, first, readSQL(second.match, 1, 2), head},
		"ledger": {chain, first, second, readSQL(head.match, "different")},
	} {
		t.Run(name, func(t *testing.T) {
			if err := verify(t, steps...); err == nil || !strings.Contains(err.Error(), "completed-day ledger head") {
				t.Fatal(err)
			}
		})
	}
	for _, steps := range [][]sqlStep{
		{{match: selectChain, err: sqlFailure}},
		{{match: selectChain, iterationErr: sqlFailure}},
		{chain, {match: first.match, err: sqlFailure}},
		{chain, first, second, {match: head.match, err: sqlFailure}},
	} {
		if err := verify(t, steps...); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	}
	if err := verify(t, readSQL(selectChain, "bad row")); err == nil || !strings.Contains(err.Error(), "read checkpoint") {
		t.Fatal(err)
	}
}
