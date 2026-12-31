package sqlite

import (
	"context"
	"database/sql/driver"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	ledgerIntegrityScope      = "example:ledger-integrity"
	ledgerIntegrityDeployment = "dep_ledger_integrity_000000000000001"
)

func TestAcceptInstallationBatchWritesLedgerWeightRowInSameTransaction(t *testing.T) {
	in := ledgerIntegrityBatchInput("committed")
	weight := writeSQL("INSERT INTO ledger_weight_rows")
	weight.check = func(t *testing.T, args []driver.NamedValue) {
		want := []driver.Value{int64(1), in.DeploymentID, in.Period, int64(in.Revision), in.RulesetVersion, int64(0), int64(0), in.AcceptedAt, installationLedgerEntry(in).EntryHash}
		if len(args) != len(want) {
			t.Fatal(args)
		}
		for i, v := range want {
			if args[i].Value != v {
				t.Fatalf("weight column %d: got %v, want %v", i, args[i].Value, v)
			}
		}
	}
	steps := []sqlStep{{match: "BEGIN"}, readSQL(nonceLookup), readSQL(idempotencyLookup), readSQL(identityLookup, "2026-07-27T00:00:00Z"),
		readSQL(finalizedLookup), readSQL(ledgerLookup), writeSQL("INSERT INTO ledger_entries"), weight, writeSQL("INSERT INTO mau_batches"),
		writeSQL("INSERT INTO used_nonces"), writeSQL("INSERT INTO idempotency_records"), {match: "COMMIT"}}
	call := func(t *testing.T, s *Store) error {
		record, dup, err := s.AcceptInstallationBatch(t.Context(), in, func(entry protocol.LedgerEntry, day string) ([]byte, error) {
			if entry != installationLedgerEntry(in) || day != in.CheckpointDate {
				t.Fatal(entry, day)
			}
			return []byte("receipt"), nil
		})
		if dup || (err == nil && record.LedgerEntry != installationLedgerEntry(in)) || (err != nil && record.BatchID != "") {
			t.Fatal(record, dup, err)
		}
		return err
	}
	t.Run("matching row is committed with ledger entry", func(t *testing.T) {
		if err := call(t, scriptedStore(t, steps...)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("failed convenience-row insert rolls back ledger append", func(t *testing.T) {
		checkTransactionFailures(t, steps, call)
	})
}

func installationLedgerEntry(in store.BatchInput) protocol.LedgerEntry {
	e := protocol.LedgerEntry{ProtocolVersion: protocol.Version, RegistryScope: in.RegistryScope, LedgerIndex: 1,
		EntryType: protocol.InstallationEntryType, DeploymentID: in.DeploymentID, BatchID: in.CandidateBatchID, Kind: in.Kind,
		Period: in.Period, RulesetVersion: in.RulesetVersion, QualifiedMAUCount: in.QualifiedMAUCount,
		BatchHash: in.PayloadHash, PreviousEntryHash: protocol.ZeroHash, AcceptedAt: in.AcceptedAt}
	e.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(e))
	return e
}

func ledgerEntryValues(e protocol.LedgerEntry) []driver.Value {
	return []driver.Value{e.ProtocolVersion, e.RegistryScope, e.LedgerIndex, e.EntryType, e.DeploymentID, e.BatchID, e.Kind,
		e.Period, e.RulesetVersion, e.QualifiedMAUCount, e.BatchHash, e.PreviousEntryHash, e.EntryHash, e.AcceptedAt}
}

func TestVerifyLedgerWeightRowsDetectsMissingExtraAndMismatchedRows(t *testing.T) {
	const weights = "LEFT JOIN ledger_weight_rows"
	const extra = "FROM ledger_weight_rows w"
	in := ledgerIntegrityBatchInput("audit")
	e := installationLedgerEntry(in)
	valid := []driver.Value{e.LedgerIndex, e.EntryType, e.DeploymentID, e.Period, e.RulesetVersion, e.QualifiedMAUCount, e.AcceptedAt, e.EntryHash,
		e.LedgerIndex, e.DeploymentID, e.Period, in.Revision, e.RulesetVersion, e.QualifiedMAUCount, e.QualifiedMAUCount, 1, e.AcceptedAt, e.EntryHash, in.Revision}
	// The ledger remains intact even when the derived weight table is corrupt.
	check := func(t *testing.T, want string, steps ...sqlStep) {
		t.Helper()
		history := []sqlStep{readSQL(identityLookup, e.RegistryScope), readSQL("FROM ledger_entries", ledgerEntryValues(e)...)}
		s := scriptedStore(t, append(history, steps...)...)
		if err := s.VerifyLedger(t.Context()); err != nil {
			t.Fatalf("authoritative ledger: %v", err)
		}
		err := s.VerifyLedgerWeightRows(t.Context())
		if want == "" {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	check(t, "", readSQL(weights, valid...), readSQL(extra))
	t.Run("missing", func(t *testing.T) {
		row := slices.Clone(valid)
		clear(row[8:18])
		check(t, "no matching ledger weight row", readSQL(weights, row...))
	})
	t.Run("extra", func(t *testing.T) {
		check(t, "no matching ledger entry", readSQL(weights, valid...), readSQL(extra, 2))
	})
	for _, tc := range []struct {
		name   string
		column int
		bad    driver.Value
		want   string
	}{
		{"ledger index", 8, 2, "has ledger index"},
		{"deployment ID", 9, "dep_corrupted", "mismatched deployment ID"},
		{"period", 10, "2026-08", "mismatched period"},
		{"revision", 11, 9, "mismatched revision"},
		{"ruleset version", 12, "corrupted-ruleset", "mismatched ruleset version"},
		{"qualified MAU count", 13, 1, "mismatched qualified MAU count"},
		{"weight numerator", 14, 1, "mismatched weight numerator"},
		{"weight denominator", 15, 2, "mismatched weight denominator"},
		{"accepted at", 16, issuedAt, "mismatched accepted_at"},
		{"source entry hash", 17, protocol.ZeroHash, "mismatched source entry hash"},
		{"batch revision", 18, 9, "mismatched revision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := slices.Clone(valid)
			row[tc.column] = tc.bad
			check(t, tc.want, readSQL(weights, row...))
			row[tc.column] = nil
			want := tc.want
			if tc.column == 8 {
				want = "no matching ledger weight row"
			}
			check(t, want, readSQL(weights, row...))
		})
	}
	for _, kind := range []string{protocol.RevenueEntryType, protocol.SettlementEntryType} {
		row := slices.Clone(valid)
		row[1] = kind
		check(t, "unexpectedly has a weight row", readSQL(weights, row...))
		clear(row[8:])
		check(t, "", readSQL(weights, row...), readSQL(extra))
	}
	row := slices.Clone(valid)
	row[1] = protocol.QualifiedMAUEntryType
	check(t, "", readSQL(weights, row...), readSQL(extra))
	row[1] = "unknown"
	check(t, "unsupported type", readSQL(weights, row...))
	check(t, "scan ledger weight row", readSQL(weights, nil))
	check(t, "iterate ledger weight rows", sqlStep{match: weights, iterationErr: sqlFailure})
	check(t, "find extra ledger weight rows", readSQL(weights, valid...), sqlStep{match: extra, err: sqlFailure})
}

func TestVerifyLedgerSequence(t *testing.T) {
	const ledger = "FROM ledger_entries"
	first := installationLedgerEntry(ledgerIntegrityBatchInput("first"))
	scope := readSQL(identityLookup, first.RegistryScope)
	check := func(want string, steps ...sqlStep) {
		t.Helper()
		err := scriptedStore(t, steps...).VerifyLedger(t.Context())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	check("identity is missing", readSQL(identityLookup))
	check("read ledger chain", scope, sqlStep{match: ledger, err: sqlFailure})
	check("iterate ledger chain", scope, sqlStep{match: ledger, iterationErr: sqlFailure})
	check("scan ledger entry", scope, readSQL(ledger, nil))
	for _, tc := range []struct {
		i    int
		v    driver.Value
		want string
	}{
		{2, 2, "discontinuity"}, {1, "other", "registry scope"}, {11, "bad", "invalid previous hash"},
		{13, "bad", "invalid UTC"}, {13, "2026-07-28T01:00:03+01:00", "invalid UTC"}, {12, "bad", "hash verification failed"},
	} {
		row := ledgerEntryValues(first)
		row[tc.i] = tc.v
		check(tc.want, scope, readSQL(ledger, row...))
	}
	next := first
	next.LedgerIndex++
	next.PreviousEntryHash = first.EntryHash
	next.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(next))
	if err := scriptedStore(t, scope, sqlStep{match: ledger, rows: [][]driver.Value{ledgerEntryValues(first), ledgerEntryValues(next)}}).VerifyLedger(t.Context()); err != nil {
		t.Fatal(err)
	}
	next.AcceptedAt = "2026-07-27T00:00:03Z"
	next.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(next))
	check("non-monotonic", scope, sqlStep{match: ledger, rows: [][]driver.Value{ledgerEntryValues(first), ledgerEntryValues(next)}})
}

func newLedgerIntegrityStore(t *testing.T) *Store {
	t.Helper()
	registryStore, err := Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatalf("open registry SQLite store: %v", err)
	}
	t.Cleanup(func() {
		if err := registryStore.Close(); err != nil {
			t.Errorf("close registry SQLite store: %v", err)
		}
	})

	ctx := context.Background()
	if err := registryStore.EnsureRegistryIdentity(ctx, store.RegistryIdentity{
		ProtocolVersion: protocol.Version,
		RegistryScope:   ledgerIntegrityScope,
		RegistryKeyID:   "registry-key-ledger-integrity",
		PublicKeyDER:    []byte("registry-public-key"),
		CreatedAt:       "2026-07-27T00:00:00Z",
	}); err != nil {
		t.Fatalf("seed registry identity: %v", err)
	}
	signature := make([]byte, 64)
	if _, _, err := registryStore.RegisterDeployment(ctx, store.RegistrationInput{
		SignerFingerprint:         "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Nonce:                     "nonce_registration_ledger_integrity",
		IdempotencyKey:            "idempotency_registration_ledger_integrity",
		PayloadHash:               "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		RequestHash:               "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		RequestTimestamp:          "2026-07-28T00:00:00Z",
		RequestSignature:          signature,
		PublicKeyDER:              []byte("deployment-public-key"),
		KeyAlgorithm:              protocol.KeyAlgorithmEd25519,
		SoftwareVersion:           "test",
		CandidateDeploymentID:     ledgerIntegrityDeployment,
		CandidateRegisteredAt:     "2026-07-28T00:00:01Z",
		CandidateReceiptSignature: signature,
	}); err != nil {
		t.Fatalf("seed deployment: %v", err)
	}
	return registryStore
}

func newLedgerIntegrityStoreWithBatch(t *testing.T) *Store {
	t.Helper()
	registryStore := newLedgerIntegrityStore(t)
	if _, _, err := registryStore.AcceptInstallationBatch(
		context.Background(),
		ledgerIntegrityBatchInput("verification"),
		func(protocol.LedgerEntry, string) ([]byte, error) {
			return make([]byte, 64), nil
		},
	); err != nil {
		t.Fatalf("seed installation batch: %v", err)
	}
	if err := registryStore.VerifyLedger(context.Background()); err != nil {
		t.Fatalf("verify seeded authoritative ledger: %v", err)
	}
	if err := registryStore.VerifyLedgerWeightRows(context.Background()); err != nil {
		t.Fatalf("verify seeded ledger weight row: %v", err)
	}
	return registryStore
}

func ledgerIntegrityBatchInput(suffix string) store.BatchInput {
	return store.BatchInput{
		RegistryScope:       ledgerIntegrityScope,
		Signer:              ledgerIntegrityDeployment,
		Nonce:               "nonce_batch_" + suffix,
		IdempotencyKey:      "idempotency_batch_" + suffix,
		PayloadHash:         "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		RequestHash:         "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		DeploymentID:        ledgerIntegrityDeployment,
		RequestTimestamp:    "2026-07-28T00:00:02Z",
		DeploymentSignature: make([]byte, 64),
		CandidateBatchID:    "batch_ledger_integrity_" + suffix,
		Kind:                protocol.InstallationTestKind,
		Period:              "2026-07",
		RulesetVersion:      protocol.InstallationTestRuleset,
		QualifiedMAUCount:   0,
		CommitmentHash:      "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		AcceptedAt:          "2026-07-28T00:00:03Z",
		CheckpointDate:      "2026-07-28",
	}
}
