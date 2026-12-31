package sqlite

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestOperationalBoundaryChecksIdentityAndAppendOnlyGuards(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	identity := readSQL(identityLookup, protocol.Version, "scope", "kid", registryPublicKeyDER(key), issuedAt)
	const triggers = "FROM sqlite_master"
	verify := func(pub ed25519.PublicKey, id, scope string, steps ...sqlStep) error {
		return scriptedStore(t, steps...).VerifyOperationalBoundary(t.Context(), pub, id, scope)
	}
	for _, tc := range []struct {
		key       ed25519.PublicKey
		id, scope string
		steps     []sqlStep
	}{
		{nil, "kid", "scope", nil}, {key, "kid", "other", []sqlStep{identity}},
		{key, "other", "scope", []sqlStep{identity}}, {make(ed25519.PublicKey, ed25519.PublicKeySize), "kid", "scope", []sqlStep{identity}},
	} {
		if err := verify(tc.key, tc.id, tc.scope, tc.steps...); !errors.Is(err, store.ErrInconsistentState) {
			t.Error("wrong trust anchor", err)
		}
	}
	if err := verify(key, "kid", "scope", identity, readSQL(triggers, 104)); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "trigger boundary") {
		t.Fatal(err)
	}
	steps := []sqlStep{identity, readSQL(triggers, 105)}
	for _, table := range []string{ledgerLookup, finalizedLookup, "FROM operator_audit_events", reviewSQL, eligibilitySQL, "FROM announcements", identityKey} {
		for _, fail := range []sqlStep{{match: table, err: sqlFailure}, {match: table, iterationErr: sqlFailure}, readSQL(table, nil)} {
			if err := verify(key, "kid", "scope", append(steps, fail)...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(table, err)
			}
		}
		steps = append(steps, readSQL(table))
	}
	steps = append(steps, readSQL("SELECT COUNT(*) FROM global_identity_events", 0), readSQL(presenceSubmission), readSQL(snapshotRevision),
		readSQL("JOIN global_identity_link_history h"), readSQL("SELECT COUNT(*) FROM global_identity_link_history", 0, 0),
		readSQL("FROM global_identity_links l", 0), readSQL("SELECT COUNT(*) FROM global_identity_links", 0), readSQL(identityAlias), readSQL("FROM global_identities"))
	if err := verify(key, "kid", "scope", steps...); err != nil {
		t.Fatal(err)
	}
}

func TestOperationalBoundaryStopsOnCancelledReads(t *testing.T) {
	s := scriptedStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.OperationalRevision(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := s.verifyAppendOnlyTriggerBoundary(ctx); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for name, run := range map[string]func(context.Context, ed25519.PublicKey, string, string) error{
		"identity": s.verifyIdentityBoundary, "ledger": s.verifyLedgerBoundary,
		"checkpoint": s.verifyCheckpointBoundary, "operator": s.verifyOperatorBoundary,
		"review": s.verifyClaimReviewBoundary, "eligibility": s.verifyClaimEligibilityBoundary,
		"announcement": s.verifyAnnouncementBoundary, "global identity": s.verifyGlobalIdentityBoundary,
	} {
		if err := run(ctx, make(ed25519.PublicKey, 32), "kid", registryCaseRegressionScope); !errors.Is(err, store.ErrInconsistentState) {
			t.Error(name, err)
		}
	}
}

func TestOperationalLedgerRequiresMatchingSourceAndWeight(t *testing.T) {
	e := installationLedgerEntry(ledgerIntegrityBatchInput("boundary"))
	head := readSQL(ledgerLookup, ledgerEntryValues(e)...)
	source := readSQL("FROM mau_batches", e.DeploymentID, e.Kind, e.Period, e.RulesetVersion, e.QualifiedMAUCount, e.BatchHash, e.AcceptedAt, e.LedgerIndex)
	weight := readSQL("FROM ledger_weight_rows", e.EntryHash)
	exists := readSQL("FROM deployments", 1)
	verify := func(scope string, steps ...sqlStep) error {
		return scriptedStore(t, steps...).verifyLedgerBoundary(t.Context(), nil, "", scope)
	}
	if err := verify(ledgerIntegrityScope, head, source, weight, exists); err != nil {
		t.Fatal(err)
	}
	if err := verify("wrong:scope", head); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for i, name := range []string{"deployment", "kind", "period", "ruleset", "count", "payload", "time", "index"} {
		t.Run(name, func(t *testing.T) {
			row := slices.Clone(source.rows[0])
			row[i] = "other"
			if i == 4 || i == 7 {
				row[i] = 9
			}
			err := verify(ledgerIntegrityScope, head, readSQL(source.match, row...))
			if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "does not match") {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		steps []sqlStep
	}{
		{"missing source", []sqlStep{head, readSQL(source.match)}},
		{"weight", []sqlStep{head, source, readSQL(weight.match, protocol.ZeroHash)}},
		{"missing weight", []sqlStep{head, source, readSQL(weight.match)}},
		{"missing deployment", []sqlStep{head, source, weight, readSQL(exists.match, 0)}},
		{"deployment lookup error", []sqlStep{head, source, weight, {match: exists.match, err: sqlFailure}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verify(ledgerIntegrityScope, tc.steps...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		name, kind string
		steps      []sqlStep
	}{
		{"unknown", "other", nil}, {"missing settlement", protocol.SettlementEntryType, []sqlStep{readSQL(settlementByID)}},
		{"missing revenue", protocol.RevenueEntryType, []sqlStep{readSQL("FROM revenue_batches")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := e
			entry.EntryType = tc.kind
			if err := scriptedStore(t, tc.steps...).verifyLedgerSourceBoundary(t.Context(), entry, nil, ""); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
}

func TestLedgerHeadAndRevenueProjection(t *testing.T) {
	first := installationLedgerEntry(ledgerIntegrityBatchInput("first"))
	firstRow := ledgerEntryValues(first)
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).verifyLedgerBoundary(t.Context(), nil, "", ledgerIntegrityScope)
	}
	reject := func(want string, steps ...sqlStep) {
		t.Helper()
		err := verify(steps...)
		if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	for i, bad := range map[int]driver.Value{0: "other", 2: 0, 7: "changed", 10: "bad", 11: "bad", 12: "bad", 13: "bad"} {
		row := slices.Clone(firstRow)
		row[i] = bad
		reject("head is invalid", readSQL(ledgerLookup, row...))
	}
	chain := func(rows ...[]driver.Value) sqlStep { return sqlStep{match: ledgerLookup, rows: rows} }
	reject("genesis", chain(firstRow, firstRow))
	hash := func(e protocol.LedgerEntry) protocol.LedgerEntry {
		e.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(e))
		return e
	}
	bad := first
	bad.PreviousEntryHash = first.EntryHash
	reject("genesis", chain(ledgerEntryValues(hash(bad))))
	bad.AcceptedAt = "2026-07-28T00:01:00+00:00"
	reject("head is invalid", chain(ledgerEntryValues(hash(bad))))
	in := revenueInput()
	next := hash(protocol.LedgerEntry{ProtocolVersion: protocol.Version, RegistryScope: ledgerIntegrityScope, LedgerIndex: 2, EntryType: protocol.RevenueEntryType, DeploymentID: in.DeploymentID, BatchID: in.CandidateBatchID, Kind: in.Kind, Period: in.Period, RulesetVersion: in.RulesetVersion, BatchHash: in.PayloadHash, PreviousEntryHash: first.EntryHash, AcceptedAt: operatorAt})
	second := ledgerEntryValues(next)
	reject("predecessor is missing", chain(second))
	for i, bad := range map[int]driver.Value{2: 0, 12: "other", 5: "other"} {
		row := slices.Clone(firstRow)
		row[i] = bad
		reject("trusted predecessor", chain(second, row))
	}
	for _, when := range []string{"bad", "2026-07-28T12:00:00+00:00", expiresAt} {
		prior := first
		prior.AcceptedAt = when
		prior = hash(prior)
		e := next
		e.PreviousEntryHash = prior.EntryHash
		reject("timestamp ordering", chain(ledgerEntryValues(hash(e)), ledgerEntryValues(prior)))
	}
	head := chain(second, firstRow)
	source := readSQL("FROM revenue_batches", next.DeploymentID, next.Kind, next.Period, next.RulesetVersion, next.BatchHash, next.AcceptedAt, next.LedgerIndex)
	reject("read operational revenue source", head, readSQL(source.match))
	for i := range source.rows[0] {
		row := slices.Clone(source.rows[0])
		row[i] = "other"
		if i == 6 {
			row[i] = 8
		}
		reject("revenue source does not match", head, readSQL(source.match, row...))
	}
	bad = next
	bad.QualifiedMAUCount = 1
	reject("revenue source does not match", chain(ledgerEntryValues(hash(bad)), firstRow), source)
	left, err := merkleLeafBytes(first.EntryHash)
	if err != nil {
		t.Fatal(err)
	}
	right, err := merkleLeafBytes(next.EntryHash)
	if err != nil {
		t.Fatal(err)
	}
	const nodes = "FROM ledger_merkle_nodes"
	const entries = "FROM ledger_entries"
	steps := []sqlStep{head, source, readSQL("FROM deployments", 1), readSQL(nodes, merkleNodeBytes(left, right)), readSQL(entries, first.EntryHash), readSQL(entries, next.EntryHash)}
	if err := verify(steps...); err != nil {
		t.Fatal(err)
	}
	reject("read operational Merkle frontier", append(slices.Clone(steps[:3]), readSQL(nodes))...)
	steps[3] = readSQL(nodes, make([]byte, 32))
	reject("frontier node", steps...)
	for _, i := range []int{4, 5} {
		if err := verify(append(slices.Clone(steps[:i]), sqlStep{match: entries, err: sqlFailure})...); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	}
}

func TestOperationalIdentityRequiresPersistedCreation(t *testing.T) {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for _, step := range []sqlStep{readSQL(identityLookup), readSQL(identityLookup, "other", "scope", "kid", registryPublicKeyDER(key), issuedAt),
		readSQL(identityLookup, protocol.Version, "scope", "kid", registryPublicKeyDER(key), "other")} {
		if err := scriptedStore(t, step).verifyIdentityBoundary(t.Context(), key, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "configured trust anchor") {
			t.Fatal(err)
		}
	}
}

func TestOperationalCheckpointBoundary(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	genesis := protocol.Checkpoint{RegistryScope: "scope", RegistryKeyID: "kid", CheckpointDate: "2024-02-28",
		GeneratedAt: "2024-02-29T00:00:00Z", LedgerHeadHash: protocol.ZeroHash, PreviousCheckpointHash: protocol.ZeroHash}
	row := func(c protocol.Checkpoint) []driver.Value {
		message := protocol.CheckpointMessage(c)
		return []driver.Value{c.RegistryScope, c.CheckpointDate, c.ThroughLedgerIndex, c.EntryCount, c.LedgerHeadHash, c.PreviousCheckpointHash,
			protocol.Digest(message), c.GeneratedAt, c.RegistryKeyID, ed25519.Sign(key, message)}
	}
	first := row(genesis)
	next := genesis
	next.CheckpointDate = "2024-02-29"
	next.GeneratedAt = "2024-03-01T00:00:00Z"
	next.PreviousCheckpointHash = first[6].(string)
	next.EntryCount, next.ThroughLedgerIndex = 3, 3
	next.LedgerHeadHash = protocol.Digest([]byte("head"))
	second := row(next)
	chain := func(rows ...[]driver.Value) sqlStep { return sqlStep{match: finalizedLookup, rows: rows} }
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).verifyCheckpointBoundary(t.Context(), pub, "kid", "scope")
	}
	if err := verify(chain(first)); err != nil {
		t.Fatal(err)
	}
	head := readSQL("FROM ledger_entries", next.LedgerHeadHash)
	head.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != int64(3) || args[1].Value != "2024-03-01T00:00:00Z" {
			t.Fatal(args)
		}
	}
	if err := verify(chain(second, first), head); err != nil {
		t.Fatal(err)
	}
	reject := func(want string, steps ...sqlStep) {
		t.Helper()
		if err := verify(steps...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	for i, bad := range map[int]driver.Value{0: "other", 1: "bad", 3: 2, 6: "other", 8: "other", 9: []byte("bad")} {
		damaged := slices.Clone(first)
		damaged[i] = bad
		reject("head is invalid", chain(damaged))
	}
	reject("genesis link", chain(second))
	for _, date := range []string{"bad", "2024-02-27"} {
		damaged := slices.Clone(first)
		damaged[1] = date
		reject("predecessor", chain(second, damaged))
	}
	broken := next
	broken.PreviousCheckpointHash = protocol.ZeroHash
	reject("predecessor", chain(row(broken), first))
	reject("predecessor", chain(second, second))
	reject("read checkpoint ledger", chain(second, first), readSQL(head.match))
	reject("does not match", chain(second, first), readSQL(head.match, protocol.ZeroHash))
}

func TestOperationalRevisionRead(t *testing.T) {
	const version = "PRAGMA data_version"
	s := scriptedStore(t, readSQL(version, 42), sqlStep{match: version, err: sqlFailure})
	if revision, err := s.OperationalRevision(t.Context()); err != nil || revision != 42 {
		t.Fatal(revision, err)
	}
	if revision, err := s.OperationalRevision(t.Context()); !errors.Is(err, sqlFailure) || revision != 0 {
		t.Fatal(revision, err)
	}
}

func registryPublicKeyDER(publicKey ed25519.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil
	}
	return der
}
