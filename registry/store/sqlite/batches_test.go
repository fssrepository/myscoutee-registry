package sqlite

import (
	"database/sql/driver"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	nonceLookup       = "FROM used_nonces"
	idempotencyLookup = "FROM idempotency_records"
	identityLookup    = "FROM registry_identity"
	finalizedLookup   = "FROM checkpoints"
	ledgerLookup      = "ORDER BY ledger_index DESC"
)

type submissionSQL struct {
	kind, id, payload, hash string
	receipt                 []sqlStep
	submit                  func(*testing.T, *Store) (string, bool, error)
}

func (f submissionSQL) accept(t *testing.T, steps []sqlStep, duplicate bool) {
	t.Helper()
	id, dup, err := f.submit(t, scriptedStore(t, steps...))
	if err != nil || dup != duplicate || id != f.id {
		t.Fatal(id, dup, err)
	}
	checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
		id, dup, err := f.submit(t, s)
		if dup || id != "" {
			t.Errorf("uncommitted %s returned %q", f.kind, id)
		}
		return err
	})
}
func (f submissionSQL) refuse(t *testing.T, steps []sqlStep, want error) {
	t.Helper()
	s := scriptedStore(t, append(slices.Clone(steps), sqlStep{match: "ROLLBACK"})...)
	id, dup, err := f.submit(t, s)
	if !errors.Is(err, want) || dup || id != "" {
		t.Fatalf("got %q duplicate=%v err=%v want %v", id, dup, err, want)
	}
}
func (f submissionSQL) retries(t *testing.T) {
	begin, commit := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}
	used, unused := readSQL(nonceLookup, f.hash), readSQL(nonceLookup)
	prior := readSQL(idempotencyLookup, f.payload, f.kind, f.id)
	t.Run("same nonce", func(t *testing.T) {
		f.accept(t, slices.Concat([]sqlStep{begin, used, prior}, f.receipt, []sqlStep{commit}), true)
	})
	t.Run("fresh nonce", func(t *testing.T) {
		f.accept(t, slices.Concat([]sqlStep{begin, unused, prior}, f.receipt, []sqlStep{writeSQL("INSERT INTO used_nonces"), commit}), true)
	})
	f.refuse(t, []sqlStep{begin, readSQL(nonceLookup, "different")}, store.ErrReplayConflict)
	f.refuse(t, []sqlStep{begin, used, readSQL(idempotencyLookup)}, store.ErrInconsistentState)
	f.refuse(t, []sqlStep{begin, unused, readSQL(idempotencyLookup, "different", f.kind, f.id)}, store.ErrIdempotencyConflict)
	f.refuse(t, []sqlStep{begin, unused, readSQL(idempotencyLookup, f.payload, "other", f.id)}, store.ErrInconsistentState)
	f.refuse(t, []sqlStep{begin, used, prior, readSQL(f.receipt[0].match)}, store.ErrNotFound)
}

func TestRegistrationSQLRetries(t *testing.T) {
	in := store.RegistrationInput{SignerFingerprint: "fingerprint", Nonce: "nonce", IdempotencyKey: "key", PayloadHash: "payload", RequestHash: "request",
		RequestTimestamp: issuedAt, RequestSignature: []byte("signed"), PublicKeyDER: []byte("public"), KeyAlgorithm: "Ed25519", SoftwareVersion: "test",
		CandidateDeploymentID: "deployment", CandidateRegisteredAt: operatorAt, CandidateReceiptSignature: []byte("receipt")}
	row := readSQL("WHERE deployment_id = ?", "deployment", []byte("public"), "fingerprint", "Ed25519", "test", issuedAt, "nonce", "key", []byte("signed"), operatorAt, "payload", []byte("receipt"))
	f := submissionSQL{kind: "deployment", id: in.CandidateDeploymentID, payload: in.PayloadHash, hash: in.RequestHash, receipt: []sqlStep{row}}
	f.submit = func(t *testing.T, s *Store) (string, bool, error) {
		d, dup, err := s.RegisterDeployment(t.Context(), in)
		if err == nil && (d.PublicKeyFingerprint != in.SignerFingerprint || string(d.ReceiptSignature) != "receipt") {
			t.Fatal(d)
		}
		return d.DeploymentID, dup, err
	}
	prefix := []sqlStep{{match: "BEGIN"}, readSQL(nonceLookup), readSQL(idempotencyLookup)}
	suffix := []sqlStep{writeSQL("INSERT INTO used_nonces"), writeSQL("INSERT INTO idempotency_records"), {match: "COMMIT"}}
	const byKey = "WHERE public_key_fingerprint = ?"
	t.Run("register", func(t *testing.T) {
		f.accept(t, slices.Concat(prefix, []sqlStep{readSQL(byKey), writeSQL("INSERT INTO deployments")}, suffix), false)
	})
	t.Run("same identity", func(t *testing.T) {
		existing := row
		existing.match = byKey
		f.accept(t, slices.Concat(prefix, []sqlStep{existing}, suffix), true)
	})
	f.retries(t)
}

func TestBatchSQLWrites(t *testing.T) {
	q := ledgerIntegrityBatchInput("qualified")
	q.Kind, q.RulesetVersion, q.QualifiedMAUCount, q.Revision = protocol.QualifiedMAUKind, protocol.QualifiedMAURuleset, 21, 1
	previous := protocol.Digest([]byte("previous"))
	prefix := []sqlStep{{match: "BEGIN"}, readSQL(nonceLookup), readSQL(idempotencyLookup), readSQL(identityLookup, "2026-07-01T00:00:00Z"), readSQL(finalizedLookup, "2026-07-27")}
	ledger := []sqlStep{readSQL(ledgerLookup, 1, previous, q.RequestTimestamp), writeSQL("INSERT INTO ledger_entries"), readSQL("WHERE ledger_index = ?", previous), writeSQL("INSERT INTO ledger_merkle_nodes")}
	suffix := []sqlStep{writeSQL("INSERT INTO used_nonces"), writeSQL("INSERT INTO idempotency_records"), {match: "COMMIT"}}
	for _, kind := range []string{"monthly", "revenue", "revision"} {
		t.Run(kind, func(t *testing.T) {
			rev := revenueInput()
			var f submissionSQL
			var reads, writes []sqlStep
			failSign := false
			if kind == "monthly" {
				reads = []sqlStep{readSQL("FROM mau_batches")}
				writes = []sqlStep{writeSQL("INSERT INTO ledger_weight_rows"), writeSQL("INSERT INTO mau_batches")}
				f = submissionSQL{kind: "batch", id: q.CandidateBatchID, payload: q.PayloadHash, hash: q.RequestHash, receipt: []sqlStep{
					readSQL("FROM mau_batches b", q.CandidateBatchID, q.DeploymentID, q.IdempotencyKey, q.Kind, q.Period, q.RulesetVersion, q.QualifiedMAUCount, q.CommitmentHash, 1, "", q.PayloadHash, q.AcceptedAt, []byte("receipt"), protocol.Version, q.RegistryScope, 2, protocol.QualifiedMAUEntryType, q.PayloadHash, previous, "entry"),
				}}
				f.submit = func(t *testing.T, s *Store) (string, bool, error) {
					record, dup, err := s.AcceptInstallationBatch(t.Context(), q, func(entry protocol.LedgerEntry, day string) ([]byte, error) {
						if entry.QualifiedMAUCount != 21 || day != q.CheckpointDate || entry.PreviousEntryHash != previous {
							t.Fatal(entry, day)
						}
						if failSign {
							return nil, sqlFailure
						}
						return []byte("receipt"), nil
					})
					if err == nil && (record.QualifiedMAUCount != 21 || record.LedgerEntry.LedgerIndex != 2 || string(record.ReceiptSignature) != "receipt") {
						t.Fatal(record)
					}
					return record.BatchID, dup, err
				}
			} else {
				reads = []sqlStep{readSQL("FROM revenue_batches"), readSQL("FROM revenue_query_rows row", 2, 3, 1, 2, 2, 0, 1)}
				writes = []sqlStep{writeSQL("INSERT INTO revenue_batches"), writeSQL("INSERT INTO revenue_query_rows")}
				if kind == "revision" {
					rev.Revision, rev.SupersedesBatchID = 2, "previous"
					reads[0] = readSQL("FROM revenue_batches", "previous", 1)
					writes[0].check = func(t *testing.T, args []driver.NamedValue) {
						if args[8].Value != int64(2) || args[9].Value != "previous" {
							t.Fatal(args)
						}
					}
				}
				f = submissionSQL{kind: "batch", id: rev.CandidateBatchID, payload: rev.PayloadHash, hash: rev.RequestHash, receipt: []sqlStep{
					readSQL("FROM revenue_batches b", rev.CandidateBatchID, rev.DeploymentID, rev.IdempotencyKey, rev.Kind, rev.Period, rev.Revision, rev.SupersedesBatchID, rev.RulesetVersion, 500, 1, rev.PayloadHash, rev.AcceptedAt, []byte("receipt"), protocol.Version, rev.RegistryScope, 2, protocol.RevenueEntryType, rev.PayloadHash, previous, "entry"),
					readSQL("FROM revenue_query_rows", "EUR", 2, 100, 0, 100, 100, 5, 1),
				}}
				f.submit = func(t *testing.T, s *Store) (string, bool, error) {
					record, dup, err := s.AcceptRevenueBatch(t.Context(), rev, func(entry protocol.LedgerEntry, in store.RevenueBatchInput, count int64, day string) ([]byte, error) {
						if count != 1 || day != rev.CheckpointDate || entry.PreviousEntryHash != previous || in.DeploymentID != rev.DeploymentID {
							t.Fatal(entry, day, count)
						}
						if failSign {
							return nil, sqlFailure
						}
						return []byte("receipt"), nil
					})
					if err == nil && (!reflect.DeepEqual(record.Currencies, rev.Currencies) || record.LedgerEntry.LedgerIndex != 2 || string(record.ReceiptSignature) != "receipt") {
						t.Fatal(record)
					}
					return record.BatchID, dup, err
				}
			}
			f.retries(t)
			f.accept(t, slices.Concat(prefix, reads, ledger, writes, suffix), false)
			f.refuse(t, append(slices.Clone(prefix[:3]), readSQL(identityLookup, operatorAt)), store.ErrAcceptedAtBeforeIdentity)
			f.refuse(t, append(slices.Clone(prefix[:4]), readSQL(finalizedLookup, q.CheckpointDate)), store.ErrAcceptedAtFinalized)
			f.refuse(t, slices.Concat(prefix, reads, []sqlStep{readSQL(ledgerLookup, 1, previous, operatorAt)}), store.ErrAcceptedAtBeforeHead)
			failSign = true
			f.refuse(t, slices.Concat(prefix, reads, ledger[:1]), sqlFailure)
		})
	}
}

func TestBatchSQLRevision(t *testing.T) {
	for _, tc := range []struct {
		name          string
		revision      int64
		supersedes    string
		exists, valid bool
	}{
		{"initial", 1, "", false, true}, {"missing first", 2, "", false, false}, {"orphan", 1, "old", false, false},
		{"next", 2, "old", true, true}, {"skipped", 3, "old", true, false}, {"foreign", 2, "other", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := readSQL("SELECT batch_id, revision")
			if tc.exists {
				prior = readSQL(prior.match, "old", 1)
			}
			tx := scriptedTx(t, prior, prior)
			a := ensureQualifiedMAURevision(t.Context(), tx, store.BatchInput{Kind: protocol.QualifiedMAUKind, Revision: tc.revision, SupersedesBatchID: tc.supersedes})
			b := ensureRevenueRevision(t.Context(), tx, store.RevenueBatchInput{Revision: tc.revision, SupersedesBatchID: tc.supersedes})
			if tc.valid {
				if a != nil || b != nil {
					t.Fatal(a, b)
				}
			} else if !errors.Is(a, store.ErrQualifiedMAURevisionConflict) || !errors.Is(b, store.ErrRevenueRevisionConflict) {
				t.Fatal(a, b)
			}
		})
	}
}

func TestRevenueSQLCapacity(t *testing.T) {
	const active = "FROM revenue_query_rows row"
	for _, tc := range []struct {
		name string
		step sqlStep
		want error
	}{
		{"fraction mismatch", readSQL(active, 3, 1, 0, 1, 1, 0, 1), store.ErrInconsistentState},
		{"negative input persisted", readSQL(active, 2, 1, -1, 1, 1, 0, 1), store.ErrInconsistentState},
		{"corrupt sum", sqlStep{match: active, rows: [][]driver.Value{{2, int64(math.MaxInt64), 0, 1, 1, 0, 1}, {2, 1, 0, 1, 1, 0, 1}}}, store.ErrInconsistentState},
		{"overflow", readSQL(active, 2, int64(math.MaxInt64)-99, 0, 1, 1, 0, 1), store.ErrRevenueAggregateOverflow},
		{"exact maximum", readSQL(active, 2, int64(math.MaxInt64)-100, 0, 1, 1, 0, 1), nil},
		{"interrupted", sqlStep{match: active, iterationErr: sqlFailure}, sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ensureRevenueAggregateCapacity(t.Context(), scriptedTx(t, tc.step), revenueInput()); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
	if err := ensureRevenueAggregateCapacity(t.Context(), scriptedTx(t, readSQL(active, "bad")), revenueInput()); err == nil || !strings.Contains(err.Error(), "scan active revenue") {
		t.Fatal(err)
	}
}

func TestRevenueSQLSummary(t *testing.T) {
	const active = "FROM active_rows"
	const network = "SELECT COALESCE(SUM(row.commission_basis_minor), 0)"
	const counts = "COUNT(DISTINCT batch.deployment_id)"
	for _, tc := range []struct{ name, deployment, group, filter, countFilter string }{
		{"network", "", "", active, counts},
		{"deployment", "dep", "", "AND row.deployment_id = ?", "AND batch.deployment_id = ?"},
		{"group", "", "group", "AND row.deployment_id IN", "AND batch.deployment_id IN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := store.RevenueQuery{Period: "2026-07-27", CurrencyCode: "EUR", DeploymentID: tc.deployment, GroupID: tc.group, FractionDigits: 2}
			rows := readSQL(tc.filter, 2, 2, 1, 1, 100, 10, 90, 90, 4, 2)
			pool := readSQL(network, 10000)
			totals := readSQL(tc.countFilter, 2, 2)
			pool.check = func(t *testing.T, args []driver.NamedValue) {
				if len(args) != 2 || args[0].Value != query.Period || args[1].Value != query.CurrencyCode {
					t.Error("network pool must include all deployments", args)
				}
			}
			got, err := scriptedStore(t, rows, pool, totals).RevenueSummary(t.Context(), query)
			if err != nil || got.DeploymentID != query.DeploymentID || got.GroupID != query.GroupID || got.Period != query.Period || got.CurrencyCode != "EUR" || got.FractionDigits != 2 ||
				got.ActiveBatchCount != 2 || got.DeploymentCount != 2 || got.CurrencyBatchCount != 1 || got.NetworkCommissionPoolMinor != protocol.RevenueCommissionBasisPoints ||
				got.CapturedMinor != 100 || got.RefundedMinor != 10 || got.NetMinor != 90 || got.CommissionBasisMinor != 90 || got.ReportedEstimatedCommissionMinor != 4 || got.PaymentCount != 2 {
				t.Fatal(got, err)
			}
		})
	}
	q := store.RevenueQuery{Period: "2026-07-27", CurrencyCode: "KWD", FractionDigits: 3}
	empty := readSQL(active, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if got, err := scriptedStore(t, empty, readSQL(network, 0), readSQL(counts, 0, 0)).RevenueSummary(t.Context(), q); err != nil || got.FractionDigits != 3 || got.CurrencyBatchCount != 0 {
		t.Fatal(got, err)
	}
	if _, err := scriptedStore(t, readSQL(active, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1)).RevenueSummary(t.Context(), q); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for _, steps := range [][]sqlStep{
		{{match: active, err: sqlFailure}},
		{empty, {match: network, err: sqlFailure}},
		{empty, readSQL(network, 0), {match: counts, err: sqlFailure}},
	} {
		if _, err := scriptedStore(t, steps...).RevenueSummary(t.Context(), q); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	}
}

func TestBatchSQLTimesAndHead(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		creation, accepted string
		want               error
	}{
		{"bad", operatorAt, store.ErrInconsistentState}, {operatorAt, "bad", store.ErrInconsistentState},
		{operatorAt, issuedAt, store.ErrAcceptedAtBeforeIdentity}, {operatorAt, operatorAt, nil},
	} {
		tx := scriptedTx(t, readSQL(identityLookup, tc.creation))
		if err := ensureAcceptedAtAfterRegistryCreation(ctx, tx, tc.accepted); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	if err := ensureAcceptedAtAfterRegistryCreation(ctx, scriptedTx(t, readSQL(identityLookup)), operatorAt); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		day, accepted string
		want          error
	}{
		{"bad", operatorAt, store.ErrInconsistentState}, {"2026-07-28", "bad", store.ErrInconsistentState},
		{"2026-07-28", "2026-07-29T00:00:00Z", nil}, {"2026-07-28", "2026-07-29T00:00:00+01:00", store.ErrAcceptedAtFinalized},
	} {
		tx := scriptedTx(t, readSQL(finalizedLookup, tc.day))
		if err := ensureAcceptedAtAfterCheckpoint(ctx, tx, tc.accepted); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	if err := ensureAcceptedAtNotBeforeHead("bad", operatorAt); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	const count = "COUNT(*) FROM ledger_entries"
	head := readSQL(ledgerLookup, 5, "head", operatorAt)
	s := scriptedStore(t, readSQL(ledgerLookup), head, readSQL(count, 4), sqlStep{match: ledgerLookup, err: sqlFailure}, head, sqlStep{match: count, err: sqlFailure})
	if got, err := s.LedgerHead(ctx); err != nil || got.EntryCount != 0 || got.EntryHash != protocol.ZeroHash {
		t.Fatal(got, err)
	}
	if got, err := s.LedgerHead(ctx); err != nil || got.EntryCount != 4 || got.LedgerIndex != 5 || got.EntryHash != "head" {
		t.Fatal(got, err)
	}
	for range 2 {
		if _, err := s.LedgerHead(ctx); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	}
	for _, step := range []sqlStep{readSQL("FROM revenue_query_rows", "bad"), {match: "FROM revenue_query_rows", iterationErr: sqlFailure}} {
		if rows, err := revenueCurrenciesByBatch(ctx, scriptedStore(t, step).db, "id"); err == nil || rows != nil {
			t.Fatal(rows, err)
		}
	}
}
