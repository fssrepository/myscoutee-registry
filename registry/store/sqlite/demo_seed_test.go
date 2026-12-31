package sqlite

import (
	"errors"
	"strings"
	"testing"
)

func TestDemoSeedTransactions(t *testing.T) {
	const version, scope, digest, at = "seed-2", "demo", "hash", "2026-07-28T13:00:00Z"
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	const metadata = "FROM demo_seed_metadata"
	marker := func(state string) sqlStep { return readSQL(metadata, version, scope, digest, state) }
	started, complete := marker(DemoSeedStateStarted), marker(DemoSeedStateComplete)
	counts := readSQL("FROM deployments", 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22)
	expected := DemoSeedExpectedState{Deployments: 2, UsedNonces: 3, IdempotencyRecords: 4, LedgerEntries: 5, MerkleNodes: 6, LedgerWeightRows: 7, MAUBatches: 8, RevenueBatches: 9, RevenueQueryRows: 10, Checkpoints: 11, OperatorAuditEvents: 12, OperatorActionNonces: 13, OperatorNetworkRows: 14, ClaimSubmissions: 15, ClaimReviews: 16, ClaimStatuses: 17, ClaimEligibilityEvents: 18, ClaimEligibilityCurrent: 19, Announcements: 20, RegistryCaseEvents: 21, RegistryCases: 22}
	start := func(t *testing.T, s *Store) (bool, error) {
		return s.BeginDemoSeed(t.Context(), version, scope, digest, at)
	}
	finish := func(t *testing.T, s *Store) error {
		return s.CompleteDemoSeed(t.Context(), version, scope, digest, at, expected)
	}
	for _, tc := range []struct {
		name    string
		steps   []sqlStep
		done    bool
		problem string
	}{
		{"empty", []sqlStep{begin, readSQL(metadata), readSQL("FROM deployments", 0), writeSQL("INSERT INTO demo_seed_metadata"), commit}, false, ""},
		{"resume", []sqlStep{begin, started, commit}, false, ""},
		{"restart", []sqlStep{begin, complete, commit}, true, ""},
		{"populated", []sqlStep{begin, readSQL(metadata), readSQL("FROM deployments", 1), rollback}, false, "populated unmarked"},
		{"invalid", []sqlStep{begin, marker("unknown"), rollback}, false, "invalid state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done, err := start(t, scriptedStore(t, tc.steps...))
			if done != tc.done || !seedErrorMatches(err, tc.problem) {
				t.Fatal(done, err)
			}
			if tc.problem == "" {
				checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
					done, err := start(t, s)
					if done {
						t.Fatal("failed transaction reported completion")
					}
					return err
				})
			}
		})
	}
	for _, tc := range []struct {
		name    string
		steps   []sqlStep
		problem string
	}{
		{"baseline", []sqlStep{begin, started, counts, writeSQL("UPDATE demo_seed_metadata"), commit}, ""},
		{"interactive restart", []sqlStep{begin, complete, commit}, ""},
		{"corrupt state", []sqlStep{begin, marker("unknown"), counts, rollback}, "invalid state"},
		{"unexpected counts", []sqlStep{begin, started, readSQL("FROM deployments", 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23), rollback}, "not exact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := finish(t, scriptedStore(t, tc.steps...)); !seedErrorMatches(err, tc.problem) {
				t.Fatal(err)
			}
			if tc.problem == "" {
				checkTransactionFailures(t, tc.steps, finish)
			}
		})
	}
	for _, field := range []string{"version", "scope", "digest"} {
		t.Run(field, func(t *testing.T) {
			wrong := marker(DemoSeedStateComplete)
			switch field {
			case "version":
				wrong.rows[0][0] = "old"
			case "scope":
				wrong.rows[0][1] = "other"
			case "digest":
				wrong.rows[0][2] = "different"
			}
			done, err := start(t, scriptedStore(t, begin, wrong, rollback))
			if done || !seedErrorMatches(err, "requested seed definition") {
				t.Fatal(done, err)
			}
			if err := finish(t, scriptedStore(t, begin, wrong, rollback)); !seedErrorMatches(err, "completed seed definition") {
				t.Fatal(err)
			}
		})
	}
}

func seedErrorMatches(err error, problem string) bool {
	if problem == "" {
		return err == nil
	}
	return err != nil && strings.Contains(err.Error(), problem)
}

func TestQualifiedMAUBoundary(t *testing.T) {
	for _, n := range []int64{0, 1, 2} {
		s := scriptedStore(t, readSQL("WHERE deployment_id = ? AND period = ? AND kind = 'monthly-qmau'", n))
		if ok, err := s.HasQualifiedMAU(t.Context(), "deployment", "2026-07"); err != nil || ok != (n > 0) {
			t.Fatal(ok, err)
		}
	}
	s := scriptedStore(t, sqlStep{match: "FROM mau_batches", err: sqlFailure})
	if ok, err := s.HasQualifiedMAU(t.Context(), "deployment", "2026-07"); ok || !errors.Is(err, sqlFailure) {
		t.Fatal(ok, err)
	}
}
