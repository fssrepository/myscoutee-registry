package sqlite

import (
	"database/sql/driver"
	"errors"
	"slices"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestLeaderboardSQLBoundary(t *testing.T) {
	const head = "FROM (SELECT 1)"
	step := readSQL(head, 5, "ledger", 12, "audit", 3, "review", 4, "eligibility", 2, "transfer")
	step.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != 1 || args[0].Value != protocol.ZeroHash {
			t.Fatal(args)
		}
	}
	want := store.LeaderboardBoundary{LedgerIndex: 5, LedgerHash: "ledger", AuditIndex: 12, AuditHash: "audit", ReviewIndex: 3, ReviewHash: "review", EligibilityIndex: 4, EligibilityHash: "eligibility", TransferEventIndex: 2, TransferEventHash: "transfer"}
	if got, err := scriptedStore(t, step).LeaderboardBoundary(t.Context()); err != nil || got != want {
		t.Fatal(got, err)
	}
	for _, step := range []sqlStep{{match: head, err: sqlFailure}, readSQL(head, 1, "hash")} {
		if got, err := scriptedStore(t, step).LeaderboardBoundary(t.Context()); err == nil || got != (store.LeaderboardBoundary{}) {
			t.Fatal(got, err)
		}
	}
}

func TestLeaderboardSQLPages(t *testing.T) {
	const (
		where = "FROM weighted_memberships membership"
		date  = "2026-07-28"
	)
	for _, group := range []bool{false, true} {
		for _, after := range []bool{true, false} {
			bounds := []driver.Value{int64(1), int64(2), int64(3), int64(4), int64(5), date, "2026-01", "2026-06"}
			step := readSQL(where, "dep", "unclaimed", "", "dep", "", "unclaimed", 1, 7, 7, "inactive")
			if group {
				bounds = append(bounds, "group")
				step = readSQL(where, "dep", "group", "approved", "active", "transferred", 7, 6)
			}
			cursor := int64(0)
			if after {
				cursor = 1
			}
			want := append(bounds, cursor, int64(9), int64(9), "last", int64(2))
			step.check = func(t *testing.T, args []driver.NamedValue) {
				got := make([]driver.Value, len(args))
				for i, arg := range args {
					got[i] = arg.Value
				}
				if !slices.Equal(got, want) {
					t.Fatalf("bindings %v, want %v", got, want)
				}
			}
			run := func(s *Store) error {
				if group {
					rows, err := s.LeaderboardDeployments(t.Context(), store.LeaderboardDeploymentQuery{
						GroupID: "group", FromPeriod: "2026-01", ThroughPeriod: "2026-06", ThroughAuditIndex: 1, ThroughLedgerIndex: 2, ThroughReviewIndex: 3, ThroughEligibilityIndex: 4, ThroughTransferEventIndex: 5, TransferEffectiveDate: date, Limit: 2, HasAfter: after, AfterWeight: 9, AfterID: "last"})
					if err == nil {
						if len(rows) != 1 || rows[0].MembershipState != "transferred" || rows[0].Weight != 7 || rows[0].SortWeight != 6 {
							t.Fatal(rows)
						}
					} else if rows != nil {
						t.Fatal("partial deployment page")
					}
					return err
				}
				rows, err := s.LeaderboardRows(t.Context(), store.LeaderboardQuery{
					View: "unclaimed", FromPeriod: "2026-01", ThroughPeriod: "2026-06", ThroughAuditIndex: 1, ThroughLedgerIndex: 2, ThroughReviewIndex: 3, ThroughEligibilityIndex: 4, ThroughTransferEventIndex: 5, TransferEffectiveDate: date, Limit: 2, HasAfter: after, AfterWeight: 9, AfterID: "last"})
				if err == nil {
					if len(rows) != 1 || rows[0].RowID != "dep" || rows[0].EligibilityState != "inactive" || rows[0].Weight != 7 {
						t.Fatal(rows)
					}
				} else if rows != nil {
					t.Fatal("partial page")
				}
				return err
			}
			if err := run(scriptedStore(t, step)); err != nil {
				t.Fatal(err)
			}
			step.iterationErr = sqlFailure
			for _, fail := range []sqlStep{step, {match: where, err: sqlFailure}} {
				if err := run(scriptedStore(t, fail)); !errors.Is(err, sqlFailure) {
					t.Fatal(err)
				}
			}
			if err := run(scriptedStore(t, readSQL(where, nil))); err == nil {
				t.Fatal("accepted malformed row")
			}
		}
	}
	if _, err := scriptedStore(t).LeaderboardRows(t.Context(), store.LeaderboardQuery{Limit: 2, View: "unknown"}); err == nil {
		t.Fatal("unsupported view")
	}
}
