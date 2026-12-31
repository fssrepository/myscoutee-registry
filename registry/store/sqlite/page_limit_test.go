package sqlite

import (
	"math"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestPageQueriesRejectInvalidSizes(t *testing.T) {
	f, _ := newExitFixture(t)
	s, ctx := f.store, t.Context()
	for _, limit := range []int{0, -1, math.MaxInt} {
		check := func(err error) {
			t.Helper()
			if err == nil {
				t.Errorf("accepted invalid page size %d", limit)
			}
		}
		_, err := s.OperatorClaims(ctx, store.OperatorClaimQuery{Limit: limit})
		check(err)
		_, err = s.RegistryCases(ctx, store.RegistryCaseQuery{Limit: limit})
		check(err)
		_, err = s.ExitReviews(ctx, store.ExitReviewQuery{Limit: limit})
		check(err)
		_, err = s.ExitAllocations(ctx, store.ExitAllocationQuery{Limit: limit})
		check(err)
		_, err = s.OwnershipTransfers(ctx, store.OwnershipTransferQuery{Limit: limit})
		check(err)
		_, err = s.SettlementHistory(ctx, store.SettlementHistoryQuery{Limit: limit})
		check(err)
		_, err = s.LeaderboardRows(ctx, store.LeaderboardQuery{View: "claimed", Limit: limit})
		check(err)
		_, err = s.LeaderboardDeployments(ctx, store.LeaderboardDeploymentQuery{Limit: limit})
		check(err)
	}
	if page, err := s.OperatorClaims(ctx, store.OperatorClaimQuery{Limit: math.MaxInt - 1}); err != nil || len(page.Items) != 1 {
		t.Fatal(page, err)
	}
}
