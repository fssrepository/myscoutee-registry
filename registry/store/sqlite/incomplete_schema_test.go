package sqlite

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// A missing child table must fail the whole read. An empty page or an
// incomplete record would be indistinguishable from a legitimate result.
func (f *registryCaseRegressionFixture) checkIncompleteSchema(t *testing.T, tables []string,
	read, list func() error, verify func(context.Context, ed25519.PublicKey, string, string) error) {
	t.Helper()
	ctx, s := t.Context(), f.store
	audit := func() error { return verify(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope) }
	for _, run := range []func() error{read, list, audit} {
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range tables {
		t.Run(table, func(t *testing.T) {
			if _, err := s.db.ExecContext(ctx, "ALTER TABLE "+table+" RENAME TO missing_table"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := s.db.ExecContext(ctx, "ALTER TABLE missing_table RENAME TO "+table); err != nil {
					t.Fatal(err)
				}
			}()
			if err := read(); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("detail: %v", err)
			}
			// Summary pages omit the event history.
			if !strings.HasSuffix(table, "_events") {
				if err := list(); err == nil || errors.Is(err, store.ErrNotFound) {
					t.Errorf("list: %v", err)
				}
			}
			if err := audit(); !errors.Is(err, store.ErrInconsistentState) {
				t.Errorf("audit: %v", err)
			}
		})
	}
	if err := audit(); err != nil {
		t.Fatal(err)
	}
}

func TestIncompleteSettlementAndExitSchema(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t, "EUR")
	review := f.verifiedExit(t, freeze)
	s, ctx := f.store, t.Context()
	_, allocation, _, err := s.CreateExitAllocation(ctx, newContractAllocation(review), f.signAllocation)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIncompleteSchema(t, []string{"settlements", "settlement_allocations", "settlement_revenue_sources", "settlement_ttm_months", "settlement_weight_sources", "settlement_beneficiary_deployments"},
		func() error { _, err := s.Settlement(ctx, review.Record.Settlements[0].SettlementID); return err },
		func() error { _, err := s.SettlementHistory(ctx, store.SettlementHistoryQuery{Limit: 1}); return err },
		s.VerifySettlements)
	f.checkIncompleteSchema(t, []string{"exit_reviews", "exit_review_deployments", "exit_review_settlement_boundaries", "exit_review_state_rows", "exit_review_events"},
		func() error { _, err := s.ExitReview(ctx, review.Record.ReviewID); return err },
		func() error { _, err := s.ExitReviews(ctx, store.ExitReviewQuery{Limit: 1}); return err },
		s.VerifyExitReviews)
	f.checkIncompleteSchema(t, []string{"exit_allocations", "exit_allocation_currency_allocations", "exit_allocation_settlement_sources", "exit_allocation_state_rows", "exit_allocation_events"},
		func() error { _, err := s.ExitAllocation(ctx, allocation.Record.AllocationID); return err },
		func() error { _, err := s.ExitAllocations(ctx, store.ExitAllocationQuery{Limit: 1}); return err },
		s.VerifyExitAllocations)
}

func TestIncompleteOwnershipTransferSchema(t *testing.T) {
	f, _, prepare := newVerifiedTransfer(t)
	s, ctx := f.store, t.Context()
	_, _, _, err := s.PrepareOwnershipTransfer(ctx, prepare, f.signTransfer)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIncompleteSchema(t, []string{"ownership_transfers", "ownership_transfer_events", "ownership_transfer_state_rows", "ownership_transfer_memberships"},
		func() error { _, err := s.OwnershipTransfer(ctx, prepare.CandidateTransferID); return err },
		func() error { _, err := s.OwnershipTransfers(ctx, store.OwnershipTransferQuery{Limit: 1}); return err },
		s.VerifyOwnershipTransfers)
}
