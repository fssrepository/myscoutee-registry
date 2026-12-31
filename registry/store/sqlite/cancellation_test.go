package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Cancellation must not look like a missing record, an empty page or a
// successful idempotent retry.
func TestCancelledStoreRequests(t *testing.T) {
	f := newRegistryCaseRegressionFixture(t)
	s := f.store
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	const dep = registryCaseRegressionDeployment
	const period = "2026-07"
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, context.Canceled) {
			t.Errorf("want cancellation, got %v", err)
		}
	}
	check(s.Ping(ctx))
	check(s.EnsureRegistryIdentity(ctx, store.RegistryIdentity{}))
	check(s.CompleteDemoSeed(ctx, "v1", registryCaseRegressionScope, "digest", "2026-07-28T00:00:00Z", DemoSeedExpectedState{}))
	check(cancelledRead(s.BeginDemoSeed(ctx, "v1", registryCaseRegressionScope, "digest", "2026-07-28T00:00:00Z")))
	check(cancelledRead(s.PersistentStateIsPristine(ctx)))
	check(cancelledRead(s.RegistryIdentity(ctx)))
	check(cancelledRead(s.Deployment(ctx, dep)))
	check(cancelledRead(s.BatchReceipt(ctx, "batch")))
	check(cancelledRead(s.RevenueBatchReceipt(ctx, "revenue")))
	check(cancelledRead(s.RevenueSummary(ctx, store.RevenueQuery{})))
	check(cancelledRead(s.LedgerHead(ctx)))
	check(cancelledRead(s.Checkpoint(ctx, "2026-07-28")))
	check(cancelledRead(s.FinalizeCompletedCheckpoints(ctx, time.Now(), registryCaseRegressionScope, f.registryKeyID, nil)))
	check(cancelledRead(s.MerkleInclusionProof(ctx, 1, 2)))
	check(cancelledRead(s.MerkleConsistencyProof(ctx, 1, 2)))
	check(cancelledRead(s.Settlement(ctx, "settlement")))
	check(cancelledRead(s.SettlementHistory(ctx, store.SettlementHistoryQuery{Limit: 1})))
	check(cancelledRead(s.HasQualifiedMAU(ctx, dep, period)))
	check(cancelledRead(s.GlobalIdentityVOPRFKey(ctx, 1)))
	check(cancelledRead(s.GlobalIdentityDedupSnapshot(ctx, period)))
	check(cancelledRead(s.CountGlobalIdentityEvaluationsSince(ctx, dep, "2026-07-01")))
	check(cancelledRead(s.GlobalIdentityEvaluationByIdempotency(ctx, dep, "key")))
	check(cancelledRead(s.LeaderboardBoundary(ctx)))
	check(cancelledRead(s.LeaderboardRows(ctx, store.LeaderboardQuery{View: "claimed", Limit: 1})))
	check(cancelledRead(s.LeaderboardDeployments(ctx, store.LeaderboardDeploymentQuery{Limit: 1})))
	check(cancelledRead(s.LeaderboardTotals(ctx, period, period, 1, 1, 1)))
	check(cancelledRead(s.OperatorAuditHead(ctx)))
	check(cancelledRead(s.OperatorClaimEligibilityHead(ctx)))
	check(cancelledRead(s.OperatorClaimStatus(ctx, dep)))
	_, _, err := s.OperatorClaimSubmission(ctx, dep)
	check(err)
	check(cancelledRead(s.OperatorClaims(ctx, store.OperatorClaimQuery{Limit: 1})))
	check(cancelledRead(s.OwnershipTransferHead(ctx)))
	check(cancelledRead(s.OwnershipTransfer(ctx, "transfer")))
	check(cancelledRead(s.OwnershipTransfers(ctx, store.OwnershipTransferQuery{Limit: 1})))
	check(cancelledRead(s.ExitAllocation(ctx, "allocation")))
	check(cancelledRead(s.ExitAllocations(ctx, store.ExitAllocationQuery{Limit: 1})))
	check(cancelledRead(s.ExitReview(ctx, "review")))
	check(cancelledRead(s.ExitReviews(ctx, store.ExitReviewQuery{Limit: 1})))
	check(cancelledRead(s.RegistryCase(ctx, "case")))
	check(cancelledRead(s.RegistryCases(ctx, store.RegistryCaseQuery{Limit: 1})))
	check(cancelledRead(s.AnnouncementBoundary(ctx, 1)))
	check(cancelledRead(s.AnnouncementHead(ctx)))
	check(cancelledRead(s.Announcements(ctx, store.AnnouncementQuery{Limit: 1})))

	check(cancelledWrite(s.RegisterDeployment(ctx, store.RegistrationInput{})))
	check(cancelledWrite(s.AcceptInstallationBatch(ctx, ledgerIntegrityBatchInput("cancel"), nil)))
	check(cancelledWrite(s.AcceptRevenueBatch(ctx, store.RevenueBatchInput{}, nil)))
	check(cancelledWrite(s.CalculateSettlement(ctx, store.SettlementCalculationInput{}, nil)))
	check(cancelledWrite(s.DecideOperatorClaim(ctx, store.OperatorClaimReviewInput{Decision: protocol.OperatorClaimReviewApproved}, nil)))
	check(cancelledWrite(s.DecideOperatorClaimEligibility(ctx, store.OperatorClaimEligibilityInput{Decision: protocol.OperatorClaimEligibilityReinstate}, nil)))
	check(cancelledWrite(s.AppendOperatorAction(ctx, store.OperatorActionInput{}, nil)))
	check(cancelledWrite(s.AppendAnnouncement(ctx, store.AnnouncementInput{}, nil)))
	check(cancelledWrite(s.AcceptGlobalIdentityEvaluation(ctx, store.GlobalIdentityEvaluationInput{})))
	check(cancelledWrite(s.AcceptGlobalIdentityPresenceBatch(ctx, store.GlobalIdentityPresenceInput{}, nil, nil)))
	check(cancelledEvent(s.ApplyGlobalIdentityMutation(ctx, store.GlobalIdentityMutationInput{}, nil)))
	check(cancelledEvent(s.AppendRegistryCaseEvent(ctx, f.registryCaseFlagInput(dep, "cancel"), f.signRegistryCaseEvent)))
	check(cancelledEvent(s.FreezeExitReview(ctx, store.ExitReviewFreezeInput{}, f.signReview)))
	check(cancelledEvent(s.AppendExitReviewEvent(ctx, store.ExitReviewMutationInput{}, f.signReview)))
	check(cancelledEvent(s.CreateExitAllocation(ctx, store.ExitAllocationCreateInput{}, f.signAllocation)))
	check(cancelledEvent(s.VerifyExitAllocation(ctx, store.ExitAllocationVerifyInput{}, f.signAllocation)))
	check(cancelledEvent(s.PrepareOwnershipTransfer(ctx, store.OwnershipTransferPrepareInput{}, f.signTransfer)))
	check(cancelledEvent(s.AppendOwnershipTransferEvent(ctx, store.OwnershipTransferMutationInput{}, f.signTransfer)))
	if err := s.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func cancelledRead[T any](_ T, err error) error { return err }
func cancelledWrite[T any](_ T, duplicate bool, err error) error {
	if duplicate {
		return errors.New("cancelled write reported a replay")
	}
	return err
}
func cancelledEvent[T, U any](_ T, _ U, duplicate bool, err error) error {
	if duplicate {
		return errors.New("cancelled event reported a replay")
	}
	return err
}

func TestCancelledVerificationNeverConfirmsIntegrity(t *testing.T) {
	f := newRegistryCaseRegressionFixture(t)
	s, key, id, scope := f.store, f.publicKey, f.registryKeyID, registryCaseRegressionScope
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, err := range map[string]error{
		"ledger": s.VerifyLedger(ctx), "weights": s.VerifyLedgerWeightRows(ctx), "tree": s.VerifyMerkleTree(ctx),
		"records": s.VerifyRecords(ctx, key, id, scope), "announcements": s.VerifyAnnouncements(ctx, key, id, scope),
		"operators": s.VerifyOperatorNetwork(ctx, key, id, scope), "cases": s.VerifyRegistryCases(ctx, key, id, scope),
		"checkpoints": s.VerifyCheckpoints(ctx, key, id, scope), "global identities": s.VerifyGlobalIdentities(ctx, key, id, scope),
		"reviews": s.VerifyExitReviews(ctx, key, id, scope), "transfers": s.VerifyOwnershipTransfers(ctx, key, id, scope),
		"allocations": s.VerifyExitAllocations(ctx, key, id, scope), "settlements": s.VerifySettlements(ctx, key, id, scope),
		"boundary": s.VerifyOperationalBoundary(ctx, key, id, scope),
	} {
		if !errors.Is(err, store.ErrInconsistentState) && !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
