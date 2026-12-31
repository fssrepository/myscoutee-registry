package sqlite

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func (f *registryCaseRegressionFixture) signTransfer(e store.OwnershipTransferEvent) ([]byte, error) {
	return ed25519.Sign(f.privateKey, protocol.OwnershipTransferEventReceiptMessage(ownershipTransferProtocolEvent(e))), nil
}

func newVerifiedTransfer(t *testing.T) (*registryCaseRegressionFixture, store.ExitReview, store.OwnershipTransferPrepareInput) {
	t.Helper()
	f, freeze := newExitFixture(t)
	const deployment = "dep_00000000000000000000000000000002"
	const action = "opa_00000000000000000000000000000002"
	const group = "opg_00000000000000000000000000000002"
	insertPreStateDeployment(t, f.store.db, deployment, "transfer-target")
	f.approveExitClaim(t, 2, action, deployment, group, "Target Cooperative")
	f.finalizeExitDate(t, "EUR")
	review := f.verifiedExit(t, freeze)
	return f, review, store.OwnershipTransferPrepareInput{
		ExitReviewID: review.Record.ReviewID, TargetDeploymentID: freeze.TargetDeploymentID,
		ClaimActionID: freeze.ClaimActionID, SourceGroupID: freeze.GroupID, TargetGroupID: group,
		ExitVerificationEventHash: review.LatestEventHash, ActorID: "requester/1",
		Reference: "transfer:request", EvidenceHash: protocol.ZeroHash, IdempotencyKey: "prepare-1",
		CandidateTransferID: "otf_" + strings.Repeat("a", 32), CandidateEventID: "ote_" + strings.Repeat("a", 32),
		AcceptedAt: "2026-07-29T00:00:03Z", RegistryScope: freeze.RegistryScope, RegistryKeyID: f.registryKeyID,
	}
}

func transferStep(record store.OwnershipTransferRecord, action, status, reason string, second int) store.OwnershipTransferMutationInput {
	event := protocol.OwnershipTransferEvent{
		TransferID: record.TransferID, Action: action, ResultingStatus: status, EffectiveDate: "2026-07-29",
		ActorRole: protocol.OwnershipTransferActorManager, ActorID: "manager/1", Reference: "case:" + action,
		EvidenceHash: protocol.ZeroHash, ReasonCode: reason, RecordHash: record.RecordHash,
	}
	return store.OwnershipTransferMutationInput{
		TransferID: record.TransferID, Action: action, ResultingStatus: status, EffectiveDate: event.EffectiveDate,
		ActorID: event.ActorID, Reference: event.Reference, EvidenceHash: event.EvidenceHash, ReasonCode: event.ReasonCode,
		IdempotencyKey: "transfer-" + action, PayloadHash: protocol.Digest(protocol.OwnershipTransferEventPayloadMessage(event)),
		CandidateEventID: fmt.Sprintf("ote_%032x", second), AcceptedAt: fmt.Sprintf("2026-07-29T00:00:%02dZ", second),
		RegistryScope: record.RegistryScope, RegistryKeyID: record.RegistryKeyID,
	}
}

func TestOwnershipTransferLifecycle(t *testing.T) {
	f, review, prepare := newVerifiedTransfer(t)
	ctx, s := t.Context(), f.store
	fail := errors.New("signer unavailable")
	offline := func(store.OwnershipTransferEvent) ([]byte, error) { return nil, fail }
	if _, _, _, err := s.PrepareOwnershipTransfer(ctx, prepare, offline); !errors.Is(err, fail) {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := s.OwnershipTransfer(ctx, prepare.CandidateTransferID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed prepare left a record: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.PrepareOwnershipTransfer(ctx, prepare, f.signTransfer)
		return dup, err
	}, "ownership_transfers", "ownership_transfer_events", "ownership_transfer_state_rows")
	first, prepared, dup, err := s.PrepareOwnershipTransfer(ctx, prepare, f.signTransfer)
	if err != nil || dup || first.EventIndex != 1 || prepared.Status != "prepared" || prepared.Membership != nil {
		t.Fatalf("prepare: %q, duplicate %v, %v", prepared.Status, dup, err)
	}
	allocation := newContractAllocation(review)
	if _, _, _, err := s.CreateExitAllocation(ctx, allocation, f.signAllocation); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
		t.Fatalf("contract during transfer: %v", err)
	}
	approve := transferStep(prepared.Record, "approve", "approved", "", 4)
	complete := transferStep(prepared.Record, "complete", "completed", "", 5)
	if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, complete, f.signTransfer); !errors.Is(err, store.ErrOwnershipTransferTransition) {
		t.Fatalf("completion without approval: %v", err)
	}
	second, approved, dup, err := s.AppendOwnershipTransferEvent(ctx, approve, f.signTransfer)
	if err != nil || dup || second.PreviousTransferEventHash != first.EventHash || approved.Status != "approved" || approved.Membership != nil {
		t.Fatalf("approve: %q, duplicate %v, %v", approved.Status, dup, err)
	}
	if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, complete, offline); !errors.Is(err, fail) {
		t.Fatalf("complete: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.AppendOwnershipTransferEvent(ctx, complete, f.signTransfer)
		return dup, err
	}, "ownership_transfer_events", "ownership_transfer_state_rows", "ownership_transfer_memberships")
	if got, err := s.OwnershipTransfer(ctx, prepare.CandidateTransferID); err != nil || !reflect.DeepEqual(got, approved) {
		t.Fatalf("failed completion changed state: %v", err)
	}
	third, done, dup, err := s.AppendOwnershipTransferEvent(ctx, complete, f.signTransfer)
	if err != nil || dup || third.PreviousTransferEventHash != second.EventHash || done.Status != "completed" || done.Membership == nil || len(done.Events) != 3 {
		t.Fatalf("complete: %q, duplicate %v, %v", done.Status, dup, err)
	}
	if m := done.Membership; m.TargetGroupID != prepare.TargetGroupID || m.CompletionEventHash != third.EventHash || m.CompletionEventIndex != 3 {
		t.Fatalf("unexpected membership: %+v", m)
	}
	if e, current, dup, err := s.PrepareOwnershipTransfer(ctx, prepare, offline); err != nil || !dup || !reflect.DeepEqual(e, first) || !reflect.DeepEqual(current, done) {
		t.Fatalf("prepare replay: duplicate %v, %v", dup, err)
	}
	if e, current, dup, err := s.AppendOwnershipTransferEvent(ctx, approve, offline); err != nil || !dup || !reflect.DeepEqual(e, second) || !reflect.DeepEqual(current, done) {
		t.Fatalf("approval replay: duplicate %v, %v", dup, err)
	}
	if got, err := s.OwnershipTransferHead(ctx); err != nil || !reflect.DeepEqual(got, third) {
		t.Fatalf("unexpected head %d, %v", got.EventIndex, err)
	}
	if err := s.VerifyOwnershipTransfers(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	page, err := s.OwnershipTransfers(ctx, store.OwnershipTransferQuery{Limit: 1, Status: "completed", BeforeEventIndex: 4})
	if err != nil || len(page.Items) != 1 || page.Items[0].LatestEventHash != third.EventHash || page.NextEventIndex != 0 {
		t.Fatalf("completed page: %d items, %v", len(page.Items), err)
	}
	allocation.AcceptedAt = "2026-07-29T00:00:06Z"
	allocation.DecisionMode = protocol.ExitAllocationDecisionCompletedTransfer
	allocation.OwnershipTransferID = done.Record.TransferID
	allocation.OwnershipTransferCompletionEventHash = third.EventHash
	if _, _, _, err := s.CreateExitAllocation(ctx, allocation, f.signAllocation); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
		t.Fatalf("explicit beneficiary after transfer: %v", err)
	}
	allocation.BeneficiaryID = ""
	_, result, dup, err := s.CreateExitAllocation(ctx, allocation, f.signAllocation)
	if err != nil || dup || result.Record.BeneficiaryID != prepare.TargetGroupID || result.Record.BeneficiaryType != protocol.ExitAllocationBeneficiaryOperatorGroup {
		t.Fatalf("allocation to %q, duplicate %v, %v", result.Record.BeneficiaryID, dup, err)
	}
	verify := allocationVerification(result.Record)
	verify.AcceptedAt = "2026-07-29T00:00:07Z"
	if _, _, dup, err := s.VerifyExitAllocation(ctx, verify, f.signAllocation); err != nil || dup {
		t.Fatalf("verify allocation: duplicate %v, %v", dup, err)
	}
	if err := s.VerifyExitAllocations(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
func TestOwnershipTransferLifecycleRequiresCurrentApprovalAtCompletion(t *testing.T) {
	f, _, prepare := newVerifiedTransfer(t)
	ctx, s := t.Context(), f.store
	claims, err := s.OperatorClaims(ctx, store.OperatorClaimQuery{Status: protocol.OperatorClaimStateApproved, Limit: 1})
	if err != nil || len(claims.Items) != 1 || claims.NextDeploymentID != prepare.TargetDeploymentID {
		t.Fatalf("first approved claim: %v, %v", claims, err)
	}
	targets, err := s.OperatorClaims(ctx, store.OperatorClaimQuery{Limit: 1, AfterDeploymentID: claims.NextDeploymentID})
	if err != nil || len(targets.Items) != 1 || targets.NextDeploymentID != "" || targets.Items[0].GroupID != prepare.TargetGroupID {
		t.Fatalf("transfer target: %v, %v", targets, err)
	}
	submission, status, err := s.OperatorClaimSubmission(ctx, targets.Items[0].DeploymentID)
	if err != nil || submission.GroupID != prepare.TargetGroupID || status.LegalName != submission.LegalName {
		t.Fatalf("target submission: %v", err)
	}
	_, prepared, _, err := s.PrepareOwnershipTransfer(ctx, prepare, f.signTransfer)
	if err != nil {
		t.Fatal(err)
	}
	approve := transferStep(prepared.Record, "approve", "approved", "", 4)
	if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, approve, f.signTransfer); err != nil {
		t.Fatal(err)
	}
	suspend := store.OperatorClaimEligibilityInput{
		RegistryScope: prepare.RegistryScope, RegistryKeyID: prepare.RegistryKeyID,
		DeploymentID: status.DeploymentID, ClaimActionID: status.ClaimActionID, GroupID: status.GroupID, LegalName: status.LegalName,
		Decision: protocol.OperatorClaimEligibilitySuspend, ActorID: "manager/2", DecisionReference: "case:pause",
		ReasonCode: "under-review", IdempotencyKey: "suspend-target", CandidateEligibilityID: "ope_" + strings.Repeat("a", 32),
		DecidedAt: "2026-07-29T00:00:05Z",
	}
	sign := func(e store.OperatorClaimEligibility) ([]byte, error) {
		receipt := operatorClaimEligibilityReceipt(e, prepare.RegistryScope)
		return ed25519.Sign(f.privateKey, protocol.OperatorClaimEligibilityReceiptMessage(receipt)), nil
	}
	suspended, dup, err := s.DecideOperatorClaimEligibility(ctx, suspend, sign)
	if err != nil || dup || suspended.EligibilityIndex != 1 {
		t.Fatalf("suspend target: duplicate %v, %v", dup, err)
	}
	complete := transferStep(prepared.Record, "complete", "completed", "", 7)
	if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, complete, f.signTransfer); !errors.Is(err, store.ErrOwnershipTransferTargetGroup) {
		t.Fatalf("transfer to suspended group: %v", err)
	}
	if got, err := s.OwnershipTransfer(ctx, prepare.CandidateTransferID); err != nil || got.Status != "approved" || got.Membership != nil {
		t.Fatalf("suspended transfer state: %q, %v", got.Status, err)
	}
	resume := suspend
	resume.Decision = protocol.OperatorClaimEligibilityReinstate
	resume.ReasonCode = ""
	resume.DecisionReference = "case:resume"
	resume.IdempotencyKey = "resume-target"
	resume.CandidateEligibilityID = "ope_" + strings.Repeat("b", 32)
	resume.DecidedAt = "2026-07-29T00:00:06Z"
	active, dup, err := s.DecideOperatorClaimEligibility(ctx, resume, sign)
	if err != nil || dup || active.PreviousEligibilityHash != suspended.EligibilityHash {
		t.Fatalf("resume target: duplicate %v, %v", dup, err)
	}
	replay, dup, err := s.DecideOperatorClaimEligibility(ctx, suspend, sign)
	if err != nil || !dup || !reflect.DeepEqual(replay, suspended) {
		t.Fatalf("suspend replay: duplicate %v, %v", dup, err)
	}
	if head, err := s.OperatorClaimEligibilityHead(ctx); err != nil || !reflect.DeepEqual(head, active) {
		t.Fatalf("head after replay: %d, %v", head.EligibilityIndex, err)
	}
	if _, done, dup, err := s.AppendOwnershipTransferEvent(ctx, complete, f.signTransfer); err != nil || dup || done.Membership == nil || done.Membership.TargetGroupID != prepare.TargetGroupID {
		t.Fatalf("completion after reinstatement: duplicate %v, %v", dup, err)
	}
	if err := s.VerifyOwnershipTransfers(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
func TestOwnershipTransferLifecycleRejectsConflictsAndReleasesCancelledClaim(t *testing.T) {
	f, review, prepare := newVerifiedTransfer(t)
	ctx, s := t.Context(), f.store
	type input = store.OwnershipTransferPrepareInput
	check := func(v input, want error) {
		t.Helper()
		if _, _, _, err := s.PrepareOwnershipTransfer(ctx, v, f.signTransfer); !errors.Is(err, want) {
			t.Fatalf("prepare: got %v, want %v", err, want)
		}
	}
	v := prepare
	v.TargetGroupID = prepare.SourceGroupID
	check(v, store.ErrOwnershipTransferTargetGroup)
	v.TargetGroupID = "opg_" + strings.Repeat("3", 32)
	check(v, store.ErrOwnershipTransferTargetGroup)
	v = prepare
	v.ClaimActionID = "opa_" + strings.Repeat("4", 32)
	check(v, store.ErrOwnershipTransferClaimBoundary)
	v = prepare
	v.ExitVerificationEventHash = protocol.ZeroHash
	check(v, store.ErrOwnershipTransferExitBoundary)
	_, prepared, _, err := s.PrepareOwnershipTransfer(ctx, prepare, f.signTransfer)
	if err != nil {
		t.Fatal(err)
	}
	v = prepare
	v.IdempotencyKey = "prepare-2"
	check(v, store.ErrOwnershipTransferConflict)
	for name, change := range map[string]func(*input){
		"review":     func(v *input) { v.ExitReviewID += "x" },
		"deployment": func(v *input) { v.TargetDeploymentID += "x" },
		"claim":      func(v *input) { v.ClaimActionID += "x" },
		"source":     func(v *input) { v.SourceGroupID += "x" },
		"target":     func(v *input) { v.TargetGroupID += "x" },
		"approval":   func(v *input) { v.ExitVerificationEventHash = protocol.ZeroHash },
		"requester":  func(v *input) { v.ActorID += "x" },
		"reference":  func(v *input) { v.Reference += "x" },
		"evidence":   func(v *input) { v.EvidenceHash = review.LatestEventHash },
	} {
		t.Run(name, func(t *testing.T) {
			v := prepare
			change(&v)
			if _, _, _, err := s.PrepareOwnershipTransfer(ctx, v, f.signTransfer); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed request: %v", err)
			}
		})
	}
	cancel := transferStep(prepared.Record, "cancel", "cancelled", "contract-ended", 4)
	_, cancelled, dup, err := s.AppendOwnershipTransferEvent(ctx, cancel, f.signTransfer)
	if err != nil || dup || cancelled.Membership != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancel: %q, duplicate %v, %v", cancelled.Status, dup, err)
	}
	type mutation = store.OwnershipTransferMutationInput
	for name, change := range map[string]func(*mutation){
		"transfer":          func(v *mutation) { v.TransferID += "x" },
		"action":            func(v *mutation) { v.Action = "reject" },
		"status":            func(v *mutation) { v.ResultingStatus = "rejected" },
		"effective date":    func(v *mutation) { v.EffectiveDate = "2026-07-30" },
		"manager":           func(v *mutation) { v.ActorID += "x" },
		"manager reference": func(v *mutation) { v.Reference += "x" },
		"manager evidence":  func(v *mutation) { v.EvidenceHash = review.LatestEventHash },
		"reason":            func(v *mutation) { v.ReasonCode = "other-reason" },
		"payload":           func(v *mutation) { v.PayloadHash = protocol.ZeroHash },
	} {
		t.Run(name, func(t *testing.T) {
			v := cancel
			change(&v)
			if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, v, f.signTransfer); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed cancellation: %v", err)
			}
		})
	}
	allocation := newContractAllocation(review)
	allocation.AcceptedAt = "2026-07-29T00:00:05Z"
	if _, got, dup, err := s.CreateExitAllocation(ctx, allocation, f.signAllocation); err != nil || dup || got.Record.BeneficiaryID != allocation.BeneficiaryID {
		t.Fatalf("contract after cancellation: duplicate %v, %v", dup, err)
	}
	v.AcceptedAt = "2026-07-29T00:00:06Z"
	check(v, store.ErrOwnershipTransferConflict)
	if err := s.VerifyOwnershipTransfers(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyExitAllocations(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
