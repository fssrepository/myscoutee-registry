package sqlite

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func (f *registryCaseRegressionFixture) approveExitClaim(t *testing.T, index int64, action, deployment, group, name string) {
	t.Helper()
	ctx := t.Context()
	insertLeaderboardClaimState(t, f.store, index, action, deployment, group, name, protocol.OperatorClaimStatePendingReview)
	tx, err := f.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	event, err := operatorActionByIDTx(ctx, tx, action)
	if err != nil {
		t.Fatal(err)
	}
	err = writePendingOperatorClaimTx(ctx, tx, event, store.OperatorClaimSubmission{
		LegalName: name, RegistrationNumber: fmt.Sprintf("REG-%d", index), Jurisdiction: "Slovakia",
		RegisteredAddress: "Test Street 1", Website: "https://example.test", VerificationContactName: "Reviewer",
		VerificationContactRole: "Director", VerificationContactEmail: "reviewer@example.test", AuthorityAttested: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	input := store.OperatorClaimReviewInput{
		RegistryScope: registryCaseRegressionScope, DeploymentID: deployment, ClaimActionID: action, GroupID: group,
		LegalName: name, Decision: protocol.OperatorClaimReviewApproved, ReviewerID: "reviewer/1", ReviewReference: "case:" + action,
		IdempotencyKey: "approve-" + action, CandidateReviewID: fmt.Sprintf("opr_%032x", index),
		ReviewedAt: "2026-07-28T00:00:03Z", RegistryKeyID: f.registryKeyID,
	}
	review, dup, err := f.store.DecideOperatorClaim(ctx, input, func(r store.OperatorClaimReview) ([]byte, error) {
		receipt := operatorClaimReviewReceipt(r, input.RegistryScope)
		return ed25519.Sign(f.privateKey, protocol.OperatorClaimReviewReceiptMessage(receipt)), nil
	})
	if err != nil || dup || review.ReviewIndex != index {
		t.Fatalf("approve claim %s: index %d, duplicate %v, %v", action, review.ReviewIndex, dup, err)
	}
}

func (f *registryCaseRegressionFixture) finalizeExitDate(t *testing.T, currencies ...string) {
	t.Helper()
	for i, code := range currencies {
		digits, supported := protocol.ISO4217FractionDigits(code)
		if !supported {
			t.Fatalf("unknown currency %q", code)
		}
		input := store.SettlementCalculationInput{RegistryScope: registryCaseRegressionScope, Period: "2026-06",
			CurrencyCode: code, FractionDigits: digits, BaseValuationMultiplierBasisPoints: 10000,
			CandidateSettlementID: fmt.Sprintf("stl_%032x", i+1), AcceptedAt: "2026-07-28T00:01:00Z", RegistryKeyID: f.registryKeyID}
		receipt, dup, err := f.store.CalculateSettlement(t.Context(), input, func(record store.SettlementRecord) ([]byte, error) {
			return ed25519.Sign(f.privateKey, protocol.SettlementReceiptMessage(settlementReceipt(record, input.RegistryScope))), nil
		})
		if err != nil || dup || receipt.Revision != 1 {
			t.Fatalf("calculate %s: %v, duplicate %v", code, err, dup)
		}
	}
	if err := f.store.VerifySettlements(t.Context(), f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	checkpoints, err := f.store.FinalizeCompletedCheckpoints(t.Context(), time.Date(2026, 7, 29, 0, 0, 0, 0, time.UTC), registryCaseRegressionScope, f.registryKeyID, func(c protocol.Checkpoint) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.CheckpointMessage(c)), nil
	})
	if err != nil || len(checkpoints) != 1 {
		t.Fatalf("finalize record date: %d checkpoints, %v", len(checkpoints), err)
	}

}
func newExitFixture(t *testing.T) (*registryCaseRegressionFixture, store.ExitReviewFreezeInput) {
	t.Helper()
	f := newRegistryCaseRegressionFixture(t)
	const action = "opa_00000000000000000000000000000001"
	const group = "opg_00000000000000000000000000000001"
	const deployment = registryCaseRegressionDeployment
	f.approveExitClaim(t, 1, action, deployment, group, "Source Cooperative")
	return f, store.ExitReviewFreezeInput{
		RecordDate: "2026-07-28", TargetDeploymentID: deployment, ClaimActionID: action, GroupID: group,
		ActorRole: protocol.ExitReviewActorBuyer, ActorID: "buyer/1", Reference: "case:exit", EvidenceHash: protocol.ZeroHash,
		IdempotencyKey: "freeze-1", CandidateReviewID: "exr_" + strings.Repeat("a", 32), CandidateEventID: "exe_" + strings.Repeat("a", 32),
		AcceptedAt: "2026-07-29T00:00:01Z", RegistryScope: registryCaseRegressionScope, RegistryKeyID: f.registryKeyID,
	}
}

func (f *registryCaseRegressionFixture) signReview(e store.ExitReviewEvent) ([]byte, error) {
	return ed25519.Sign(f.privateKey, protocol.ExitReviewEventReceiptMessage(exitReviewProtocolEvent(e))), nil
}

func exitVerification(freeze store.ExitReviewFreezeInput, review store.ExitReview) store.ExitReviewMutationInput {
	event := protocol.ExitReviewEvent{
		ReviewID: review.Record.ReviewID, Action: protocol.ExitReviewActionVerify, ResultingStatus: protocol.ExitReviewStatusEligible, EffectiveDate: freeze.RecordDate, ActorRole: protocol.ExitReviewActorAuditor, ActorID: "auditor/1", Reference: "case:verify", EvidenceHash: protocol.ZeroHash, RecordHash: review.Record.RecordHash,
	}
	return store.ExitReviewMutationInput{
		ReviewID: event.ReviewID, Action: event.Action, ResultingStatus: event.ResultingStatus, EffectiveDate: event.EffectiveDate,
		ActorRole: event.ActorRole, ActorID: event.ActorID, Reference: event.Reference, EvidenceHash: event.EvidenceHash,
		IdempotencyKey: "verify-1", PayloadHash: protocol.Digest(protocol.ExitReviewEventPayloadMessage(event)),
		CandidateEventID: "exe_" + strings.Repeat("b", 32), AcceptedAt: "2026-07-29T00:00:02Z",
		RegistryScope: freeze.RegistryScope, RegistryKeyID: freeze.RegistryKeyID,
	}
}

func TestExitReviewReplayReturnsOriginalReceiptAndCurrentState(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t, "JPY", "EUR")
	ctx := t.Context()
	s := f.store
	fail := errors.New("signer unavailable")
	offline := func(store.ExitReviewEvent) ([]byte, error) { return nil, fail }
	if _, _, _, err := s.FreezeExitReview(ctx, freeze, offline); !errors.Is(err, fail) {
		t.Fatalf("freeze: %v", err)
	}
	if _, err := s.ExitReview(ctx, freeze.CandidateReviewID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed freeze left a record: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.FreezeExitReview(ctx, freeze, f.signReview)
		return dup, err
	}, "exit_reviews", "exit_review_deployments", "exit_review_settlement_boundaries", "exit_review_events", "exit_review_state_rows")
	first, pending, duplicate, err := s.FreezeExitReview(ctx, freeze, f.signReview)
	if err != nil || duplicate || pending.Status != protocol.ExitReviewStatusPending || first.EventIndex != 1 || pending.Record.DeploymentCount != 1 {
		t.Fatalf("freeze: %q, %d members, event %d, duplicate %v, %v", pending.Status, pending.Record.DeploymentCount, first.EventIndex, duplicate, err)
	}
	verify := exitVerification(freeze, pending)
	if _, _, _, err := s.AppendExitReviewEvent(ctx, verify, offline); !errors.Is(err, fail) {
		t.Fatalf("verify: %v", err)
	}
	pending.Events = []store.ExitReviewEvent{first}
	if got, err := s.ExitReview(ctx, verify.ReviewID); err != nil || !reflect.DeepEqual(got, pending) {
		t.Fatalf("failed verification changed state: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.AppendExitReviewEvent(ctx, verify, f.signReview)
		return dup, err
	}, "exit_review_events", "exit_review_state_rows")
	second, eligible, duplicate, err := s.AppendExitReviewEvent(ctx, verify, f.signReview)
	if err != nil || duplicate || eligible.Status != protocol.ExitReviewStatusEligible || second.EventIndex != 2 || second.PreviousReviewEventHash != first.EventHash {
		t.Fatalf("verify: %q, event %d, duplicate %v, %v", eligible.Status, second.EventIndex, duplicate, err)
	}
	eligible.Events = []store.ExitReviewEvent{first, second}
	freeze.CandidateReviewID = "exr_" + strings.Repeat("d", 32)
	if receipt, current, dup, err := s.FreezeExitReview(ctx, freeze, offline); err != nil || !dup || !reflect.DeepEqual(receipt, first) || !reflect.DeepEqual(current, eligible) {
		t.Fatalf("freeze replay: duplicate %v, %v", dup, err)
	}
	if receipt, current, dup, err := s.AppendExitReviewEvent(ctx, verify, offline); err != nil || !dup || !reflect.DeepEqual(receipt, second) || !reflect.DeepEqual(current, eligible) {
		t.Fatalf("verification replay: duplicate %v, %v", dup, err)
	}
	if err := s.VerifyExitReviews(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
func TestExitReviewFreezeAndVerificationRejectConflicts(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t)
	s, ctx := f.store, t.Context()
	checkFreeze := func(input store.ExitReviewFreezeInput, want error) {
		t.Helper()
		if _, _, _, err := s.FreezeExitReview(ctx, input, f.signReview); !errors.Is(err, want) {
			t.Fatalf("freeze: got %v, want %v", err, want)
		}
	}
	changed := freeze
	changed.RecordDate = "2026-07-27"
	checkFreeze(changed, store.ErrNotFound)
	changed = freeze
	changed.GroupID = "opg_" + strings.Repeat("3", 32)
	checkFreeze(changed, store.ErrExitReviewClaimBoundary)
	_, pending, _, err := s.FreezeExitReview(ctx, freeze, f.signReview)
	if err != nil {
		t.Fatal(err)
	}
	checkFreeze(changed, store.ErrIdempotencyConflict)
	changed = freeze
	changed.IdempotencyKey = "freeze-2"
	checkFreeze(changed, store.ErrExitReviewAlreadyFrozen)
	for name, change := range map[string]func(*store.ExitReviewFreezeInput){
		"record date": func(v *store.ExitReviewFreezeInput) { v.RecordDate = "2026-07-27" },
		"deployment":  func(v *store.ExitReviewFreezeInput) { v.TargetDeploymentID += "x" },
		"claim":       func(v *store.ExitReviewFreezeInput) { v.ClaimActionID += "x" },
		"role":        func(v *store.ExitReviewFreezeInput) { v.ActorRole = "auditor" },
		"actor":       func(v *store.ExitReviewFreezeInput) { v.ActorID += "x" },
		"reference":   func(v *store.ExitReviewFreezeInput) { v.Reference += "x" },
		"evidence":    func(v *store.ExitReviewFreezeInput) { v.EvidenceHash = protocol.Digest([]byte("other")) },
	} {
		t.Run(name, func(t *testing.T) {
			v := freeze
			change(&v)
			if _, _, _, err := s.FreezeExitReview(ctx, v, f.signReview); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed freeze: %v", err)
			}
		})
	}
	verify := exitVerification(freeze, pending)
	checkVerify := func(input store.ExitReviewMutationInput, want error) {
		t.Helper()
		if _, _, _, err := s.AppendExitReviewEvent(ctx, input, f.signReview); !errors.Is(err, want) {
			t.Fatalf("verify: got %v, want %v", err, want)
		}
	}
	v := verify
	v.EffectiveDate = "2026-07-27"
	checkVerify(v, store.ErrExitReviewTransition)
	v = verify
	v.AcceptedAt = "2026-07-29T00:00:00Z"
	checkVerify(v, store.ErrExitReviewClockBeforeHead)
	checkVerify(verify, nil)
	v = verify
	v.IdempotencyKey = "verify-2"
	checkVerify(v, store.ErrExitReviewTransition)
	for name, change := range map[string]func(*store.ExitReviewMutationInput){
		"review":         func(v *store.ExitReviewMutationInput) { v.ReviewID += "x" },
		"action":         func(v *store.ExitReviewMutationInput) { v.Action = "reject" },
		"status":         func(v *store.ExitReviewMutationInput) { v.ResultingStatus = "rejected" },
		"effective date": func(v *store.ExitReviewMutationInput) { v.EffectiveDate = "2026-07-29" },
		"actor role":     func(v *store.ExitReviewMutationInput) { v.ActorRole = "buyer" },
		"actor id":       func(v *store.ExitReviewMutationInput) { v.ActorID += "x" },
		"case reference": func(v *store.ExitReviewMutationInput) { v.Reference += "x" },
		"audit evidence": func(v *store.ExitReviewMutationInput) { v.EvidenceHash = protocol.Digest([]byte("other")) },
		"reason":         func(v *store.ExitReviewMutationInput) { v.ReasonCode = "updated" },
		"payload":        func(v *store.ExitReviewMutationInput) { v.PayloadHash = protocol.ZeroHash },
	} {
		t.Run(name, func(t *testing.T) {
			v := verify
			change(&v)
			if _, _, _, err := s.AppendExitReviewEvent(ctx, v, f.signReview); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed verification: %v", err)
			}
		})
	}
	for _, query := range []store.ExitReviewQuery{
		{Limit: 1, Status: protocol.ExitReviewStatusPending},
		{Limit: 1, BeforeEventIndex: 2},
	} {
		if page, err := s.ExitReviews(ctx, query); err != nil || len(page.Items) != 0 {
			t.Errorf("%+v leaked outdated review: %d items, %v", query, len(page.Items), err)
		}
	}
	page, err := s.ExitReviews(ctx, store.ExitReviewQuery{Limit: 1, Status: protocol.ExitReviewStatusEligible, BeforeEventIndex: 3})
	if err != nil || len(page.Items) != 1 || page.Items[0].LatestEventIndex != 2 || page.NextEventIndex != 0 {
		t.Fatalf("eligible page: %d items, %v", len(page.Items), err)
	}
	if err := s.VerifyExitReviews(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
func (f *registryCaseRegressionFixture) signAllocation(e store.ExitAllocationEvent) ([]byte, error) {
	return ed25519.Sign(f.privateKey, protocol.ExitAllocationEventReceiptMessage(exitAllocationProtocolEvent(e))), nil
}

func (f *registryCaseRegressionFixture) verifiedExit(t *testing.T, freeze store.ExitReviewFreezeInput) store.ExitReview {
	t.Helper()
	_, pending, _, err := f.store.FreezeExitReview(t.Context(), freeze, f.signReview)
	if err != nil {
		t.Fatal(err)
	}
	_, review, _, err := f.store.AppendExitReviewEvent(t.Context(), exitVerification(freeze, pending), f.signReview)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.VerifyExitReviews(t.Context(), f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	return review
}

func newContractAllocation(review store.ExitReview) store.ExitAllocationCreateInput {
	return store.ExitAllocationCreateInput{
		ExitReviewID: review.Record.ReviewID, ExitVerificationEventHash: review.LatestEventHash,
		DecisionMode: protocol.ExitAllocationDecisionNoTransfer, OwnershipTransferCompletionEventHash: protocol.ZeroHash,
		BeneficiaryID: "contract/1", ContractReference: "ref:agreement", ContractTermsHash: protocol.Digest([]byte("terms")),
		EvidenceHash: protocol.ZeroHash, ActorID: "allocator/1", IdempotencyKey: "allocate-1",
		CandidateAllocationID: "xal_" + strings.Repeat("c", 32), CandidateEventID: "xae_" + strings.Repeat("c", 32),
		AcceptedAt: "2026-07-29T00:00:03Z", RegistryScope: review.Record.RegistryScope, RegistryKeyID: review.Record.RegistryKeyID,
	}
}

func allocationVerification(record store.ExitAllocationRecord) store.ExitAllocationVerifyInput {
	e := protocol.ExitAllocationEvent{
		AllocationID: record.AllocationID, Action: protocol.ExitAllocationActionVerify,
		ResultingStatus: protocol.ExitAllocationStatusVerifiedFinal, ActorRole: protocol.ExitAllocationActorVerifier,
		ActorID: "verifier/1", Reference: "case:verified", EvidenceHash: protocol.ZeroHash, RecordHash: record.RecordHash,
	}
	return store.ExitAllocationVerifyInput{
		AllocationID: e.AllocationID, ActorID: e.ActorID, Reference: e.Reference, EvidenceHash: e.EvidenceHash,
		IdempotencyKey: "verify-allocation-1", PayloadHash: protocol.Digest(protocol.ExitAllocationEventPayloadMessage(e)),
		CandidateEventID: "xae_" + strings.Repeat("d", 32), AcceptedAt: "2026-07-29T00:00:04Z",
		RegistryScope: record.RegistryScope, RegistryKeyID: record.RegistryKeyID,
	}
}

func TestExitAllocationLifecycle(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t, "JPY", "EUR")
	review := f.verifiedExit(t, freeze)
	s, ctx := f.store, t.Context()
	create := newContractAllocation(review)
	fail := errors.New("signer unavailable")
	offline := func(store.ExitAllocationEvent) ([]byte, error) { return nil, fail }
	if _, _, _, err := s.CreateExitAllocation(ctx, create, offline); !errors.Is(err, fail) {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.ExitAllocation(ctx, create.CandidateAllocationID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed create left a record: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.CreateExitAllocation(ctx, create, f.signAllocation)
		return dup, err
	}, "exit_allocations", "exit_allocation_settlement_sources", "exit_allocation_currency_allocations", "exit_allocation_events", "exit_allocation_state_rows")
	first, recorded, dup, err := s.CreateExitAllocation(ctx, create, f.signAllocation)
	if err != nil || dup || first.EventIndex != 1 || recorded.Status != protocol.ExitAllocationStatusRecorded {
		t.Fatalf("record: %q, event %d, duplicate %v, %v", recorded.Status, first.EventIndex, dup, err)
	}
	rows := recorded.Record.CurrencyAllocations
	sources := recorded.Record.SettlementSources
	if len(rows) != 2 || len(sources) != 2 {
		t.Fatalf("got %d currencies and %d settlements", len(rows), len(sources))
	}
	for i, code := range []string{"EUR", "JPY"} {
		if rows[i].CurrencyCode != code || rows[i].BeneficiaryID != create.BeneficiaryID ||
			rows[i].AllocatedMinor != 0 || rows[i].DistributableMinor != 0 || rows[i].FractionDigits != []int64{2, 0}[i] ||
			sources[i].SettlementID != review.Record.Settlements[i].SettlementID || sources[i].CurrencyCode != code {
			t.Fatalf("allocation for %s: %+v, source %s", code, rows[i], sources[i].SettlementID)
		}
	}
	verify := allocationVerification(recorded.Record)
	if _, _, _, err := s.VerifyExitAllocation(ctx, verify, offline); !errors.Is(err, fail) {
		t.Fatalf("verify: %v", err)
	}
	recorded.Events = []store.ExitAllocationEvent{first}
	if got, err := s.ExitAllocation(ctx, verify.AllocationID); err != nil || !reflect.DeepEqual(got, recorded) {
		t.Fatalf("failed verification changed state: %v", err)
	}
	checkInsertRollback(t, s, func() (bool, error) {
		_, _, dup, err := s.VerifyExitAllocation(ctx, verify, f.signAllocation)
		return dup, err
	}, "exit_allocation_events", "exit_allocation_state_rows")
	second, final, dup, err := s.VerifyExitAllocation(ctx, verify, f.signAllocation)
	if err != nil || dup || second.EventIndex != 2 || second.PreviousAllocationEventHash != first.EventHash || final.Status != protocol.ExitAllocationStatusVerifiedFinal {
		t.Fatalf("verify: %q, event %d, duplicate %v, %v", final.Status, second.EventIndex, dup, err)
	}
	final.Events = []store.ExitAllocationEvent{first, second}
	if e, current, dup, err := s.CreateExitAllocation(ctx, create, offline); err != nil || !dup || !reflect.DeepEqual(e, first) || !reflect.DeepEqual(current, final) {
		t.Fatalf("create replay: duplicate %v, %v", dup, err)
	}
	if e, current, dup, err := s.VerifyExitAllocation(ctx, verify, offline); err != nil || !dup || !reflect.DeepEqual(e, second) || !reflect.DeepEqual(current, final) {
		t.Fatalf("verification replay: duplicate %v, %v", dup, err)
	}
	if err := s.VerifyExitAllocations(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	for _, query := range []store.ExitAllocationQuery{
		{Limit: 1, Status: protocol.ExitAllocationStatusRecorded},
		{Limit: 1, BeforeEventIndex: 2},
		{Limit: 1, DecisionMode: protocol.ExitAllocationDecisionCompletedTransfer},
	} {
		if page, err := s.ExitAllocations(ctx, query); err != nil || len(page.Items) != 0 {
			t.Errorf("%+v leaked outdated allocation: %d items, %v", query, len(page.Items), err)
		}
	}
	page, err := s.ExitAllocations(ctx, store.ExitAllocationQuery{Limit: 1, Status: final.Status, DecisionMode: create.DecisionMode, BeforeEventIndex: 3})
	if err != nil || len(page.Items) != 1 || page.Items[0].LatestEventHash != second.EventHash || page.NextEventIndex != 0 {
		t.Fatalf("verified page: %d items, %v", len(page.Items), err)
	}
}
func TestExitAllocationLifecycleRejectsConflictingReplaysAndStaleReviews(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t)
	review := f.verifiedExit(t, freeze)
	s, ctx := f.store, t.Context()
	create := newContractAllocation(review)
	type input = store.ExitAllocationCreateInput
	for _, tc := range []struct {
		name   string
		change func(*input)
		want   error
	}{
		{"missing review", func(v *input) { v.ExitReviewID = "exr_" + strings.Repeat("c", 32) }, store.ErrExitAllocationExitBoundary},
		{"stale approval", func(v *input) { v.ExitVerificationEventHash = protocol.ZeroHash }, store.ErrExitAllocationExitBoundary},
		{"before approval", func(v *input) { v.AcceptedAt = freeze.AcceptedAt }, store.ErrExitAllocationClockBeforeHead},
		{"missing beneficiary", func(v *input) { v.BeneficiaryID = "" }, store.ErrExitAllocationTransferBoundary},
		{"unexpected transfer", func(v *input) { v.OwnershipTransferID = "otf_" + strings.Repeat("a", 32) }, store.ErrExitAllocationTransferBoundary},
		{"unexpected completion", func(v *input) { v.OwnershipTransferCompletionEventHash = review.LatestEventHash }, store.ErrExitAllocationTransferBoundary},
		{"missing transfer", func(v *input) { v.DecisionMode = protocol.ExitAllocationDecisionCompletedTransfer }, store.ErrExitAllocationTransferBoundary},
		{"unknown decision", func(v *input) { v.DecisionMode = "unknown" }, store.ErrExitAllocationTransferBoundary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := create
			tc.change(&v)
			if _, _, _, err := s.CreateExitAllocation(ctx, v, f.signAllocation); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	_, result, dup, err := s.CreateExitAllocation(ctx, create, f.signAllocation)
	if err != nil || dup || result.Record.SettlementSourceCount != 0 || result.Record.CurrencyAllocationCount != 0 {
		t.Fatalf("allocation without settlements: duplicate %v, %v", dup, err)
	}
	for name, change := range map[string]func(*input){
		"review":      func(v *input) { v.ExitReviewID += "x" },
		"approval":    func(v *input) { v.ExitVerificationEventHash = protocol.ZeroHash },
		"mode":        func(v *input) { v.DecisionMode = protocol.ExitAllocationDecisionCompletedTransfer },
		"transfer":    func(v *input) { v.OwnershipTransferID = "otf_" + strings.Repeat("a", 32) },
		"beneficiary": func(v *input) { v.BeneficiaryID = "contract/2" },
		"reference":   func(v *input) { v.ContractReference += "x" },
		"terms":       func(v *input) { v.ContractTermsHash = protocol.ZeroHash },
		"evidence":    func(v *input) { v.EvidenceHash = create.ContractTermsHash },
		"allocator":   func(v *input) { v.ActorID += "x" },
	} {
		t.Run(name, func(t *testing.T) {
			v := create
			change(&v)
			if _, _, _, err := s.CreateExitAllocation(ctx, v, f.signAllocation); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed allocation: %v", err)
			}
		})
	}
	create.IdempotencyKey = "allocate-2"
	if _, _, _, err := s.CreateExitAllocation(ctx, create, f.signAllocation); !errors.Is(err, store.ErrExitAllocationAlreadyExists) {
		t.Fatalf("same review twice: %v", err)
	}
	verify := allocationVerification(result.Record)
	if _, _, _, err := s.VerifyExitAllocation(ctx, verify, f.signAllocation); err != nil {
		t.Fatal(err)
	}
	type verification = store.ExitAllocationVerifyInput
	for name, change := range map[string]func(*verification){
		"allocation":             func(v *verification) { v.AllocationID += "x" },
		"verifier":               func(v *verification) { v.ActorID += "x" },
		"verification reference": func(v *verification) { v.Reference += "x" },
		"verification evidence":  func(v *verification) { v.EvidenceHash = create.ContractTermsHash },
		"verification payload":   func(v *verification) { v.PayloadHash = protocol.ZeroHash },
	} {
		t.Run(name, func(t *testing.T) {
			v := verify
			change(&v)
			if _, _, _, err := s.VerifyExitAllocation(ctx, v, f.signAllocation); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("changed verification: %v", err)
			}
		})
	}
	verify.IdempotencyKey = "verify-2"
	if _, _, _, err := s.VerifyExitAllocation(ctx, verify, f.signAllocation); !errors.Is(err, store.ErrExitAllocationTransition) {
		t.Fatalf("second verification: %v", err)
	}
	if err := s.VerifyExitAllocations(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}
