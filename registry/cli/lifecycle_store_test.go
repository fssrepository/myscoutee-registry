package cli

import (
	"context"
	"crypto/ed25519"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Only the persistence boundary is scripted. Command parsing, input validation,
// signing, error mapping and JSON output use the normal implementation.
type lifecycleStore struct {
	store.Store
	revision          store.OperationalRevision
	boundaries        int
	nextErr, auditErr error
	review            store.ExitReview
	transfer          store.OwnershipTransfer
	allocation        store.ExitAllocation
	eligibility       store.OperatorClaimEligibility
}

func (s *lifecycleStore) failure() error { err := s.nextErr; s.nextErr = nil; return err }
func (s *lifecycleStore) OperationalRevision(context.Context) (store.OperationalRevision, error) {
	return s.revision, nil
}
func (s *lifecycleStore) VerifyOperationalBoundary(context.Context, ed25519.PublicKey, string, string) error {
	s.boundaries++
	return nil
}
func (*lifecycleStore) VerifyRegistryCases(context.Context, []byte, string, string) error { return nil }
func (*lifecycleStore) VerifyExitReviews(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyOwnershipTransfers(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (s *lifecycleStore) VerifyExitAllocations(context.Context, ed25519.PublicKey, string, string) error {
	return s.auditErr
}
func (*lifecycleStore) VerifyLedger(context.Context) error           { return nil }
func (*lifecycleStore) VerifyLedgerWeightRows(context.Context) error { return nil }
func (*lifecycleStore) VerifyRecords(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifySettlements(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyCheckpoints(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyOperatorNetwork(context.Context, []byte, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyAnnouncements(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyGlobalIdentities(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*lifecycleStore) VerifyMerkleTree(context.Context) error { return nil }

func (s *lifecycleStore) FreezeExitReview(_ context.Context, in store.ExitReviewFreezeInput, sign store.ExitReviewEventSigner) (store.ExitReviewEvent, store.ExitReview, bool, error) {
	if err := s.failure(); err != nil {
		return store.ExitReviewEvent{}, store.ExitReview{}, false, err
	}
	if len(s.review.Events) > 0 {
		return s.review.Events[0], s.review, true, nil
	}
	member := store.ExitReviewDeployment{DeploymentID: in.TargetDeploymentID, ClaimActionID: in.ClaimActionID, ClaimState: protocol.OperatorClaimStateApproved, EligibilityState: protocol.OperatorEligibilityActive}
	boundary := store.ExitReviewSettlementBoundary{CurrencyCode: "EUR"}
	r := store.ExitReviewRecord{ReviewID: in.CandidateReviewID, TargetDeploymentID: in.TargetDeploymentID, ClaimActionID: in.ClaimActionID, GroupID: in.GroupID,
		RecordDate: in.RecordDate, RecordHash: protocol.Digest([]byte(in.CandidateReviewID)), ThroughLedgerIndex: 2, ThroughSettlementLedgerIndex: 2, MerkleTreeSize: 2,
		DeploymentCount: 1, Deployments: []store.ExitReviewDeployment{member}, SettlementBoundaryCount: 1, Settlements: []store.ExitReviewSettlementBoundary{boundary},
		MembershipHash:         protocol.ExitReviewMembershipHash([]protocol.ExitReviewDeployment{protocol.ExitReviewDeployment(member)}),
		SettlementBoundaryHash: protocol.ExitReviewSettlementBoundaryHash([]protocol.ExitReviewSettlementBoundary{protocol.ExitReviewSettlementBoundary(boundary)})}
	s.review.Record = r
	return s.reviewReply(in.CandidateEventID, protocol.ExitReviewActionFreeze, protocol.ExitReviewStatusPending, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) AppendExitReviewEvent(_ context.Context, in store.ExitReviewMutationInput, sign store.ExitReviewEventSigner) (store.ExitReviewEvent, store.ExitReview, bool, error) {
	if err := s.failure(); err != nil {
		return store.ExitReviewEvent{}, store.ExitReview{}, false, err
	}
	return s.reviewReply(in.CandidateEventID, in.Action, in.ResultingStatus, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) reviewReply(id, action, status, key string, sign store.ExitReviewEventSigner) (store.ExitReviewEvent, store.ExitReview, bool, error) {
	r := &s.review
	for _, e := range r.Events {
		if key == e.IdempotencyKey {
			return e, *r, true, nil
		}
	}
	e := store.ExitReviewEvent{EventID: id, Action: action, ResultingStatus: status, ReviewID: r.Record.ReviewID, RecordHash: r.Record.RecordHash, IdempotencyKey: key,
		PreviousReviewEventHash: r.LatestEventHash, EventHash: protocol.Digest([]byte(id))}
	sig, err := sign(e)
	e.Signature = sig
	r.Status, r.LatestEventHash = status, e.EventHash
	r.Events = append(r.Events, e)
	return e, *r, false, err
}
func (s *lifecycleStore) ExitReview(_ context.Context, id string) (store.ExitReview, error) {
	if id != s.review.Record.ReviewID {
		return store.ExitReview{}, store.ErrNotFound
	}
	return s.review, nil
}
func (s *lifecycleStore) ExitReviews(_ context.Context, q store.ExitReviewQuery) (store.ExitReviewPage, error) {
	if q.Status != s.review.Status || q.Limit != 10 {
		return store.ExitReviewPage{}, store.ErrNotFound
	}
	return store.ExitReviewPage{Items: []store.ExitReview{s.review}}, nil
}

func (s *lifecycleStore) PrepareOwnershipTransfer(_ context.Context, in store.OwnershipTransferPrepareInput, sign store.OwnershipTransferEventSigner) (store.OwnershipTransferEvent, store.OwnershipTransfer, bool, error) {
	if err := s.failure(); err != nil {
		return store.OwnershipTransferEvent{}, store.OwnershipTransfer{}, false, err
	}
	if len(s.transfer.Events) == 0 {
		s.transfer.Record = store.OwnershipTransferRecord{TransferID: in.CandidateTransferID, ExitReviewID: in.ExitReviewID,
			SourceGroupID: in.SourceGroupID, TargetGroupID: in.TargetGroupID, ExitRecordHash: s.review.Record.RecordHash,
			ExitVerificationEventHash: in.ExitVerificationEventHash, RecordHash: protocol.Digest([]byte(in.CandidateTransferID))}
	}
	return s.transferReply(in.CandidateEventID, protocol.OwnershipTransferActionPrepare, protocol.OwnershipTransferStatusPrepared, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) AppendOwnershipTransferEvent(_ context.Context, in store.OwnershipTransferMutationInput, sign store.OwnershipTransferEventSigner) (store.OwnershipTransferEvent, store.OwnershipTransfer, bool, error) {
	if err := s.failure(); err != nil {
		return store.OwnershipTransferEvent{}, store.OwnershipTransfer{}, false, err
	}
	return s.transferReply(in.CandidateEventID, in.Action, in.ResultingStatus, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) transferReply(id, action, status, key string, sign store.OwnershipTransferEventSigner) (store.OwnershipTransferEvent, store.OwnershipTransfer, bool, error) {
	r := &s.transfer
	for _, e := range r.Events {
		if key == e.IdempotencyKey {
			return e, *r, true, nil
		}
	}
	e := store.OwnershipTransferEvent{EventID: id, Action: action, ResultingStatus: status, TransferID: r.Record.TransferID, RecordHash: r.Record.RecordHash, IdempotencyKey: key,
		PreviousTransferEventHash: r.LatestEventHash, EventHash: protocol.Digest([]byte(id))}
	sig, err := sign(e)
	e.Signature = sig
	r.Status, r.LatestEventHash = status, e.EventHash
	r.Events = append(r.Events, e)
	if action == protocol.OwnershipTransferActionComplete {
		r.Membership = &store.OwnershipTransferMembership{SourceGroupID: r.Record.SourceGroupID, TargetGroupID: r.Record.TargetGroupID, CompletionEventHash: e.EventHash}
	}
	return e, *r, false, err
}
func (s *lifecycleStore) OwnershipTransfer(_ context.Context, id string) (store.OwnershipTransfer, error) {
	if id != s.transfer.Record.TransferID {
		return store.OwnershipTransfer{}, store.ErrNotFound
	}
	return s.transfer, nil
}
func (s *lifecycleStore) OwnershipTransfers(_ context.Context, q store.OwnershipTransferQuery) (store.OwnershipTransferPage, error) {
	if q.Status != s.transfer.Status || q.Limit != 10 {
		return store.OwnershipTransferPage{}, store.ErrNotFound
	}
	return store.OwnershipTransferPage{Items: []store.OwnershipTransfer{s.transfer}}, nil
}

func (s *lifecycleStore) CreateExitAllocation(_ context.Context, in store.ExitAllocationCreateInput, sign store.ExitAllocationEventSigner) (store.ExitAllocationEvent, store.ExitAllocation, bool, error) {
	if err := s.failure(); err != nil {
		return store.ExitAllocationEvent{}, store.ExitAllocation{}, false, err
	}
	if len(s.allocation.Events) == 0 {
		source := store.ExitAllocationSettlementSource{CurrencyCode: "EUR", DistributableMinor: 10000}
		currency := store.ExitAllocationCurrency{CurrencyCode: "EUR", DistributableMinor: 10000, AllocatedMinor: 10000, BeneficiaryType: protocol.ExitAllocationBeneficiaryOperatorGroup, BeneficiaryID: s.transfer.Record.TargetGroupID}
		s.allocation.Record = store.ExitAllocationRecord{AllocationID: in.CandidateAllocationID, OwnershipTransferID: in.OwnershipTransferID, DecisionMode: in.DecisionMode,
			BeneficiaryType: currency.BeneficiaryType, BeneficiaryID: currency.BeneficiaryID, RecordHash: protocol.Digest([]byte(in.CandidateAllocationID)),
			SettlementSourceCount: 1, SettlementSources: []store.ExitAllocationSettlementSource{source}, CurrencyAllocationCount: 1, CurrencyAllocations: []store.ExitAllocationCurrency{currency},
			SettlementSourceHash:   protocol.ExitAllocationSettlementSourceHash([]protocol.ExitAllocationSettlementSource{protocol.ExitAllocationSettlementSource(source)}),
			CurrencyAllocationHash: protocol.ExitAllocationCurrencyHash([]protocol.ExitAllocationCurrency{protocol.ExitAllocationCurrency(currency)})}
	}
	return s.allocationReply(in.CandidateEventID, protocol.ExitAllocationActionCreate, protocol.ExitAllocationStatusRecorded, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) VerifyExitAllocation(_ context.Context, in store.ExitAllocationVerifyInput, sign store.ExitAllocationEventSigner) (store.ExitAllocationEvent, store.ExitAllocation, bool, error) {
	if err := s.failure(); err != nil {
		return store.ExitAllocationEvent{}, store.ExitAllocation{}, false, err
	}
	return s.allocationReply(in.CandidateEventID, protocol.ExitAllocationActionVerify, protocol.ExitAllocationStatusVerifiedFinal, in.IdempotencyKey, sign)
}
func (s *lifecycleStore) allocationReply(id, action, status, key string, sign store.ExitAllocationEventSigner) (store.ExitAllocationEvent, store.ExitAllocation, bool, error) {
	r := &s.allocation
	for _, e := range r.Events {
		if key == e.IdempotencyKey {
			return e, *r, true, nil
		}
	}
	e := store.ExitAllocationEvent{EventID: id, Action: action, ResultingStatus: status, AllocationID: r.Record.AllocationID, RecordHash: r.Record.RecordHash, IdempotencyKey: key,
		PreviousAllocationEventHash: r.LatestEventHash, EventHash: protocol.Digest([]byte(id))}
	sig, err := sign(e)
	e.Signature = sig
	r.Status, r.LatestEventHash = status, e.EventHash
	r.Events = append(r.Events, e)
	return e, *r, false, err
}
func (s *lifecycleStore) ExitAllocation(_ context.Context, id string) (store.ExitAllocation, error) {
	if id != s.allocation.Record.AllocationID {
		return store.ExitAllocation{}, store.ErrNotFound
	}
	return s.allocation, nil
}
func (s *lifecycleStore) ExitAllocations(_ context.Context, q store.ExitAllocationQuery) (store.ExitAllocationPage, error) {
	if q.Status != s.allocation.Status || q.Limit != 10 || q.DecisionMode != s.allocation.Record.DecisionMode {
		return store.ExitAllocationPage{}, store.ErrNotFound
	}
	return store.ExitAllocationPage{Items: []store.ExitAllocation{s.allocation}}, nil
}
func (s *lifecycleStore) DecideOperatorClaimEligibility(_ context.Context, in store.OperatorClaimEligibilityInput, sign store.OperatorClaimEligibilitySigner) (store.OperatorClaimEligibility, bool, error) {
	if err := s.failure(); err != nil {
		return store.OperatorClaimEligibility{}, false, err
	}
	if in.IdempotencyKey == s.eligibility.IdempotencyKey {
		return s.eligibility, true, nil
	}
	e := store.OperatorClaimEligibility{EligibilityID: in.CandidateEligibilityID, EligibilityIndex: s.eligibility.EligibilityIndex + 1, Decision: in.Decision,
		ReasonCode: in.ReasonCode, IdempotencyKey: in.IdempotencyKey, PreviousEligibilityHash: s.eligibility.EligibilityHash, EligibilityHash: protocol.Digest([]byte(in.CandidateEligibilityID))}
	sig, err := sign(e)
	e.Signature = sig
	s.eligibility = e
	return e, false, err
}
func (*lifecycleStore) RevenueSummary(_ context.Context, q store.RevenueQuery) (protocol.RevenueSummary, error) {
	return protocol.RevenueSummary{Period: q.Period, CurrencyCode: q.CurrencyCode, DeploymentID: q.DeploymentID, NetMinor: 200000, ActiveBatchCount: 1}, nil
}
func (*lifecycleStore) SettlementHistory(_ context.Context, q store.SettlementHistoryQuery) (store.SettlementHistoryPage, error) {
	return store.SettlementHistoryPage{Items: []protocol.SettlementHistoryItem{{SettlementID: "settlement", CurrencyCode: q.CurrencyCode, Period: "2026-06"}}}, nil
}
func (*lifecycleStore) CalculateSettlement(_ context.Context, in store.SettlementCalculationInput, _ store.SettlementSigner) (store.SettlementRecord, bool, error) {
	return store.SettlementRecord{SettlementID: "settlement", CurrencyCode: in.CurrencyCode, Period: in.Period}, true, nil
}

func (s *lifecycleStore) MerkleInclusionProof(_ context.Context, index, size int64) (store.MerkleInclusionRecord, error) {
	leaf, err := protocol.MerkleLeafHash(protocol.ZeroHash)
	if err != nil {
		return store.MerkleInclusionRecord{}, err
	}
	return store.MerkleInclusionRecord{LedgerIndex: index, TreeSize: size, LedgerEntryHash: protocol.ZeroHash, LeafHash: leaf, RootHash: leaf}, s.failure()
}
func (s *lifecycleStore) MerkleConsistencyProof(_ context.Context, old, size int64) (store.MerkleConsistencyRecord, error) {
	return store.MerkleConsistencyRecord{OldTreeSize: old, NewTreeSize: size, OldRootHash: protocol.MerkleEmptyRoot(), NewRootHash: protocol.MerkleEmptyRoot()}, s.failure()
}
func (s *lifecycleStore) GlobalIdentityDedupSnapshot(_ context.Context, period string) (protocol.GlobalIdentityDedupSnapshot, error) {
	return protocol.GlobalIdentityDedupSnapshot{Period: period, Revision: 3}, s.failure()
}
