package httpapi_test

import (
	"context"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Test-controlled replies for the operator endpoints. Authorisation, token
// expiry, rollback and historical SQL projections are checked at the adapter.
type operatorReplies struct {
	operatorErr  error
	head, issued store.OperatorAuditEvent
	replies      map[string]store.OperatorAuditEvent
	claims       map[string]store.OperatorClaimStatus
	private      map[string]store.OperatorClaimSubmission
	review       store.OperatorClaimReview
	historical   []store.LeaderboardRecord
	members      []store.LeaderboardDeploymentRecord
	settlement   store.SettlementRecord
	history      map[string]store.SettlementHistoryPage
}

func (s *validationStore) AppendOperatorAction(_ context.Context, in store.OperatorActionInput, sign store.OperatorAuditSigner) (store.OperatorAuditEvent, bool, error) {
	if err := s.failure(); err != nil {
		return store.OperatorAuditEvent{}, false, err
	}
	if prev, ok := s.replies[in.IdempotencyKey]; ok {
		return prev, true, nil
	}
	e := store.OperatorAuditEvent{Action: in.Action, ActionID: in.CandidateActionID, DeploymentID: in.DeploymentID,
		SubjectDeploymentID: in.DeploymentID, AcceptedAt: in.AcceptedAt, RegistryKeyID: in.RegistryKeyID,
		AuditIndex: s.head.AuditIndex + 1, PreviousAuditHash: s.head.AuditHash, PayloadHash: in.PayloadHash}
	if e.AuditIndex == 1 {
		e.PreviousAuditHash = protocol.ZeroHash
	}
	id := in.DeploymentID
	c := s.claims[id]
	var submission store.OperatorClaimSubmission
	switch in.Action {
	case protocol.OperatorActionClaim:
		e.GroupID = in.CandidateGroupID
		if c.GroupID != "" {
			e.GroupID = c.GroupID
		}
		submission = store.OperatorClaimSubmission{
			LegalName: in.LegalName, RegistrationNumber: in.RegistrationNumber, Jurisdiction: in.Jurisdiction, RegisteredAddress: in.RegisteredAddress,
			Website: in.Website, VerificationContactEmail: in.VerificationContactEmail, VerificationContactName: in.VerificationContactName,
			VerificationContactRole: in.VerificationContactRole, AuthorityAttested: in.AuthorityAttested, OperatorAvatarURL: in.OperatorAvatarURL,
		}
	case protocol.OperatorActionIssueClientToken:
		e.GroupID = c.GroupID
		e.TokenID, e.ClientTokenHash, e.TokenExpiresAt = in.CandidateTokenID, in.CandidateClientTokenHash, in.CandidateTokenExpiresAt
		s.issued = e
	case protocol.OperatorActionRevokeClientToken:
		e.TokenID = in.TokenID
	case protocol.OperatorActionRedeemClientToken:
		if in.ClientTokenHash != s.issued.ClientTokenHash {
			return store.OperatorAuditEvent{}, false, store.ErrNotFound
		}
		e.RelatedDeploymentID, e.GroupID = s.issued.DeploymentID, s.issued.GroupID
		e.TokenID, e.ClientTokenHash = s.issued.TokenID, in.ClientTokenHash
		if c.ClaimActionID != "" {
			e.LinkID = in.CandidateLinkID
		} else {
			submission = s.private[e.RelatedDeploymentID]
			e.SourceClaimActionID, e.SourcePrivateRecordHash = submission.ClaimActionID, submission.PrivateRecordHash
		}
	case protocol.OperatorActionRevokeGroupLink:
		e.LinkID, e.GroupID, e.RelatedDeploymentID = in.LinkID, s.issued.GroupID, s.issued.DeploymentID
	case protocol.OperatorActionDeactivateDeployment, protocol.OperatorActionWithdrawClaim:
		e.ClaimState, e.GroupID = protocol.OperatorClaimStateWithdrawn, c.GroupID
		if s.head.DeploymentID == id && s.head.LinkID != "" {
			e.GroupID, e.LinkID, e.RelatedDeploymentID = s.head.GroupID, s.head.LinkID, s.head.RelatedDeploymentID
		}
		c.VerificationState = protocol.OperatorClaimStateWithdrawn
		s.claims[id] = c
	}
	if submission.LegalName != "" {
		e.ClaimState = protocol.OperatorClaimStatePendingReview
	}
	e.AuditHash = protocol.Digest(protocol.OperatorAuditMessage(e.AuditIndex, e.ActionID, id, e.SubjectDeploymentID,
		e.RelatedDeploymentID, e.Action, e.PayloadHash, e.AcceptedAt, e.ClaimState, e.GroupID, e.LinkID, e.TokenID,
		e.ClientTokenHash, e.SourceClaimActionID, e.SourcePrivateRecordHash, e.TokenExpiresAt, e.PreviousAuditHash))
	signature, err := sign(e)
	if err != nil {
		return store.OperatorAuditEvent{}, false, err
	}
	e.ReceiptSignature = signature
	if submission.LegalName != "" {
		submission.DeploymentID, submission.ClaimActionID, submission.GroupID = id, e.ActionID, e.GroupID
		submission.PrivateRecordHash = protocol.Digest([]byte(e.ActionID))
		s.private[id] = submission
		s.claims[id] = store.OperatorClaimStatus{DeploymentID: id, GroupID: e.GroupID, ClaimActionID: e.ActionID,
			VerificationState: e.ClaimState, SubmittedAt: in.AcceptedAt, ClaimAuditIndex: e.AuditIndex, ClaimAuditHash: e.AuditHash, LegalName: submission.LegalName}
	}
	s.writes++
	if s.replies != nil {
		s.replies[in.IdempotencyKey] = e
	}
	s.head = e
	return e, false, nil
}

func (s *validationStore) OperatorClaimStatus(_ context.Context, id string) (store.OperatorClaimStatus, error) {
	if row, ok := s.claims[id]; ok {
		return row, nil
	}
	return store.OperatorClaimStatus{}, store.ErrNotFound
}
func (s *validationStore) OperatorClaimSubmission(ctx context.Context, id string) (store.OperatorClaimSubmission, store.OperatorClaimStatus, error) {
	c, err := s.OperatorClaimStatus(ctx, id)
	return s.private[id], c, err
}
func (s *validationStore) DecideOperatorClaim(_ context.Context, in store.OperatorClaimReviewInput, sign store.OperatorClaimReviewSigner) (store.OperatorClaimReview, bool, error) {
	if err := s.failure(); err != nil {
		return store.OperatorClaimReview{}, false, err
	}
	if in.IdempotencyKey == s.review.IdempotencyKey {
		return s.review, true, nil
	}
	c := s.claims[in.DeploymentID]
	if c.GroupID != in.GroupID || c.ClaimActionID != in.ClaimActionID || c.LegalName != in.LegalName {
		return store.OperatorClaimReview{}, false, store.ErrOperatorClaimStale
	}
	r := store.OperatorClaimReview{ReviewID: in.CandidateReviewID, ReviewIndex: s.review.ReviewIndex + 1, DeploymentID: in.DeploymentID, GroupID: in.GroupID,
		ClaimActionID: in.ClaimActionID, LegalName: in.LegalName, Decision: in.Decision, ReviewerID: in.ReviewerID, ReviewReference: in.ReviewReference,
		IdempotencyKey: in.IdempotencyKey, ReviewedAt: in.ReviewedAt, RegistryKeyID: in.RegistryKeyID, ReviewHash: protocol.Digest([]byte(in.CandidateReviewID))}
	sig, err := sign(r)
	r.Signature = sig
	s.review = r
	c.ReviewID, c.ReviewIndex, c.ReviewHash, c.ApprovedAt, c.VerificationState = r.ReviewID, r.ReviewIndex, r.ReviewHash, r.ReviewedAt, r.Decision
	s.claims[in.DeploymentID] = c
	return r, false, err
}

func (s *validationStore) showClaims(ids ...string) {
	s.rows = nil
	for _, id := range ids {
		c := s.claims[id]
		s.rows = append(s.rows, store.LeaderboardRecord{RowID: c.GroupID, GroupID: c.GroupID, View: "claimed", DeploymentCount: 1,
			ClaimState: c.VerificationState, Label: c.LegalName, AvatarURL: s.private[id].OperatorAvatarURL})
	}
}
func (s *validationStore) LeaderboardRows(_ context.Context, q store.LeaderboardQuery) ([]store.LeaderboardRecord, error) {
	rows := s.rows
	if s.historical != nil && q.ThroughAuditIndex == 2 {
		rows = s.historical
	}
	for i, r := range rows {
		if r.View != q.View {
			return nil, store.ErrNotFound
		}
		if q.HasAfter && q.AfterID == r.RowID {
			return rows[i+1:], nil
		}
	}
	return rows, nil
}
func (s *validationStore) LeaderboardDeployments(_ context.Context, q store.LeaderboardDeploymentQuery) ([]store.LeaderboardDeploymentRecord, error) {
	for i, r := range s.members {
		if r.GroupID != q.GroupID {
			return nil, store.ErrNotFound
		}
		if q.HasAfter && q.AfterID == r.DeploymentID {
			return s.members[i+1:], nil
		}
	}
	return s.members, nil
}
