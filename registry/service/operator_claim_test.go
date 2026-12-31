package service

import (
	"strings"
	"testing"
)

func TestClaimDecisionValidation(t *testing.T) {
	s, audit := auditedRegistry()
	id := strings.Repeat("a", 32)
	valid := OperatorClaimRejection{DeploymentID: "dep_" + id, ClaimActionID: "opa_" + id, GroupID: "opg_" + id,
		LegalName: "Example", ReviewerID: "reviewer", ReviewReference: "case/1", ReasonCode: "missing-data", IdempotencyKey: "decision-1"}
	for _, tc := range []struct {
		review, eligibility string
		change              func(*OperatorClaimRejection)
	}{
		{"", "", func(*OperatorClaimRejection) {}},
		{"deployment_id", "deployment_id", func(q *OperatorClaimRejection) { q.DeploymentID = q.GroupID }},
		{"claim_action_id", "claim_action_id", func(q *OperatorClaimRejection) { q.ClaimActionID = "" }},
		{"group_id", "group_id", func(q *OperatorClaimRejection) { q.GroupID = q.DeploymentID }},
		{"legal_name", "legal_name", func(q *OperatorClaimRejection) { q.LegalName = " " }},
		{"reviewer_id", "actor_id", func(q *OperatorClaimRejection) { q.ReviewerID = "" }},
		{"reviewer_id", "actor_id", func(q *OperatorClaimRejection) { q.ReviewerID = "name@example.test" }},
		{"reviewer_id", "actor_id", func(q *OperatorClaimRejection) { q.ReviewerID = strings.Repeat("a", 121) }},
		{"review_reference", "decision_reference", func(q *OperatorClaimRejection) { q.ReviewReference = "" }},
		{"review_reference", "decision_reference", func(q *OperatorClaimRejection) { q.ReviewReference = "two words" }},
		{"review_reference", "decision_reference", func(q *OperatorClaimRejection) { q.ReviewReference = strings.Repeat("a", 241) }},
		{"reason_code", "reason_code", func(q *OperatorClaimRejection) { q.ReasonCode = "INVALID" }},
		{"idempotency_key", "idempotency_key", func(q *OperatorClaimRejection) { q.IdempotencyKey = "short" }},
	} {
		t.Run(tc.review, func(t *testing.T) {
			q := valid
			tc.change(&q)
			_, err := s.RejectOperatorClaim(t.Context(), q)
			checkExitError(t, err, audit, tc.review)
			_, err = s.SuspendOperatorClaim(t.Context(), OperatorClaimSuspension{
				DeploymentID: q.DeploymentID, ClaimActionID: q.ClaimActionID, GroupID: q.GroupID, LegalName: q.LegalName,
				ActorID: q.ReviewerID, DecisionReference: q.ReviewReference, ReasonCode: q.ReasonCode, IdempotencyKey: q.IdempotencyKey,
			})
			checkExitError(t, err, audit, tc.eligibility)
		})
	}
}

func TestOperatorReviewStatus(t *testing.T) {
	for _, status := range []string{"PENDING_REVIEW", "APPROVED", "REJECTED", "WITHDRAWN"} {
		internal, err := operatorVerificationState(" "+strings.ToLower(status)+" ", true)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := operatorVerificationState(internal, false); err != nil || got != status {
			t.Fatal(got, err)
		}
	}
	if _, err := operatorVerificationState("unknown", false); err == nil {
		t.Error("accepted invalid stored status")
	}
	s, _ := auditedRegistry()
	for _, tc := range []struct {
		status       string
		limit        int
		after, field string
	}{
		{"unknown", 0, "", "status"}, {"", -1, "", "limit"}, {"", 201, "", "limit"}, {"", 0, "bad", "after_deployment_id"},
	} {
		if _, err := s.OperatorClaimsForReview(t.Context(), tc.status, tc.limit, tc.after); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if _, err := s.OperatorClaimForReview(t.Context(), "bad"); err == nil || !strings.Contains(err.Error(), "deployment_id") {
		t.Fatal(err)
	}
}
