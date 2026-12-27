package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

// Use a registry with a failed audit. A well-formed request must reach the
// audit check and stop before storage. Malformed commands fail validation first.
func auditedRegistry() (*Service, error) {
	now := time.Date(2028, 3, 1, 1, 30, 0, 0, time.FixedZone("local", 2*60*60))
	failure := errors.New("audit unavailable")
	s := New(nil, nil, Options{Now: func() time.Time { return now }})
	s.integrityFailure = failure
	return s, failure
}

func checkExitError(t *testing.T, err, audit error, field string) {
	t.Helper()
	if field == "" {
		if !errors.Is(err, audit) {
			t.Fatalf("expected audit failure, got %v", err)
		}
	} else if err == nil || errors.Is(err, audit) || !strings.Contains(err.Error(), field) {
		t.Fatalf("expected validation of %s, got %v", field, err)
	}
}

func TestExitFreezeCompletedUTCDayAndActor(t *testing.T) {
	s, audit := auditedRegistry()
	id := strings.Repeat("a", 32)
	valid := ExitReviewFreeze{RecordDate: "2028-02-28", TargetDeploymentID: "dep_" + id, ClaimActionID: "opa_" + id, GroupID: "opg_" + id, ActorRole: "buyer", ActorID: "buyer/1", Reference: "case-1", IdempotencyKey: "freeze-1"}
	for _, tc := range []struct {
		name, field string
		change      func(*ExitReviewFreeze)
	}{
		{"completed day", "", func(q *ExitReviewFreeze) {}},
		{"leap day still in progress", "record_date", func(q *ExitReviewFreeze) { q.RecordDate = "2028-02-29" }},
		{"impossible date", "record_date", func(q *ExitReviewFreeze) { q.RecordDate = "2027-02-29" }},
		{"deployment", "target_deployment_id", func(q *ExitReviewFreeze) { q.TargetDeploymentID = q.GroupID }},
		{"claim", "claim_action_id", func(q *ExitReviewFreeze) { q.ClaimActionID = "" }},
		{"group", "group_id", func(q *ExitReviewFreeze) { q.GroupID = "invalid" }},
		{"role", "actor_role", func(q *ExitReviewFreeze) { q.ActorRole = "member" }},
		{"actor", "actor_id", func(q *ExitReviewFreeze) { q.ActorID = "two words" }},
		{"reference", "reference", func(q *ExitReviewFreeze) { q.Reference = " padded " }},
		{"evidence", "evidence_hash", func(q *ExitReviewFreeze) { q.EvidenceHash = "invalid" }},
		{"idempotency", "idempotency_key", func(q *ExitReviewFreeze) { q.IdempotencyKey = "short" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := valid
			tc.change(&q)
			_, err := s.FreezeExitReview(t.Context(), q)
			checkExitError(t, err, audit, tc.field)
		})
	}
}

func TestExitAndTransferDecisionReasons(t *testing.T) {
	s, audit := auditedRegistry()
	id := strings.Repeat("a", 32)
	for _, tc := range []struct{ name, review, transfer, reason, date, field string }{
		{"effective today", "verify", "approve", "", "2028-02-29", ""},
		{"future UTC", "verify", "approve", "", "2028-03-01", "effective_date"},
		{"unexpected reason", "verify", "approve", "blocked", "2028-02-29", "reason_code"},
		{"rejection", "reject", "reject", "missing-data", "2028-02-29", ""},
		{"missing reason", "reject", "reject", "", "2028-02-29", "reason_code"},
		{"invalid reason", "reject", "reject", "INVALID", "2028-02-29", "reason_code"},
		{"unknown action", "approve", "verify", "", "2028-02-29", "decision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.DecideExitReview(t.Context(), ExitReviewDecision{ReviewID: "exr_" + id, ActorRole: "auditor", ActorID: "auditor-1", Reference: "ref", IdempotencyKey: "decision-1", Decision: tc.review, ReasonCode: tc.reason, EffectiveDate: tc.date})
			checkExitError(t, err, audit, tc.field)
			_, err = s.DecideOwnershipTransfer(t.Context(), OwnershipTransferDecision{TransferID: "otf_" + id, ManagerID: "mgr", Reference: "ref", IdempotencyKey: "decision-2", Decision: tc.transfer, ReasonCode: tc.reason, EffectiveDate: tc.date})
			checkExitError(t, err, audit, tc.field)
		})
	}
}

func TestOwnershipTransferRequiresDistinctGroupsAndReviewedClaim(t *testing.T) {
	s, audit := auditedRegistry()
	id := strings.Repeat("a", 32)
	valid := OwnershipTransferPrepare{ExitReviewID: "exr_" + id, TargetDeploymentID: "dep_" + id, ClaimActionID: "opa_" + id,
		SourceGroupID: "opg_" + id, TargetGroupID: "opg_" + strings.Repeat("b", 32), ExitVerificationEventHash: protocol.Digest([]byte("verification")),
		RequesterID: "manager", Reference: "ref", IdempotencyKey: "transfer-1"}
	for _, tc := range []struct {
		field  string
		change func(*OwnershipTransferPrepare)
	}{
		{"exit_review_id", func(q *OwnershipTransferPrepare) { q.ExitReviewID = "" }},
		{"target_deployment_id", func(q *OwnershipTransferPrepare) { q.TargetDeploymentID = q.ClaimActionID }},
		{"claim_action_id", func(q *OwnershipTransferPrepare) { q.ClaimActionID = q.ExitReviewID }},
		{"source_group_id", func(q *OwnershipTransferPrepare) { q.SourceGroupID = "group" }},
		{"target_group_id", func(q *OwnershipTransferPrepare) { q.TargetGroupID = "" }},
		{"must differ", func(q *OwnershipTransferPrepare) { q.TargetGroupID = q.SourceGroupID }},
		{"exit_verification_event_hash", func(q *OwnershipTransferPrepare) { q.ExitVerificationEventHash = "missing" }},
		{"actor_id", func(q *OwnershipTransferPrepare) { q.RequesterID = " " }},
		{"reference", func(q *OwnershipTransferPrepare) { q.Reference = "ref\ntext" }},
		{"idempotency_key", func(q *OwnershipTransferPrepare) { q.IdempotencyKey = "not valid" }},
		{"evidence_hash", func(q *OwnershipTransferPrepare) { q.EvidenceHash = "malformed" }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			q := valid
			tc.change(&q)
			_, err := s.PrepareOwnershipTransfer(t.Context(), q)
			checkExitError(t, err, audit, tc.field)
		})
	}
	_, err := s.PrepareOwnershipTransfer(t.Context(), valid)
	checkExitError(t, err, audit, "")
}

func TestAllocationBeneficiaryDependsOnTransfer(t *testing.T) {
	s, audit := auditedRegistry()
	id := strings.Repeat("c", 32)
	hash := protocol.Digest([]byte("event"))
	for _, tc := range []struct{ name, mode, transfer, completion, beneficiary, field string }{
		{"direct beneficiary", "no-transfer", "", "", "seller", ""},
		{"derived beneficiary", "completed-transfer", "otf_" + id, hash, "", ""},
		{"missing beneficiary", "no-transfer", "", "", "", "beneficiary_id"},
		{"unexpected transfer", "no-transfer", "otf_" + id, "", "seller", "ownership transfer fields"},
		{"unexpected completion", "no-transfer", "", hash, "seller", "ownership transfer fields"},
		{"missing transfer", "completed-transfer", "", hash, "", "ownership_transfer_id"},
		{"missing completion", "completed-transfer", "otf_" + id, "", "", "ownership_transfer_completion_event_hash"},
		{"ambiguous beneficiary", "completed-transfer", "otf_" + id, hash, "seller", "beneficiary_id"},
		{"unknown mode", "pending", "", "", "", "decision_mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CreateExitAllocation(t.Context(), ExitAllocationCreate{
				ExitReviewID: "exr_" + id, ExitVerificationEventHash: hash, DecisionMode: tc.mode,
				OwnershipTransferID: tc.transfer, OwnershipTransferCompletionEventHash: tc.completion,
				BeneficiaryID: tc.beneficiary, ContractReference: "contract", ContractTermsHash: hash,
				EvidenceHash: hash, AllocatorID: "buyer", IdempotencyKey: "allocation-1",
			})
			checkExitError(t, err, audit, tc.field)
		})
	}
}

func TestRegistryExitPagesRejectInvalidFiltersAndUnavailableAudit(t *testing.T) {
	s, audit := auditedRegistry()
	for _, tc := range []struct {
		name, status string
		limit        int
		before       int64
		field        string
	}{
		{"defaults", "", 0, 0, ""}, {"invalid status", "unknown", 1, 1, "status"},
		{"negative limit", "", -1, 0, "limit"}, {"upper limit", "", 200, 1, ""},
		{"oversized", "", 201, 0, "limit"}, {"negative cursor", "", 1, -1, "before_event_index"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.ExitReviews(t.Context(), tc.status, tc.limit, tc.before)
			checkExitError(t, err, audit, tc.field)
			_, err = s.OwnershipTransfers(t.Context(), tc.status, tc.limit, tc.before)
			checkExitError(t, err, audit, tc.field)
			_, err = s.ExitAllocations(t.Context(), tc.status, "", tc.limit, tc.before)
			checkExitError(t, err, audit, tc.field)
		})
	}
	_, err := s.ExitAllocations(t.Context(), "", "pending", 1, 0)
	checkExitError(t, err, audit, "decision_mode")
}
