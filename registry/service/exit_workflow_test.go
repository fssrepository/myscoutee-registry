package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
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

type exitReadStore struct {
	auditStore
	err error
}

func (db *exitReadStore) ExitReview(context.Context, string) (store.ExitReview, error) {
	return store.ExitReview{}, db.err
}
func (db *exitReadStore) OwnershipTransfer(context.Context, string) (store.OwnershipTransfer, error) {
	return store.OwnershipTransfer{}, db.err
}
func (db *exitReadStore) ExitAllocation(context.Context, string) (store.ExitAllocation, error) {
	return store.ExitAllocation{}, db.err
}
func (db *exitReadStore) ExitReviews(context.Context, store.ExitReviewQuery) (store.ExitReviewPage, error) {
	return store.ExitReviewPage{}, db.err
}
func (db *exitReadStore) OwnershipTransfers(context.Context, store.OwnershipTransferQuery) (store.OwnershipTransferPage, error) {
	return store.OwnershipTransferPage{}, db.err
}
func (db *exitReadStore) ExitAllocations(context.Context, store.ExitAllocationQuery) (store.ExitAllocationPage, error) {
	return store.ExitAllocationPage{}, db.err
}

func TestExitReadFailures(t *testing.T) {
	if _, err := new(Service).WithdrawExitReview(t.Context(), ExitReviewStateChange{ReviewID: "bad", ReasonCode: "withdraw"}); err == nil || !strings.Contains(err.Error(), "review_id") {
		t.Fatal(err)
	}

	id := strings.Repeat("a", 32)
	db := &exitReadStore{}
	registry := signedService(t, db)
	failed, audit := auditedRegistry()
	ctx := t.Context()
	offline := errors.New("read unavailable")
	for _, read := range []func(*Service) error{
		func(s *Service) error { _, err := s.ExitReview(ctx, "exr_"+id); return err },
		func(s *Service) error { _, err := s.OwnershipTransfer(ctx, "otf_"+id); return err },
		func(s *Service) error { _, err := s.ExitAllocation(ctx, "xal_"+id); return err },
		func(s *Service) error { _, err := s.ExitReviews(ctx, "", 2, 3); return err },
		func(s *Service) error { _, err := s.OwnershipTransfers(ctx, "", 2, 3); return err },
		func(s *Service) error { _, err := s.ExitAllocations(ctx, "", "", 2, 3); return err },
		func(s *Service) error {
			_, err := s.ExitAllocations(ctx, protocol.ExitAllocationStatusRecorded, protocol.ExitAllocationDecisionNoTransfer, 2, 3)
			return err
		},
	} {
		if err := read(failed); !errors.Is(err, audit) {
			t.Fatal(err)
		}
		for _, cause := range []error{offline, store.ErrNotFound} {
			db.err = cause
			if err := read(registry); !errors.Is(err, db.err) {
				t.Fatal(err)
			}
		}
	}
}

func TestExitMutationIDFailures(t *testing.T) {
	db := &exitReadStore{}
	s := signedService(t, db)
	ctx := t.Context()
	id := strings.Repeat("a", 32)
	hash := protocol.Digest([]byte("event"))
	freeze := ExitReviewFreeze{RecordDate: "2026-07-26", TargetDeploymentID: "dep_" + id, ClaimActionID: "opa_" + id,
		GroupID: "opg_" + id, ActorRole: "buyer", ActorID: "buyer/1", Reference: "case-1", IdempotencyKey: "freeze-1"}
	prepare := OwnershipTransferPrepare{ExitReviewID: "exr_" + id, TargetDeploymentID: "dep_" + id, ClaimActionID: "opa_" + id,
		SourceGroupID: "opg_" + id, TargetGroupID: "opg_" + strings.Repeat("b", 32), ExitVerificationEventHash: hash,
		RequesterID: "manager", Reference: "ref", IdempotencyKey: "transfer-1"}
	create := ExitAllocationCreate{ExitReviewID: "exr_" + id, ExitVerificationEventHash: hash, DecisionMode: "no-transfer",
		BeneficiaryID: "seller", ContractReference: "contract", ContractTermsHash: hash, EvidenceHash: hash, AllocatorID: "buyer", IdempotencyKey: "allocation-1"}
	review := ExitReviewStateChange{ReviewID: "exr_" + id, ActorRole: "buyer", ActorID: "buyer/1", Reference: "case-1",
		ReasonCode: "withdrawn", EffectiveDate: "2026-07-28", IdempotencyKey: "withdraw-1"}
	cancel := OwnershipTransferStateChange{TransferID: "otf_" + id, ManagerID: "mgr", Reference: "ref", ReasonCode: "cancelled",
		EffectiveDate: "2026-07-28", IdempotencyKey: "cancel-1"}
	verify := ExitAllocationVerification{AllocationID: "xal_" + id, VerifierID: "auditor", Reference: "ref",
		EvidenceHash: hash, IdempotencyKey: "verify-1"}
	unavailable := errors.New("ID source unavailable")
	for _, tc := range []struct {
		name     string
		prefixes []string
		call     func() error
	}{
		{"freeze", []string{"exr_", "exe_"}, func() error { _, e := s.FreezeExitReview(ctx, freeze); return e }},
		{"prepare", []string{"otf_", "ote_"}, func() error { _, e := s.PrepareOwnershipTransfer(ctx, prepare); return e }},
		{"allocate", []string{"xal_", "xae_"}, func() error { _, e := s.CreateExitAllocation(ctx, create); return e }},
		{"withdraw", []string{"exe_"}, func() error { _, e := s.WithdrawExitReview(ctx, review); return e }},
		{"dispute", []string{"exe_"}, func() error { _, e := s.DisputeExitReview(ctx, review); return e }},
		{"cancel", []string{"ote_"}, func() error { _, e := s.CancelOwnershipTransfer(ctx, cancel); return e }},
		{"verify", []string{"xae_"}, func() error { _, e := s.VerifyExitAllocation(ctx, verify); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.prefixes) == 1 {
				db.err = store.ErrNotFound
				if err := tc.call(); !errors.Is(err, db.err) {
					t.Fatal(err)
				}
				db.err = nil
			}
			for _, target := range tc.prefixes {
				for _, malformed := range []bool{false, true} {
					s.newID = func(prefix string) (string, error) {
						if prefix != target {
							return prefix + id, nil
						}
						if malformed {
							return "bad", nil
						}
						return "", unavailable
					}
					err := tc.call()
					if err == nil || malformed && !strings.Contains(err.Error(), "malformed") || !malformed && !errors.Is(err, unavailable) {
						t.Fatal(target, err)
					}
				}
			}
		})
	}
}

func TestExitChangesRequireAuditEvidence(t *testing.T) {
	s, audit := auditedRegistry()
	ctx := t.Context()
	id := strings.Repeat("a", 32)
	hash := protocol.Digest([]byte("event"))
	create := ExitAllocationCreate{ExitReviewID: "exr_" + id, ExitVerificationEventHash: hash, DecisionMode: "no-transfer",
		BeneficiaryID: "seller", ContractReference: "contract", ContractTermsHash: hash, EvidenceHash: hash, AllocatorID: "buyer", IdempotencyKey: "allocation-1"}
	for field, change := range map[string]func(*ExitAllocationCreate){
		"exit_review_id":               func(c *ExitAllocationCreate) { c.ExitReviewID = "bad" },
		"exit_verification_event_hash": func(c *ExitAllocationCreate) { c.ExitVerificationEventHash = "bad" },
		"contract_reference":           func(c *ExitAllocationCreate) { c.ContractReference = "" },
		"contract_terms_hash":          func(c *ExitAllocationCreate) { c.ContractTermsHash = "bad" },
		"evidence_hash":                func(c *ExitAllocationCreate) { c.EvidenceHash = "bad" },
		"allocator_id":                 func(c *ExitAllocationCreate) { c.AllocatorID = " " },
		"idempotency_key":              func(c *ExitAllocationCreate) { c.IdempotencyKey = "short" },
	} {
		input := create
		change(&input)
		_, err := s.CreateExitAllocation(ctx, input)
		checkExitError(t, err, audit, field)
	}
	verify := ExitAllocationVerification{AllocationID: "xal_" + id, VerifierID: "auditor", Reference: "ref", EvidenceHash: hash, IdempotencyKey: "verify-1"}
	for field, change := range map[string]func(*ExitAllocationVerification){
		"":                func(*ExitAllocationVerification) {},
		"allocation_id":   func(c *ExitAllocationVerification) { c.AllocationID = "bad" },
		"verifier_id":     func(c *ExitAllocationVerification) { c.VerifierID = " " },
		"reference":       func(c *ExitAllocationVerification) { c.Reference = "" },
		"evidence_hash":   func(c *ExitAllocationVerification) { c.EvidenceHash = "bad" },
		"idempotency_key": func(c *ExitAllocationVerification) { c.IdempotencyKey = "short" },
	} {
		input := verify
		change(&input)
		_, err := s.VerifyExitAllocation(ctx, input)
		checkExitError(t, err, audit, field)
	}
	for _, call := range []func() error{
		func() error { _, err := s.DisputeExitReview(ctx, ExitReviewStateChange{}); return err },
		func() error { _, err := s.WithdrawExitReview(ctx, ExitReviewStateChange{}); return err },
		func() error { _, err := s.CancelOwnershipTransfer(ctx, OwnershipTransferStateChange{}); return err },
		func() error {
			_, err := s.CompleteOwnershipTransfer(ctx, OwnershipTransferStateChange{ReasonCode: "unexpected"})
			return err
		},
	} {
		checkExitError(t, call(), audit, "reason_code")
	}
	_, err := s.CompleteOwnershipTransfer(ctx, OwnershipTransferStateChange{TransferID: "otf_" + id, EffectiveDate: "2028-02-29"})
	checkExitError(t, err, audit, "actor_id")
	_, err = s.DisputeExitReview(ctx, ExitReviewStateChange{ReviewID: "exr_" + id, EffectiveDate: "2028-02-29", ReasonCode: "blocked"})
	checkExitError(t, err, audit, "actor_role")
}

func TestExitErrorsKeepStorageCause(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mapError func(error) error
		causes   map[error]string
	}{
		{"review", mapExitReviewStoreError, map[error]string{
			store.ErrExitReviewAlreadyFrozen: "already has", store.ErrExitReviewClaimBoundary: "claim generation",
			store.ErrExitReviewTransition: "state transition", store.ErrExitReviewClockBeforeHead: "clock"}},
		{"transfer", mapOwnershipTransferStoreError, map[error]string{
			store.ErrOwnershipTransferClaimBoundary: "claim generation", store.ErrOwnershipTransferExitBoundary: "exit review",
			store.ErrOwnershipTransferTargetGroup: "target group", store.ErrOwnershipTransferConflict: "another prepared",
			store.ErrOwnershipTransferTransition: "state transition", store.ErrOwnershipTransferClockBeforeHead: "clock"}},
		{"allocation", mapExitAllocationStoreError, map[error]string{
			store.ErrExitAllocationAlreadyExists: "already has", store.ErrExitAllocationExitBoundary: "exit review",
			store.ErrExitAllocationTransferBoundary: "beneficiary", store.ErrExitAllocationConservation: "minor units",
			store.ErrExitAllocationTransition: "verified-final", store.ErrExitAllocationClockBeforeHead: "clock"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.causes[store.ErrIdempotencyConflict] = "idempotency_key"
			tc.causes[store.ErrNotFound] = "not found"
			for cause, detail := range tc.causes {
				got := tc.mapError(cause)
				if !errors.Is(got, cause) || !strings.Contains(got.Error(), detail) {
					t.Fatal(cause, got)
				}
			}
			unknown := errors.New("unknown")
			if tc.mapError(unknown) != unknown {
				t.Fatal("unexpected remapping")
			}
		})
	}
}
