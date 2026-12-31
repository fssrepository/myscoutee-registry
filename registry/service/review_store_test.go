package service

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func signedService(t *testing.T, db store.Store) *Service {
	t.Helper()
	key, _, err := identity.LoadOrGenerate(filepath.Join(t.TempDir(), "test.pem"), true)
	if err != nil {
		t.Fatal(err)
	}
	return New(db, key, Options{RegistryScope: "example:news", Now: func() time.Time { return time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC) }})
}

type reviewMock struct {
	auditStore
	status    store.OperatorClaimStatus
	private   store.OperatorClaimSubmission
	query     store.OperatorClaimQuery
	decision  store.OperatorClaimReviewInput
	duplicate bool
	err       error
}

func (db *reviewMock) OperatorClaimStatus(context.Context, string) (store.OperatorClaimStatus, error) {
	return db.status, db.err
}
func (db *reviewMock) OperatorClaimSubmission(context.Context, string) (store.OperatorClaimSubmission, store.OperatorClaimStatus, error) {
	return db.private, db.status, db.err
}
func (db *reviewMock) OperatorClaims(_ context.Context, q store.OperatorClaimQuery) (store.OperatorClaimPage, error) {
	db.query = q
	return store.OperatorClaimPage{Items: []store.OperatorClaimStatus{db.status}, NextDeploymentID: db.status.DeploymentID}, db.err
}
func (db *reviewMock) DecideOperatorClaim(_ context.Context, in store.OperatorClaimReviewInput, sign store.OperatorClaimReviewSigner) (store.OperatorClaimReview, bool, error) {
	db.decision = in
	if db.err != nil {
		return store.OperatorClaimReview{}, false, db.err
	}
	row := store.OperatorClaimReview{
		ReviewID: in.CandidateReviewID, ReviewIndex: 1, DeploymentID: in.DeploymentID, GroupID: in.GroupID, ClaimActionID: in.ClaimActionID,
		LegalName: in.LegalName, Decision: in.Decision, ReviewerID: in.ReviewerID, ReviewReference: in.ReviewReference,
		ReasonCode: in.ReasonCode, IdempotencyKey: in.IdempotencyKey, ReviewedAt: in.ReviewedAt, RegistryKeyID: in.RegistryKeyID,
	}
	sig, err := sign(row)
	row.Signature = sig
	return row, db.duplicate, err
}

func TestClaimReviewDisclosureAndDecisionReceipts(t *testing.T) {
	ctx := t.Context()
	id := strings.Repeat("a", 32)
	row := store.OperatorClaimStatus{DeploymentID: "dep_" + id, GroupID: "opg_" + id, ClaimActionID: "opa_" + id, LegalName: "Registry Cooperative", VerificationState: protocol.OperatorClaimStatePendingReview}
	db := &reviewMock{status: row, private: store.OperatorClaimSubmission{RegisteredAddress: "Private Street", VerificationContactEmail: "contact@example.test", AuthorityAttested: true}}
	svc := signedService(t, db)
	list, err := svc.OperatorClaimsForReview(ctx, "pending_review", 0, "")
	if err != nil || len(list.Items) != 1 || list.NextDeploymentID != row.DeploymentID || list.Items[0].VerificationStatus != "PENDING_REVIEW" || db.query.Status != row.VerificationState || db.query.Limit != 50 {
		t.Fatal(list, db.query, err)
	}
	detail, err := svc.OperatorClaimForReview(ctx, row.DeploymentID)
	if err != nil || detail.OperatorClaimReviewListItem != list.Items[0] || detail.RegisteredAddress != db.private.RegisteredAddress || detail.VerificationContactEmail != db.private.VerificationContactEmail || !detail.AuthorityAttested {
		t.Fatal(detail, err)
	}
	public, err := svc.OperatorClaimStatus(ctx, row.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal([]any{list, public})
	if err != nil || strings.Contains(string(data), "Private Street") || strings.Contains(string(data), "contact@example.test") {
		t.Fatal("private fields in review summary or status", err)
	}
	for _, reject := range []bool{false, true} {
		want, reason := "approved", ""
		var result protocol.OperatorClaimReviewResult
		db.duplicate = reject
		if reject {
			want, reason = "rejected", "identity-not-verified"
			result, err = svc.RejectOperatorClaim(ctx, OperatorClaimRejection{DeploymentID: row.DeploymentID, ClaimActionID: row.ClaimActionID, GroupID: row.GroupID, LegalName: row.LegalName, ReviewerID: "team", ReviewReference: "case:1", IdempotencyKey: "review-key", ReasonCode: reason})
		} else {
			result, err = svc.ApproveOperatorClaim(ctx, OperatorClaimApproval{DeploymentID: row.DeploymentID, ClaimActionID: row.ClaimActionID, GroupID: row.GroupID, LegalName: row.LegalName, ReviewerID: "team", ReviewReference: "case:1", IdempotencyKey: "review-key"})
		}
		if err != nil || result.Duplicate != db.duplicate || db.decision.Decision != want || db.decision.ReasonCode != reason || db.decision.DeploymentID != row.DeploymentID || db.decision.RegistryScope != svc.registryScope || db.decision.ReviewedAt != "2026-07-28T12:00:00Z" {
			t.Fatal(result, db.decision, err)
		}
		r := result.Receipt
		sig, err := protocol.ParseSignature(r.Signature)
		if err != nil || r.Decision != want || r.ReasonCode != reason || r.ReviewReference != "case:1" || !protocol.Verify(svc.signingKey.PublicKey(), protocol.OperatorClaimReviewReceiptMessage(r), sig) {
			t.Fatal("invalid review receipt", err)
		}
	}
	for _, cause := range []error{store.ErrIdempotencyConflict, store.ErrOperatorClaimStale, store.ErrOperatorClaimAlreadyReviewed, store.ErrNotFound, errors.New("write")} {
		db.err = cause
		if result, err := svc.decideOperatorClaim(ctx, db.decision); !errors.Is(err, cause) || result.Receipt.Signature != "" {
			t.Fatal(result, err)
		}
	}
	db.err = store.ErrNotFound
	if _, err := svc.OperatorClaimForReview(ctx, row.DeploymentID); !errors.Is(err, db.err) {
		t.Fatal(err)
	}
	_, err = svc.OperatorClaimStatus(ctx, row.DeploymentID)
	var request *RequestError
	if !errors.As(err, &request) || request.Code != "operator_claim_not_found" {
		t.Fatal(err)
	}
	db.err = nil
	db.failure = errors.New("failed post-write audit")
	db.fail = "records"
	if out, err := svc.decideOperatorClaim(ctx, db.decision); !errors.Is(err, db.failure) || out.Receipt.Signature != "" {
		t.Fatal(out, err)
	}
}

type caseMock struct {
	auditStore
	event    store.RegistryCaseEventInput
	current  store.RegistryCase
	query    store.RegistryCaseQuery
	writeErr error
}

func (db *caseMock) RegistryCase(context.Context, string) (store.RegistryCase, error) {
	return db.current, db.check("read")
}
func (db *caseMock) RegistryCases(_ context.Context, q store.RegistryCaseQuery) (store.RegistryCasePage, error) {
	db.query = q
	return store.RegistryCasePage{Items: []store.RegistryCase{db.current}, NextEventIndex: 4}, db.check("list")
}
func (db *caseMock) AppendRegistryCaseEvent(_ context.Context, in store.RegistryCaseEventInput, sign store.RegistryCaseEventSigner) (store.RegistryCaseEvent, store.RegistryCase, bool, error) {
	db.event = in
	if db.writeErr != nil {
		return store.RegistryCaseEvent{}, store.RegistryCase{}, false, db.writeErr
	}
	row := store.RegistryCaseEvent{Action: in.Action, EventID: in.CandidateEventID, CaseID: in.CaseID, EventHash: in.PayloadHash, RegistryKeyID: in.RegistryKeyID, RegistryScope: in.RegistryScope}
	sig, err := sign(row)
	row.Signature = sig
	return row, db.current, false, err
}
func TestRegistryCaseCommandsKeepEvidenceAndOriginalSubject(t *testing.T) {
	ctx := t.Context()
	db := &caseMock{}
	svc := signedService(t, db)
	flag := RegistryCaseFlag{SubjectType: "deployment", SubjectID: "dep_" + strings.Repeat("b", 32), Category: "qmau-anomaly", Severity: "warning", EvidenceHash: protocol.Digest([]byte("evidence")), Reference: "case:1", ActorID: "team", IdempotencyKey: "case-flag"}
	flagged, err := svc.FlagRegistryCase(ctx, flag)
	if err != nil || db.event.SubjectID != flag.SubjectID || db.event.EvidenceHash != flag.EvidenceHash || db.event.IdempotencyKey != flag.IdempotencyKey || flagged.Event.Signature == "" {
		t.Fatal(db.event, err)
	}
	db.current = store.RegistryCase{CaseID: db.event.CaseID, SubjectID: flag.SubjectID, SubjectType: flag.SubjectType, Category: flag.Category, Severity: flag.Severity, Status: "OPEN", FlagEvidenceHash: flag.EvidenceHash}
	page, err := svc.RegistryCases(ctx, " open ", 10, 9)
	if err != nil || db.query != (store.RegistryCaseQuery{Status: "OPEN", Limit: 10, BeforeEventIndex: 9}) || page.NextEventIndex != 4 || len(page.Items) != 1 {
		t.Fatal(page, db.query, err)
	}
	shown, err := svc.RegistryCase(ctx, db.current.CaseID)
	if err != nil || shown != page.Items[0] || shown.FlagEvidenceHash != flag.EvidenceHash {
		t.Fatal(shown, err)
	}
	clear := RegistryCaseClear{CaseID: db.current.CaseID, ActorID: "team", Reference: "case:2", IdempotencyKey: "case-clear"}
	cleared, err := svc.ClearRegistryCase(ctx, clear)
	if err != nil || db.event.SubjectID != flag.SubjectID || db.event.Category != flag.Category || db.event.Severity != flag.Severity || db.event.Reference != clear.Reference || db.event.Action != protocol.RegistryCaseActionClear {
		t.Fatal(db.event, err)
	}
	for _, item := range []protocol.RegistryCaseMutationResult{flagged, cleared} {
		sig, err := protocol.ParseSignature(item.Event.Signature)
		if err != nil || !protocol.Verify(svc.signingKey.PublicKey(), protocol.RegistryCaseEventReceiptMessage(item.Event), sig) {
			t.Fatal("wrong case receipt", err)
		}
	}
	for _, cause := range []error{store.ErrIdempotencyConflict, store.ErrRegistryCaseAlreadyCleared, store.ErrRegistryCaseClockBeforeHead, store.ErrNotFound, errors.New("write")} {
		db.writeErr = cause
		if out, err := svc.ClearRegistryCase(ctx, clear); !errors.Is(err, cause) || out.Event.Signature != "" {
			t.Fatal(out, err)
		}
	}
	db.fail, db.failure = "read", store.ErrNotFound
	if _, err := svc.ClearRegistryCase(ctx, clear); !errors.Is(err, db.failure) {
		t.Fatal(err)
	}
	if _, err := svc.RegistryCase(ctx, clear.CaseID); !errors.Is(err, db.failure) {
		t.Fatal(err)
	}
}

func (db *reviewMock) DecideOperatorClaimEligibility(_ context.Context, in store.OperatorClaimEligibilityInput, sign store.OperatorClaimEligibilitySigner) (store.OperatorClaimEligibility, bool, error) {
	if db.err != nil {
		return store.OperatorClaimEligibility{}, false, db.err
	}
	row := store.OperatorClaimEligibility{EligibilityID: in.CandidateEligibilityID, DeploymentID: in.DeploymentID, Decision: in.Decision}
	sig, err := sign(row)
	row.Signature = sig
	return row, false, err
}

func TestReviewAndEligibilityFailures(t *testing.T) {
	ctx := t.Context()
	id := strings.Repeat("a", 32)
	db := &reviewMock{}
	s := signedService(t, db)
	fault := errors.New("unavailable")
	deployment := "dep_" + id
	eligibility := store.OperatorClaimEligibilityInput{DeploymentID: deployment, ClaimActionID: "opa_" + id, GroupID: "opg_" + id, LegalName: "Company", Decision: protocol.OperatorClaimEligibilityReinstate, ActorID: "team", DecisionReference: "case:1", IdempotencyKey: "eligibility-key"}
	review := store.OperatorClaimReviewInput{DeploymentID: deployment, ClaimActionID: "opa_" + id, GroupID: "opg_" + id, LegalName: "Company", Decision: protocol.OperatorClaimReviewApproved, ReviewerID: "team", ReviewReference: "case:1", IdempotencyKey: "review-key"}
	for _, unknown := range []bool{false, true} {
		in, decision := eligibility, review
		want := "reason_code"
		if unknown {
			in.Decision, decision.Decision, want = "other", "other", "decision"
		} else {
			in.ReasonCode, decision.ReasonCode = "review", "review"
		}
		if _, err := s.decideOperatorClaimEligibility(ctx, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal(err)
		}
		if _, err := s.decideOperatorClaim(ctx, decision); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal(err)
		}
	}
	generate := s.newID
	s.newID = func(string) (string, error) { return "", fault }
	if _, err := s.decideOperatorClaimEligibility(ctx, eligibility); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	if _, err := s.decideOperatorClaim(ctx, review); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	s.newID = generate
	for _, cause := range []error{store.ErrOperatorClaimNotEligible, store.ErrOperatorClaimNotSuspended, store.ErrNotFound, store.ErrIdempotencyConflict, store.ErrOperatorClaimEligibilityStale, fault} {
		db.err = cause
		if result, err := s.decideOperatorClaimEligibility(ctx, eligibility); !errors.Is(err, cause) || result.Receipt.Signature != "" {
			t.Fatal(err, result)
		}
	}
	if _, err := s.OperatorClaimsForReview(ctx, "", 2, "other"); err == nil || !strings.Contains(err.Error(), "after_deployment_id") {
		t.Fatal(err)
	}
	for _, audit := range []bool{false, true} {
		if audit {
			db.err = nil
			db.fail, db.failure = "records", fault
		}
		if _, err := s.OperatorClaimsForReview(ctx, "", 2, deployment); !errors.Is(err, fault) {
			t.Fatal(err)
		}
		if _, err := s.OperatorClaimForReview(ctx, deployment); !errors.Is(err, fault) {
			t.Fatal(err)
		}
		if _, err := s.OperatorClaimStatus(ctx, deployment); err == nil {
			t.Fatal("unavailable claim status returned")
		}
	}
	db.fail = ""
	if err := s.VerifyState(ctx); err != nil {
		t.Fatal(err)
	}
	db.fail = "records"
	if result, err := s.decideOperatorClaimEligibility(ctx, eligibility); !errors.Is(err, fault) || result.Receipt.Signature != "" {
		t.Fatal(err, result)
	}
}

func TestCaseReadAndIDFailures(t *testing.T) {
	ctx := t.Context()
	db := &caseMock{}
	s := signedService(t, db)
	fault := errors.New("unavailable")
	id := strings.Repeat("b", 32)
	flag := RegistryCaseFlag{SubjectType: "deployment", SubjectID: "dep_" + id, Category: "qmau-anomaly", Severity: "warning", EvidenceHash: protocol.ZeroHash, Reference: "case:1", ActorID: "team", IdempotencyKey: "case-flag"}
	for _, prefix := range []string{"case_", "cse_"} {
		for _, cause := range []error{nil, fault} {
			s.newID = func(got string) (string, error) {
				if got == prefix {
					return "malformed", cause
				}
				return got + id, nil
			}
			_, err := s.FlagRegistryCase(ctx, flag)
			if err == nil || cause != nil && !errors.Is(err, cause) || cause == nil && !strings.Contains(err.Error(), "malformed") {
				t.Fatal(prefix, err)
			}
		}
	}
	if db.event.CaseID != "" {
		t.Fatal("invalid ID persisted")
	}
	db.failure, db.fail = fault, "read"
	if _, err := s.RegistryCase(ctx, "case_"+id); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	if _, err := s.ClearRegistryCase(ctx, RegistryCaseClear{CaseID: "case_" + id, ActorID: "team", Reference: "case:2", IdempotencyKey: "case-clear"}); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	db.fail = "list"
	if _, err := s.RegistryCases(ctx, "", 1, 0); !errors.Is(err, fault) {
		t.Fatal(err)
	}
}
