package cli

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
)

func mockPublisher(t *testing.T) announcementPublisher {
	t.Helper()
	var first protocol.AnnouncementDraft
	return func(draft protocol.AnnouncementDraft) (protocol.AnnouncementPublishResult, error) {
		if draft.ProtocolVersion != protocol.Version || draft.PublicationID == "" || draft.Kind == "" {
			t.Fatalf("incomplete publication: %+v", draft)
		}
		duplicate := first.PublicationID == draft.PublicationID
		if duplicate && !reflect.DeepEqual(draft, first) {
			t.Fatal("file and stdin drafts differ")
		}
		first = draft
		return protocol.AnnouncementPublishResult{Duplicate: duplicate, Announcement: protocol.AnnouncementEntry{PublicationID: draft.PublicationID, AnnouncementID: "ann_00000000000000000000000000000001"}}, nil
	}
}

type reviewMock struct {
	reviewService
	t        *testing.T
	item     protocol.OperatorClaimReviewListItem
	decision string
	flagged  protocol.RegistryCase
}

func seedStructuredCLIClaim(t *testing.T) (reviewCommands, string, protocol.OperatorActionResponse) {
	t.Helper()
	suffix := strings.Repeat("a", 32)
	item := protocol.OperatorClaimReviewListItem{DeploymentID: "dep_" + suffix, ClaimActionID: "opa_" + suffix, GroupID: "opg_" + suffix, LegalName: "CLI Cooperative", VerificationStatus: "PENDING_REVIEW"}
	mock := &reviewMock{t: t, item: item}
	var claim protocol.OperatorActionResponse
	claim.Receipt.ActionID, claim.Receipt.GroupID = item.ClaimActionID, item.GroupID
	return func(op func(context.Context, reviewService) error) error { return op(t.Context(), mock) }, item.DeploymentID, claim
}

func (m *reviewMock) OperatorClaimsForReview(_ context.Context, status string, limit int, after string) (protocol.OperatorClaimReviewListPage, error) {
	if status != "PENDING_REVIEW" || limit != 10 || after != "" {
		m.t.Fatalf("unexpected list filters %s %d %q", status, limit, after)
	}
	return protocol.OperatorClaimReviewListPage{Items: []protocol.OperatorClaimReviewListItem{m.item}}, nil
}
func (m *reviewMock) OperatorClaimForReview(_ context.Context, id string) (protocol.OperatorClaimReviewDetail, error) {
	if id != m.item.DeploymentID {
		m.t.Fatal("wrong deployment", id)
	}
	return protocol.OperatorClaimReviewDetail{OperatorClaimReviewListItem: m.item, VerificationContactEmail: "reviewer@example.test", RegisteredAddress: "Private Street 7, Bratislava"}, nil
}
func (m *reviewMock) ApproveOperatorClaim(_ context.Context, in service.OperatorClaimApproval) (protocol.OperatorClaimReviewResult, error) {
	want := service.OperatorClaimApproval{DeploymentID: m.item.DeploymentID, ClaimActionID: m.item.ClaimActionID, GroupID: m.item.GroupID, LegalName: m.item.LegalName, ReviewerID: "network-review-team", ReviewReference: "case:cli-0001", IdempotencyKey: "approve_cli_claim_0001"}
	if in != want {
		m.t.Fatalf("unexpected approval: %+v", in)
	}
	retry := m.decision != ""
	m.decision, m.item.VerificationStatus = "approved", "APPROVED"
	return protocol.OperatorClaimReviewResult{Duplicate: retry, Receipt: protocol.OperatorClaimReviewReceipt{Decision: m.decision, ReviewerID: in.ReviewerID, ReviewReference: in.ReviewReference}}, nil
}
func (m *reviewMock) RejectOperatorClaim(_ context.Context, in service.OperatorClaimRejection) (protocol.OperatorClaimReviewResult, error) {
	want := service.OperatorClaimRejection{DeploymentID: m.item.DeploymentID, ClaimActionID: m.item.ClaimActionID, GroupID: m.item.GroupID, LegalName: m.item.LegalName, ReviewerID: "network-review-team", ReviewReference: "case:cli-reject-0001", IdempotencyKey: "reject_cli_claim_0001", ReasonCode: "identity-not-verified"}
	if in.ReasonCode == "authority-not-verified" && in.IdempotencyKey == want.IdempotencyKey {
		return protocol.OperatorClaimReviewResult{}, errors.New("idempotency_key conflict")
	}
	if in != want {
		m.t.Fatalf("unexpected rejection: %+v", in)
	}
	retry := m.decision != ""
	m.decision, m.item.VerificationStatus = "rejected", "REJECTED"
	return protocol.OperatorClaimReviewResult{Duplicate: retry, Receipt: protocol.OperatorClaimReviewReceipt{ReviewerID: in.ReviewerID, ReviewReference: in.ReviewReference, Decision: m.decision, ReasonCode: in.ReasonCode, ReviewHash: "review-hash", Signature: "review-signature"}}, nil
}
func (m *reviewMock) Leaderboard(_ context.Context, view, period string, limit int, cursor string) (protocol.LeaderboardPageDto, error) {
	if view != "claimed" || period != "" || cursor != "" || limit != map[string]int{"approved": 1, "rejected": 10}[m.decision] {
		m.t.Fatal(view, period, limit, cursor)
	}
	row := protocol.LeaderboardRowDto{Label: m.item.LegalName, GroupID: m.item.GroupID, ClaimState: m.decision, ShareNumerator: "0", ShareDenominator: "1"}
	return protocol.LeaderboardPageDto{Items: []protocol.LeaderboardRowDto{row}}, nil
}
func (m *reviewMock) FlagRegistryCase(_ context.Context, in service.RegistryCaseFlag) (protocol.RegistryCaseMutationResult, error) {
	want := service.RegistryCaseFlag{SubjectType: "deployment", SubjectID: m.item.DeploymentID, Category: "qmau-anomaly", Severity: "warning", EvidenceHash: "sha256:" + strings.Repeat("a", 64), Reference: "review:cli-case-0001", ActorID: "network-review-team", IdempotencyKey: "flag_cli_case_0001"}
	if in != want {
		m.t.Fatalf("unexpected flag: %+v", in)
	}
	retry := m.flagged.CaseID != ""
	m.flagged = protocol.RegistryCase{CaseID: "case_" + strings.Repeat("c", 32), SubjectID: in.SubjectID, Status: "OPEN", FlagEvidenceHash: in.EvidenceHash, FlagEventIndex: 1}
	out := protocol.RegistryCaseMutationResult{Case: m.flagged, Duplicate: retry}
	out.Event.Signature = "flag-signature"
	return out, nil
}
func (m *reviewMock) RegistryCases(_ context.Context, status string, limit int, before int64) (protocol.RegistryCasePage, error) {
	if status != "OPEN" || limit != 10 || before != 0 {
		m.t.Fatal(status, limit, before)
	}
	return protocol.RegistryCasePage{Items: []protocol.RegistryCase{m.flagged}}, nil
}
func (m *reviewMock) ClearRegistryCase(_ context.Context, in service.RegistryCaseClear) (protocol.RegistryCaseMutationResult, error) {
	if in.CaseID != m.flagged.CaseID || in.Reference != "resolution:cli-case-0001" || in.ActorID != "network-review-team" || in.IdempotencyKey != "clear_cli_case_0001" {
		m.t.Fatal(in)
	}
	m.flagged.Status, m.flagged.ClearEventIndex = "CLEARED", 2
	return protocol.RegistryCaseMutationResult{Case: m.flagged}, nil
}
func (m *reviewMock) RegistryCase(_ context.Context, id string) (protocol.RegistryCase, error) {
	if id != m.flagged.CaseID {
		m.t.Fatal("wrong case", id)
	}
	return m.flagged, nil
}

func (m *reviewMock) LeaderboardDeployments(_ context.Context, group, period string, limit int, cursor string) (protocol.LeaderboardDeploymentPageDto, error) {
	if group != m.item.GroupID || period != "" || limit != 3 || cursor != "start" {
		m.t.Fatal(group, period, limit, cursor)
	}
	return protocol.LeaderboardDeploymentPageDto{GroupID: group, NextCursor: "next"}, nil
}
func TestLeaderboardGroupPage(t *testing.T) {
	reviews, _, claim := seedStructuredCLIClaim(t)
	page := runExitLifecycleCLI[protocol.LeaderboardDeploymentPageDto](t, reviews.runLeaderboard, []string{"--group-id", claim.Receipt.GroupID, "--limit", "3", "--cursor", "start"})
	if page.GroupID != claim.Receipt.GroupID || page.NextCursor != "next" {
		t.Fatal(page)
	}
}
