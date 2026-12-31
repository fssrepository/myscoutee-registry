package sqlite

import (
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func checkOperatorHistory(t *testing.T, reason string, submissions map[string]store.OperatorClaimSubmission, reviews map[string]store.OperatorClaimReview, events ...store.OperatorAuditEvent) {
	t.Helper()
	seen := make(map[string]bool, len(events))
	for i, e := range events {
		events[i].AuditIndex = int64(i + 1)
		if seen[e.ActionID] {
			t.Fatal("duplicate fixture action", e.ActionID)
		}
		seen[e.ActionID] = true
	}
	err := verifyOperatorActionSemantics(events, submissions, reviews)
	if reason == "" {
		if err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("expected %q, got %v", reason, err)
	}
}

func operatorIssueHistory() (store.OperatorAuditEvent, store.OperatorAuditEvent, store.OperatorAuditEvent) {
	claim := store.OperatorAuditEvent{ActionID: "claim", Action: protocol.OperatorActionClaim, DeploymentID: "issuer", SubjectDeploymentID: "issuer", GroupID: "group", AcceptedAt: "2026-07-28T13:00:00Z"}
	issue := store.OperatorAuditEvent{ActionID: "issue", Action: protocol.OperatorActionIssueClientToken, DeploymentID: "issuer", SubjectDeploymentID: "issuer", GroupID: "group", AcceptedAt: "2026-07-28T13:01:00Z", TokenTTLSeconds: 300, TokenExpiresAt: "2026-07-28T13:06:00Z", TokenID: "opt_" + strings.Repeat("a", 32), ClientTokenHash: protocol.Digest([]byte("test issue"))}
	redeem := store.OperatorAuditEvent{ActionID: "redeem", Action: protocol.OperatorActionRedeemClientToken, DeploymentID: "recipient", SubjectDeploymentID: "recipient", RelatedDeploymentID: "issuer", GroupID: "group", AcceptedAt: "2026-07-28T13:03:00Z", TokenID: issue.TokenID, ClientTokenHash: issue.ClientTokenHash}
	return claim, issue, redeem
}

func TestOperatorHistoryBindsCopiedClaimToIssueApproval(t *testing.T) {
	claim, issue, redeem := operatorIssueHistory()
	source := store.OperatorClaimSubmission{ClaimActionID: claim.ActionID, DeploymentID: claim.DeploymentID, GroupID: claim.GroupID, Website: "https://example.test", PrivateRecordHash: protocol.Digest([]byte("company")), LegalName: "Company", AuthorityAttested: true}
	review := store.OperatorClaimReview{Decision: protocol.OperatorClaimReviewApproved, ReviewedAt: issue.AcceptedAt}
	replacement := claim
	replacement.ActionID = "replacement"
	replacement.AcceptedAt = "2026-07-28T13:02:00Z"
	newer := source
	newer.ClaimActionID, newer.LegalName, newer.PrivateRecordHash = replacement.ActionID, "Changed", protocol.Digest([]byte("new company"))
	copyOf := func(s store.OperatorClaimSubmission) store.OperatorClaimSubmission {
		s.ClaimActionID = redeem.ActionID
		s.DeploymentID = redeem.DeploymentID
		return s
	}
	submissions := map[string]store.OperatorClaimSubmission{claim.ActionID: source, replacement.ActionID: newer, redeem.ActionID: copyOf(newer)}
	reviews := map[string]store.OperatorClaimReview{claim.ActionID: review, replacement.ActionID: {Decision: protocol.OperatorClaimReviewApproved, ReviewedAt: replacement.AcceptedAt}}
	redeem.SourceClaimActionID, redeem.SourcePrivateRecordHash = newer.ClaimActionID, newer.PrivateRecordHash
	checkOperatorHistory(t, "not authorized by the issuer claim", submissions, reviews, claim, issue, replacement, redeem)
	t.Run("replacement approved in the issue second", func(t *testing.T) {
		sameSecond := replacement
		sameSecond.AcceptedAt = issue.AcceptedAt
		approvals := map[string]store.OperatorClaimReview{claim.ActionID: review, replacement.ActionID: review}
		checkOperatorHistory(t, "not authorized by the issuer claim", submissions, approvals, claim, issue, sameSecond, redeem)
		checkOperatorHistory(t, "", submissions, approvals, claim, sameSecond, issue, redeem)
	})
	submissions[redeem.ActionID] = copyOf(source)
	checkOperatorHistory(t, "does not match its approved source", submissions, reviews, claim, issue, redeem)
	redeem.SourceClaimActionID = source.ClaimActionID
	checkOperatorHistory(t, "does not match its approved source", submissions, reviews, claim, issue, redeem)
	legacy := redeem
	legacy.SourceClaimActionID, legacy.SourcePrivateRecordHash = "", ""
	checkOperatorHistory(t, "", submissions, reviews, claim, issue, legacy)
	redeem.SourcePrivateRecordHash = source.PrivateRecordHash
	checkOperatorHistory(t, "", submissions, reviews, claim, issue, redeem)
	for _, tc := range []struct {
		name   string
		change func(*store.OperatorClaimSubmission)
	}{
		{"group", func(s *store.OperatorClaimSubmission) { s.GroupID = "other" }},
		{"name", func(s *store.OperatorClaimSubmission) { s.LegalName = "other" }},
		{"registration", func(s *store.OperatorClaimSubmission) { s.RegistrationNumber = "other" }},
		{"jurisdiction", func(s *store.OperatorClaimSubmission) { s.Jurisdiction = "other" }},
		{"address", func(s *store.OperatorClaimSubmission) { s.RegisteredAddress = "other" }},
		{"website", func(s *store.OperatorClaimSubmission) { s.Website = "other" }},
		{"contact", func(s *store.OperatorClaimSubmission) { s.VerificationContactName = "other" }},
		{"role", func(s *store.OperatorClaimSubmission) { s.VerificationContactRole = "other" }},
		{"email", func(s *store.OperatorClaimSubmission) { s.VerificationContactEmail = "other" }},
		{"authority", func(s *store.OperatorClaimSubmission) { s.AuthorityAttested = false }},
		{"avatar", func(s *store.OperatorClaimSubmission) { s.OperatorAvatarURL = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copied := copyOf(source)
			tc.change(&copied)
			submissions[redeem.ActionID] = copied
			checkOperatorHistory(t, "does not match its approved source", submissions, reviews, claim, issue, redeem)
		})
	}
	for _, r := range []store.OperatorClaimReview{{Decision: protocol.OperatorClaimReviewRejected}, {Decision: protocol.OperatorClaimReviewApproved, ReviewedAt: "invalid"}, reviews[replacement.ActionID]} {
		reviews[claim.ActionID] = r
		checkOperatorHistory(t, "not authorized by its current approved claim", submissions, reviews, claim, issue)
	}
	reviews[claim.ActionID] = review
	source.Website = ""
	submissions[claim.ActionID] = source
	checkOperatorHistory(t, "not authorized by its current approved claim", submissions, reviews, claim, issue)
}

func TestOperatorHistoryChecksIssueLifetimeAndRevocation(t *testing.T) {
	claim, issue, redeem := operatorIssueHistory()
	verify := func(reason string, events ...store.OperatorAuditEvent) {
		t.Helper()
		checkOperatorHistory(t, reason, nil, nil, events...)
	}
	const invalidIssue = "not authorized by its current approved claim"
	const invalidRevocation = "does not extend one active issue"
	const invalidRedemption = "does not consume one active issue"
	revoke := issue
	revoke.Action, revoke.ActionID, revoke.AcceptedAt = protocol.OperatorActionRevokeClientToken, "revoke", redeem.AcceptedAt
	other := claim
	other.ActionID, other.DeploymentID, other.SubjectDeploymentID, other.GroupID = "other", "recipient", "recipient", "another"
	redeem.LinkID = "link"
	verify("", claim, issue, revoke)
	verify("", claim, other, issue, redeem)
	verify(invalidIssue, issue)
	verify(invalidRevocation, claim, revoke)
	verify(invalidRedemption, claim, other, redeem)
	verify(invalidRedemption, claim, other, issue, revoke, redeem)
	second := revoke
	second.ActionID = "again"
	verify(invalidRevocation, claim, issue, revoke, second)
	duplicate := issue
	duplicate.ActionID = "duplicate"
	verify("multiple issue events", claim, issue, duplicate)
	duplicate.TokenID = "opt_" + strings.Repeat("b", 32)
	verify("reuse a client-token hash", claim, issue, duplicate)
	for _, ttl := range []int64{59, 3601} {
		bad := issue
		bad.TokenTTLSeconds = ttl
		verify(invalidIssue, claim, bad)
	}
	for _, at := range []string{"bad", "2026-07-28T13:05:59Z"} {
		bad := issue
		bad.TokenExpiresAt = at
		verify("invalid expiry", claim, bad)
	}
	bad := issue
	bad.AcceptedAt = "invalid"
	verify("invalid expiry", claim, bad)
	for _, tc := range []struct {
		name   string
		change func(*store.OperatorAuditEvent)
	}{
		{"group", func(e *store.OperatorAuditEvent) { e.GroupID = "another" }},
		{"token", func(e *store.OperatorAuditEvent) { e.TokenID = "missing" }},
		{"hash", func(e *store.OperatorAuditEvent) { e.ClientTokenHash = "changed" }},
		{"at expiry", func(e *store.OperatorAuditEvent) { e.AcceptedAt = issue.TokenExpiresAt }},
		{"bad date", func(e *store.OperatorAuditEvent) { e.AcceptedAt = "invalid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badIssue, badRevoke, badRedeem := issue, revoke, redeem
			tc.change(&badIssue)
			tc.change(&badRevoke)
			tc.change(&badRedeem)
			if tc.name == "group" || tc.name == "token" || tc.name == "hash" {
				verify(invalidIssue, claim, badIssue)
			}
			verify(invalidRevocation, claim, issue, badRevoke)
			verify(invalidRedemption, claim, other, issue, badRedeem)
		})
	}
	bad = revoke
	bad.DeploymentID = "other"
	verify(invalidRevocation, claim, issue, bad)
	bad = revoke
	bad.TokenExpiresAt = redeem.AcceptedAt
	verify(invalidRevocation, claim, issue, bad)
	bad = redeem
	bad.RelatedDeploymentID = "other"
	verify(invalidRedemption, claim, other, issue, bad)
	const anchors = "unexpected source anchors"
	verify(anchors, claim, issue, redeem)
	bad = redeem
	bad.LinkID = ""
	verify(anchors, claim, other, issue, bad)
	bad = redeem
	bad.SourceClaimActionID = "unexpected"
	verify(anchors, claim, other, issue, bad)
	bad = redeem
	bad.SourcePrivateRecordHash = "unexpected"
	verify(anchors, claim, other, issue, bad)
}

func TestOperatorHistoryReplaysWithdrawalAndReactivation(t *testing.T) {
	claim, issue, redeem := operatorIssueHistory()
	verify := func(reason string, events ...store.OperatorAuditEvent) {
		t.Helper()
		checkOperatorHistory(t, reason, nil, nil, events...)
	}
	retired := claim
	retired.ActionID, retired.Action, retired.ClaimState = "retire", protocol.OperatorActionDeactivateDeployment, protocol.OperatorClaimStateWithdrawn
	repeat := retired
	repeat.ActionID = "again"
	resume := store.OperatorAuditEvent{ActionID: "reactivate", Action: protocol.OperatorActionReactivateDeployment, DeploymentID: "issuer", SubjectDeploymentID: "issuer"}
	verify("does not extend an inactive deployment", resume)
	verify("does not extend an active deployment", claim, retired, repeat)
	verify("not authorized by its current approved claim", claim, retired, issue)
	verify("not authorized by its current approved claim", claim, retired, resume, issue)
	verify("does not consume one active issue", claim, issue, retired, redeem)
	verify("does not consume one active issue", claim, issue, retired, resume, redeem)
	verify("", claim, retired, resume)
	const invalid = "does not withdraw its current membership"
	verify(invalid, retired)
	for _, change := range []func(*store.OperatorAuditEvent){
		func(e *store.OperatorAuditEvent) { e.OperatorName = "other" },
		func(e *store.OperatorAuditEvent) { e.OperatorAvatarURL = "other" },
		func(e *store.OperatorAuditEvent) { e.GroupID = "other" },
		func(e *store.OperatorAuditEvent) { e.LinkID = "other" },
		func(e *store.OperatorAuditEvent) { e.RelatedDeploymentID = "other" },
	} {
		bad := retired
		change(&bad)
		verify(invalid, claim, bad)
	}
	retired.ClaimState = ""
	verify("inconsistent withdrawal fields", retired)
	retired.GroupID = ""
	verify("", retired, resume)
}

func TestOperatorHistoryMembershipTransitions(t *testing.T) {
	claim, issue, redeem := operatorIssueHistory()
	withdraw := claim
	withdraw.ActionID, withdraw.Action = "withdraw", protocol.OperatorActionWithdrawClaim
	checkOperatorHistory(t, "does not consume one active issue", nil, nil, claim, issue, withdraw, redeem)
	replacement := claim
	replacement.ActionID, replacement.GroupID = "replacement", "other"
	checkOperatorHistory(t, "does not consume one active issue", nil, nil, claim, issue, replacement, redeem)
	missing := issue
	missing.DeploymentID = "absent"
	bad := redeem
	bad.RelatedDeploymentID = "absent"
	checkOperatorHistory(t, "does not consume one active issue", nil, nil, claim, missing, bad)
	recipient := claim
	recipient.ActionID, recipient.DeploymentID, recipient.SubjectDeploymentID, recipient.GroupID = "second", redeem.DeploymentID, redeem.DeploymentID, "own"
	submissions := map[string]store.OperatorClaimSubmission{redeem.ActionID: {}}
	checkOperatorHistory(t, "does not match its approved source", submissions, nil, claim, issue, recipient, redeem)
	checkOperatorHistory(t, "does not match its approved source", submissions, nil, claim, issue, redeem)
	redeem.LinkID = "link"
	unlink := redeem
	unlink.ActionID, unlink.Action = "unlink", protocol.OperatorActionRevokeGroupLink
	next := issue
	next.DeploymentID, next.SubjectDeploymentID, next.GroupID = recipient.DeploymentID, recipient.DeploymentID, recipient.GroupID
	next.ActionID, next.TokenID, next.ClientTokenHash = "next", "opt_"+strings.Repeat("b", 32), protocol.Digest([]byte("next"))
	checkOperatorHistory(t, "", nil, nil, claim, issue, recipient, redeem, unlink, next)
	for _, event := range []store.OperatorAuditEvent{{ClaimState: "unknown"}, {LinkID: "link"}, {RelatedDeploymentID: "other"}} {
		event.Action = protocol.OperatorActionDeactivateDeployment
		checkOperatorHistory(t, "inconsistent withdrawal fields", nil, nil, event)
	}
	const unauthorized = "not authorized by its current approved claim"
	source := store.OperatorClaimSubmission{GroupID: "other", Website: "https://example.test"}
	submissions[claim.ActionID] = source
	reviews := map[string]store.OperatorClaimReview{claim.ActionID: {Decision: protocol.OperatorClaimReviewApproved, ReviewedAt: issue.AcceptedAt}}
	checkOperatorHistory(t, unauthorized, submissions, reviews, claim, issue)
	source.GroupID = claim.GroupID
	submissions[claim.ActionID] = source
	checkOperatorHistory(t, unauthorized, submissions, nil, claim, issue)
	issue.AcceptedAt = "invalid"
	checkOperatorHistory(t, unauthorized, submissions, reviews, claim, issue)
}

func TestOperatorRedemptionProjection(t *testing.T) {
	e := store.OperatorAuditEvent{Action: protocol.OperatorActionRedeemClientToken, OperatorName: "Company", ClaimState: protocol.OperatorClaimStatePendingReview, GroupID: "group", RelatedDeploymentID: "issuer"}
	for _, tc := range []struct {
		name, state, link string
		copyClaim         bool
	}{
		{e.OperatorName, e.ClaimState, "", true},
		{e.OperatorName, protocol.OperatorClaimStateClaimed, "link", false},
		{"", e.ClaimState, "", false},
		{e.OperatorName, e.ClaimState, "link", false},
	} {
		event := e
		event.OperatorName, event.ClaimState, event.LinkID = tc.name, tc.state, tc.link
		var state operatorNetworkStateRow
		applyOperatorNetworkEvent(&state, event)
		if state.Claimed != tc.copyClaim || state.LinkID != tc.link || state.EffectiveGroupID != e.GroupID {
			t.Fatal(tc, state)
		}
	}
}
