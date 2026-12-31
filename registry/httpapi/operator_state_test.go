package httpapi_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestOperatorNetworkStateRowsAreTransactionalAndHistorical(t *testing.T) {
	fixture := newOperatorAPIFixture(t)
	alpha := fixture.registerDeployment(t, "state-alpha")
	beta := fixture.registerDeployment(t, "state-beta")

	alphaClaimDraft := operatorClaimRequest("State Alpha Cooperative")
	alphaClaimDraft.Nonce = "nonce_state_alpha_claim"
	alphaClaimDraft.IdempotencyKey = "state_alpha_claim"
	alphaClaim := fixture.acceptOperatorAction(
		t,
		fixture.operatorAction(t, alpha, alphaClaimDraft),
		http.StatusCreated,
	)
	if _, err := fixture.svc.ApproveOperatorClaim(
		context.Background(),
		service.OperatorClaimApproval{
			DeploymentID:    alpha.id,
			ClaimActionID:   alphaClaim.Receipt.ActionID,
			GroupID:         alphaClaim.Receipt.GroupID,
			LegalName:       alphaClaimDraft.LegalName,
			ReviewerID:      "network-review-team",
			ReviewReference: "case:state-alpha",
			IdempotencyKey:  "approve_state_alpha",
		},
	); err != nil {
		t.Fatalf("approve state alpha operator claim: %v", err)
	}

	betaClaimDraft := operatorClaimRequest("State Beta Cooperative")
	betaClaimDraft.Nonce = "nonce_state_beta_claim"
	betaClaimDraft.IdempotencyKey = "state_beta_claim"
	fixture.acceptOperatorAction(
		t,
		fixture.operatorAction(t, beta, betaClaimDraft),
		http.StatusCreated,
	)

	fixture.db.showClaims(alpha.id, beta.id)
	beforeLink, err := fixture.db.LeaderboardRows(
		context.Background(),
		operatorStateLeaderboardQuery(2),
	)
	if err != nil {
		t.Fatalf("read historical operator state before link: %v", err)
	}
	if len(beforeLink) != 2 ||
		beforeLink[0].DeploymentCount != 1 ||
		beforeLink[1].DeploymentCount != 1 {
		t.Fatalf("historical pre-link groups = %+v, want two independent groups", beforeLink)
	}

	issued := fixture.acceptOperatorAction(
		t,
		fixture.operatorAction(t, alpha, protocol.OperatorActionRequest{
			Nonce:           "nonce_state_issue_token",
			IdempotencyKey:  "state_issue_token",
			Action:          protocol.OperatorActionIssueClientToken,
			TokenTTLSeconds: 600,
		}),
		http.StatusCreated,
	)
	redeemed := fixture.acceptOperatorAction(
		t,
		fixture.operatorAction(t, beta, protocol.OperatorActionRequest{
			Nonce:          "nonce_state_redeem_token",
			IdempotencyKey: "state_redeem_token",
			Action:         protocol.OperatorActionRedeemClientToken,
			ClientToken:    issued.Receipt.ClientToken,
		}),
		http.StatusCreated,
	)

	fixture.db.historical = fixture.db.rows
	fixture.db.showClaims(alpha.id)
	fixture.db.rows[0].DeploymentCount = 2
	afterLink, err := fixture.db.LeaderboardRows(
		context.Background(),
		operatorStateLeaderboardQuery(redeemed.Receipt.AuditIndex),
	)
	if err != nil {
		t.Fatalf("read historical operator state after link: %v", err)
	}
	if len(afterLink) != 1 ||
		afterLink[0].GroupID != alphaClaim.Receipt.GroupID ||
		afterLink[0].DeploymentCount != 2 {
		t.Fatalf("historical linked group = %+v, want one two-deployment group", afterLink)
	}

	beforeLinkAgain, err := fixture.db.LeaderboardRows(
		context.Background(),
		operatorStateLeaderboardQuery(2),
	)
	if err != nil {
		t.Fatalf("repeat historical operator state before link: %v", err)
	}
	if len(beforeLinkAgain) != 2 {
		t.Fatalf(
			"newer operator actions changed the frozen pre-link boundary: %+v",
			beforeLinkAgain,
		)
	}

	if redeemed.Receipt.RelatedDeploymentID != alpha.id || redeemed.Receipt.LinkID == "" || redeemed.Receipt.GroupID != alphaClaim.Receipt.GroupID {
		t.Fatal("wrong link receipt", redeemed)
	}
}

func TestOperatorNetworkStateWriteFailureRollsBackAudit(t *testing.T) {
	fixture := newOperatorAPIFixture(t)
	deployment := fixture.registerDeployment(t, "state-rollback")

	fixture.db.nextErr = errors.New("forced operator state failure")
	draft := operatorClaimRequest("Rollback Cooperative")
	draft.Nonce = "nonce_state_rollback_claim"
	draft.IdempotencyKey = "state_rollback_claim"
	request := fixture.operatorAction(t, deployment, draft)
	status, body := fixture.post(t, protocol.OperatorActionPath,
		request,
	)
	if status != http.StatusInternalServerError {
		t.Fatalf("state-write failure status = %d, body = %s", status, body)
	}

	if fixture.db.head.AuditIndex != 0 {
		t.Fatal("failed write advanced the audit")
	}
	retry := fixture.acceptOperatorAction(t, request, http.StatusCreated)
	if retry.Duplicate || retry.Receipt.AuditIndex != 1 {
		t.Fatal("retry after failed write", retry)
	}
}

func TestOperatorNetworkStateTamperingFailsClosed(t *testing.T) {
	fixture := newOperatorAPIFixture(t)
	deployment := fixture.registerDeployment(t, "state-tamper")
	draft := operatorClaimRequest("State Tamper Cooperative")
	draft.Nonce = "nonce_state_tamper_claim"
	draft.IdempotencyKey = "state_tamper_claim"
	fixture.acceptOperatorAction(
		t,
		fixture.operatorAction(t, deployment, draft),
		http.StatusCreated,
	)

	fixture.db.operatorErr = fmt.Errorf("%w: operator network state row", store.ErrInconsistentState)
	err := fixture.svc.VerifyState(t.Context())
	if err == nil || !strings.Contains(err.Error(), "operator network state row") {
		t.Fatalf("operator state corruption verification error = %v", err)
	}
	status, body := fixture.get(t, protocol.LeaderboardPath)
	assertAPIError(
		t,
		status,
		body,
		http.StatusServiceUnavailable,
		"registry_integrity_unavailable",
	)
}

func operatorStateLeaderboardQuery(
	throughAuditIndex int64,
) store.LeaderboardQuery {
	return store.LeaderboardQuery{
		View:               "claimed",
		FromPeriod:         "2026-01",
		ThroughPeriod:      "2026-06",
		ThroughLedgerIndex: 0,
		ThroughAuditIndex:  throughAuditIndex,
		Limit:              10,
	}
}
