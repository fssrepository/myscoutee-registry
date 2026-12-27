package cli

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/app"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestClaimEligibilityReopenRetryAndSettlementHistory(t *testing.T) {
	f := newExitLifecycleFixture(t)
	claim := f.source
	base := []string{"--deployment-id", claim.deploymentID, "--claim-action-id", claim.claimActionID, "--group-id", claim.groupID, "--legal-name", claim.legalName, "--actor-id", "registry-review", "--decision-reference", "case:eligibility"}
	suspend := append(slices.Clone(base), "--reason-code", "review", "--idempotency-key", "suspend_test_001")
	reinstate := append(slices.Clone(base), "--idempotency-key", "reinstate_test_001")
	if err := runReinstateOperatorClaim(reinstate, io.Discard); err == nil {
		t.Fatal("reinstated an active claim")
	}
	if err := runSuspendOperatorClaim(replaceExitLifecycleFlag(suspend, "--legal-name", "Other Cooperative"), io.Discard); err == nil {
		t.Fatal("accepted stale claim")
	}
	query := []string{"--currency", "EUR", "--limit", "10"}
	initial := runExitLifecycleCLI[store.SettlementHistoryPage](t, runSettlements, query)
	if len(initial.Items) == 0 || initial.Items[0].SettlementID == "" {
		t.Fatal("missing initial settlement")
	}
	item := initial.Items[0]
	args := []string{"--period", item.Period, "--currency", item.CurrencyCode}
	before := runExitLifecycleCLI[protocol.SettlementCalculationResult](t, runCalculateSettlement, args)
	if !before.Duplicate || before.Receipt.SettlementID != item.SettlementID {
		t.Fatal("settlement not idempotent")
	}
	suspended := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, runSuspendOperatorClaim, suspend)
	if suspended.Duplicate || suspended.Receipt.Decision != protocol.OperatorClaimEligibilitySuspend || suspended.Receipt.ReasonCode != "review" || suspended.Receipt.EligibilityIndex != 1 || suspended.Receipt.Signature == "" {
		t.Fatal(suspended)
	}
	duplicate := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, runSuspendOperatorClaim, suspend)
	if !duplicate.Duplicate || duplicate.Receipt != suspended.Receipt {
		t.Fatal("suspension receipt changed")
	}
	if err := runSuspendOperatorClaim(replaceExitLifecycleFlag(suspend, "--reason-code", "changed"), io.Discard); err == nil {
		t.Fatal("conflicting retry accepted")
	}
	restored := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, runReinstateOperatorClaim, reinstate)
	if restored.Duplicate || restored.Receipt.Decision != protocol.OperatorClaimEligibilityReinstate || restored.Receipt.EligibilityIndex != 2 || restored.Receipt.ReasonCode != "" || restored.Receipt.PreviousEligibilityHash != suspended.Receipt.EligibilityHash {
		t.Fatal(restored)
	}
	retry := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, runReinstateOperatorClaim, reinstate)
	if !retry.Duplicate || retry.Receipt != restored.Receipt {
		t.Fatal("reinstatement not idempotent")
	}
	history := runExitLifecycleCLI[store.SettlementHistoryPage](t, runSettlements, query)
	if !slices.Equal(history.Items, initial.Items) {
		t.Fatal("changed historical beneficiary")
	}
	runtime, err := app.BootstrapExisting(t.Context(), f.config, app.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err = runtime.Service.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func TestIdentityRotationPersistsPublicKeyVersions(t *testing.T) {
	t.Setenv("REGISTRY_GENERATE_GLOBAL_IDENTITY_VOPRF_KEY", "true")
	seedStructuredCLIClaim(t)
	rotate := func(args []string, w io.Writer) error {
		return runRotateGlobalIdentityKey(args, w, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	first := runExitLifecycleCLI[globalIdentityKeyRotationOutput](t, rotate, nil)
	next := runExitLifecycleCLI[globalIdentityKeyRotationOutput](t, rotate, nil)
	if !first.RestartRequired || first.KeyVersion != 2 || next.KeyVersion != 3 || first.Suite != protocol.GlobalIdentityVOPRFSuite || next.PublicKey == first.PublicKey || next.PublicKey == "" {
		t.Fatal("unexpected key rotation metadata")
	}
	if err := runGlobalIdentityDedup([]string{"--period", "2026-01"}, io.Discard); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatal("missing snapshot", err)
	}
}
func TestAdministrativeCLIValidatesArgumentsBeforeOpeningState(t *testing.T) {
	// A valid set reaches configuration. Incomplete requests must stop before that.
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	const claim = "deployment-id claim-action-id group-id legal-name "
	const review = claim + "reviewer-id review-reference idempotency-key"
	const eligibility = claim + "actor-id decision-reference idempotency-key"
	const actor = "actor-role actor-id reference idempotency-key"
	const change = "review-id effective-date " + actor + " reason-code"
	const transfer = "transfer-id effective-date manager-id reference idempotency-key"
	for _, tc := range []struct {
		name     string
		run      func([]string, io.Writer) error
		required string
	}{
		{"suspend-operator-claim", runSuspendOperatorClaim, eligibility + " reason-code"},
		{"reinstate-operator-claim", runReinstateOperatorClaim, eligibility},
		{"calculate-settlement", runCalculateSettlement, "period currency"},
		{"global-identity-dedup", runGlobalIdentityDedup, "period"},
		{"revenue", runRevenue, "period currency"},
		{"settlements", runSettlements, ""},
		{"leaderboard", runLeaderboard, ""},
		{"list-operator-claims", runListOperatorClaims, ""},
		{"show-operator-claim", runShowOperatorClaim, "deployment-id"},
		{"approve-operator-claim", runApproveOperatorClaim, review},
		{"reject-operator-claim", runRejectOperatorClaim, review + " reason-code"},
		{"list-registry-cases", runListRegistryCases, ""},
		{"show-registry-case", runShowRegistryCase, "case-id"},
		{"flag-registry-case", runFlagRegistryCase, "subject-type subject-id category severity reference actor-id idempotency-key"},
		{"clear-registry-case", runClearRegistryCase, "case-id reference actor-id idempotency-key"},
		{"freeze-exit-review", runFreezeExitReview, "record-date deployment-id claim-action-id group-id " + actor},
		{"decide-exit-review", runDecideExitReview, "review-id decision effective-date " + actor},
		{"dispute-exit-review", runDisputeExitReview, change},
		{"withdraw-exit-review", runWithdrawExitReview, change},
		{"list-exit-reviews", runListExitReviews, ""},
		{"show-exit-review", runShowExitReview, "review-id"},
		{"prepare-ownership-transfer", runPrepareOwnershipTransfer, "exit-review-id deployment-id claim-action-id source-group-id target-group-id exit-verification-event-hash requester-id reference idempotency-key"},
		{"decide-ownership-transfer", runDecideOwnershipTransfer, transfer + " decision"},
		{"cancel-ownership-transfer", runCancelOwnershipTransfer, transfer + " reason-code"},
		{"complete-ownership-transfer", runCompleteOwnershipTransfer, transfer},
		{"list-ownership-transfers", runListOwnershipTransfers, ""},
		{"show-ownership-transfer", runShowOwnershipTransfer, "transfer-id"},
		{"create-exit-allocation", runCreateExitAllocation, "exit-review-id exit-verification-event-hash decision-mode beneficiary-id contract-reference contract-terms-hash evidence-hash allocator-id idempotency-key"},
		{"verify-exit-allocation", runVerifyExitAllocation, "allocation-id verifier-id reference evidence-hash idempotency-key"},
		{"list-exit-allocations", runListExitAllocations, ""},
		{"show-exit-allocation", runShowExitAllocation, "allocation-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := tc.run([]string{"--help"}, &out); err != nil || !strings.Contains(out.String(), "Usage: /registry "+tc.name) {
				t.Fatal(out.String(), err)
			}
			var args []string
			for _, field := range strings.Fields(tc.required) {
				value := "fixture"
				if field == "decision-mode" {
					value = "no-transfer"
				}
				args = append(args, "--"+field+"="+value)
			}
			if err := tc.run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
				t.Fatalf("complete arguments should reach configuration: %v", err)
			}
			for index, flag := range args {
				out.Reset()
				incomplete := slices.Delete(slices.Clone(args), index, index+1)
				if err := tc.run(incomplete, &out); err == nil || !strings.Contains(err.Error(), "requires") || !strings.Contains(out.String(), "Usage:") {
					t.Errorf("omitted %s: %v", flag, err)
				}
			}
			for _, extra := range []string{"unexpected", "--unknown-flag"} {
				if err := tc.run(append(slices.Clone(args), extra), io.Discard); err == nil || !strings.Contains(err.Error(), strings.TrimLeft(extra, "-")) {
					t.Errorf("accepted or misreported extra argument %q: %v", extra, err)
				}
			}
		})
	}
}
func TestHealthcheckUsesConfiguredLocalEndpoint(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "example:healthcheck")
	for _, status := range []int{200, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/healthz" {
				t.Error("wrong health request")
			}
			w.WriteHeader(status)
		}))
		t.Setenv("REGISTRY_HEALTHCHECK_URL", srv.URL+"/healthz")
		err := runHealthcheck()
		srv.Close()
		if (err == nil) != (status == 200) {
			t.Fatal(status, err)
		}
	}
}
func TestAdministrativeCLIRejectsIncompatibleFilters(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	for _, tc := range []struct {
		run          func([]string, io.Writer) error
		args, reason string
	}{
		{runLeaderboard, "--view claimed --group-id group", "cannot be combined"},
		{runRevenue, "--period 2026-03-01 --currency EUR --deployment-id deployment --group-id group", "mutually exclusive"},
	} {
		if err := tc.run(strings.Fields(tc.args), io.Discard); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%s: %v", tc.args, err)
		}
	}
}

func TestRegistryStartupRequiresExplicitDemoMode(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	for _, run := range []func(*slog.Logger) error{runInitialize, runServer, runDemoServer} {
		if err := run(slog.Default()); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
			t.Fatalf("invalid scope: %v", err)
		}
	}
	t.Setenv("REGISTRY_SCOPE", "local-test")
	t.Setenv("REGISTRY_DEMO_SEED", "true")
	t.Setenv("REGISTRY_DATABASE_PATH", t.TempDir()+"/test.db")
	if err := runServer(slog.Default()); err == nil || !strings.Contains(err.Error(), "explicit start-demo") {
		t.Fatalf("implicit demo: %v", err)
	}
}
