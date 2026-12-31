package cli

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Exercise the binary's dispatch as well as each flag set. Help must work
// before configuration is loaded, without opening a registry.
func checkCommandHelp(t *testing.T, name string) {
	t.Helper()
	var out bytes.Buffer
	runCLI([]string{"registry", name, "--help"}, nil, &out, func(code int) { t.Fatalf("help exited %d: %s", code, out.String()) })
	if !strings.Contains(out.String(), "Usage: /registry "+name) {
		t.Fatalf("help for %s: %q", name, out.String())
	}
}

func TestRegistryDispatch(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"registry", "version"}, 0, "protocol_version"},
		{[]string{"registry", "version", "extra"}, 1, "usage: registry"},
		{[]string{"registry", "unknown"}, 1, "usage: registry"},
		{[]string{"registry"}, 1, "REGISTRY_SCOPE"},
		{[]string{"registry", "healthcheck"}, 1, "REGISTRY_SCOPE"},
		{[]string{"registry", "initialize"}, 1, "REGISTRY_SCOPE"},
		{[]string{"registry", "start-demo"}, 1, "REGISTRY_SCOPE"},
	} {
		var out bytes.Buffer
		status := 0
		runCLI(tc.args, nil, &out, func(code int) { status = code })
		if status != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Fatal(tc.args, status, out.String())
		}
	}
}

func TestRegistryCommandHelp(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	for _, name := range []string{"publish-announcement", "rotate-global-identity-key", "merkle-proof", "merkle-consistency", "verify-merkle-proof", "verify-merkle-consistency"} {
		checkCommandHelp(t, name)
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
		{"suspend-operator-claim", registryCommands(withRegistryService).runSuspendOperatorClaim, eligibility + " reason-code"},
		{"reinstate-operator-claim", registryCommands(withRegistryService).runReinstateOperatorClaim, eligibility},
		{"calculate-settlement", registryCommands(withRegistryService).runCalculateSettlement, "period currency"},
		{"global-identity-dedup", registryCommands(withRegistryService).runGlobalIdentityDedup, "period"},
		{"revenue", registryCommands(withRegistryService).runRevenue, "period currency"},
		{"settlements", registryCommands(withRegistryService).runSettlements, ""},
		{"leaderboard", reviewCommands(localReviews).runLeaderboard, ""},
		{"list-operator-claims", reviewCommands(localReviews).runListOperatorClaims, ""},
		{"show-operator-claim", reviewCommands(localReviews).runShowOperatorClaim, "deployment-id"},
		{"approve-operator-claim", reviewCommands(localReviews).runApproveOperatorClaim, review},
		{"reject-operator-claim", reviewCommands(localReviews).runRejectOperatorClaim, review + " reason-code"},
		{"list-registry-cases", reviewCommands(localReviews).runListRegistryCases, ""},
		{"show-registry-case", reviewCommands(localReviews).runShowRegistryCase, "case-id"},
		{"flag-registry-case", reviewCommands(localReviews).runFlagRegistryCase, "subject-type subject-id category severity reference actor-id idempotency-key"},
		{"clear-registry-case", reviewCommands(localReviews).runClearRegistryCase, "case-id reference actor-id idempotency-key"},
		{"freeze-exit-review", registryCommands(withRegistryService).runFreezeExitReview, "record-date deployment-id claim-action-id group-id " + actor},
		{"decide-exit-review", registryCommands(withRegistryService).runDecideExitReview, "review-id decision effective-date " + actor},
		{"dispute-exit-review", registryCommands(withRegistryService).runDisputeExitReview, change},
		{"withdraw-exit-review", registryCommands(withRegistryService).runWithdrawExitReview, change},
		{"list-exit-reviews", registryCommands(withRegistryService).runListExitReviews, ""},
		{"show-exit-review", registryCommands(withRegistryService).runShowExitReview, "review-id"},
		{"prepare-ownership-transfer", registryCommands(withRegistryService).runPrepareOwnershipTransfer, "exit-review-id deployment-id claim-action-id source-group-id target-group-id exit-verification-event-hash requester-id reference idempotency-key"},
		{"decide-ownership-transfer", registryCommands(withRegistryService).runDecideOwnershipTransfer, transfer + " decision"},
		{"cancel-ownership-transfer", registryCommands(withRegistryService).runCancelOwnershipTransfer, transfer + " reason-code"},
		{"complete-ownership-transfer", registryCommands(withRegistryService).runCompleteOwnershipTransfer, transfer},
		{"list-ownership-transfers", registryCommands(withRegistryService).runListOwnershipTransfers, ""},
		{"show-ownership-transfer", registryCommands(withRegistryService).runShowOwnershipTransfer, "transfer-id"},
		{"merkle-proof", registryCommands(withRegistryService).runMerkleProof, "ledger-index"},
		{"merkle-consistency", registryCommands(withRegistryService).runMerkleConsistency, "old-tree-size"},
		{"create-exit-allocation", registryCommands(withRegistryService).runCreateExitAllocation, "exit-review-id exit-verification-event-hash decision-mode beneficiary-id contract-reference contract-terms-hash evidence-hash allocator-id idempotency-key"},
		{"verify-exit-allocation", registryCommands(withRegistryService).runVerifyExitAllocation, "allocation-id verifier-id reference evidence-hash idempotency-key"},
		{"list-exit-allocations", registryCommands(withRegistryService).runListExitAllocations, ""},
		{"show-exit-allocation", registryCommands(withRegistryService).runShowExitAllocation, "allocation-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommandHelp(t, tc.name)
			var out bytes.Buffer
			var args []string
			for _, field := range strings.Fields(tc.required) {
				value := "fixture"
				if field == "ledger-index" || field == "old-tree-size" {
					value = "1"
				}
				if field == "decision-mode" {
					value = "no-transfer"
				}
				args = append(args, "--"+field+"="+value)
			}
			if err := tc.run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "REGISTRY_SCOPE") {
				t.Fatalf("complete arguments should reach configuration: %v", err)
			}
			if tc.name == "create-exit-allocation" {
				for _, flag := range []string{"--ownership-transfer-id=id", "--ownership-transfer-completion-event-hash=digest"} {
					if err := tc.run(append(slices.Clone(args), flag), io.Discard); err == nil || !strings.Contains(err.Error(), "forbids ownership-transfer") {
						t.Fatal(flag, err)
					}
				}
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

type healthTransport func(*http.Request) (*http.Response, error)

func (f healthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHealthcheckUsesConfiguredLocalEndpoint(t *testing.T) {
	const url = "http://registry.invalid/healthz"
	offline := errors.New("offline")
	for _, status := range []int{200, 503, 0} {
		client := &http.Client{Transport: healthTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.String() != url {
				t.Error("wrong health request")
			}
			if status == 0 {
				return nil, offline
			}
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: http.NoBody}, nil
		})}
		err := checkHealth(url, client)
		if (err == nil) != (status == 200) || status == 0 && !errors.Is(err, offline) {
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
		{reviewCommands(localReviews).runLeaderboard, "--view claimed --group-id group", "cannot be combined"},
		{registryCommands(withRegistryService).runRevenue, "--period 2026-03-01 --currency EUR --deployment-id deployment --group-id group", "mutually exclusive"},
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

func TestClaimEligibilityRetryAndSettlementHistory(t *testing.T) {
	f := newExitLifecycleFixture(t)
	claim := f.source
	base := []string{"--deployment-id", claim.deploymentID, "--claim-action-id", claim.claimActionID, "--group-id", claim.groupID, "--legal-name", claim.legalName, "--actor-id", "registry-review", "--decision-reference", "case:eligibility"}
	suspend := append(slices.Clone(base), "--reason-code", "review", "--idempotency-key", "suspend_test_001")
	reinstate := append(slices.Clone(base), "--idempotency-key", "reinstate_test_001")
	f.db.nextErr = store.ErrOperatorClaimEligibilityStale
	if err := f.runReinstateOperatorClaim(reinstate, io.Discard); err == nil {
		t.Fatal("reinstated an active claim")
	}
	f.db.nextErr = store.ErrOperatorClaimStale
	if err := f.runSuspendOperatorClaim(replaceExitLifecycleFlag(suspend, "--legal-name", "Other Cooperative"), io.Discard); err == nil {
		t.Fatal("accepted stale claim")
	}
	query := []string{"--currency", "EUR", "--limit", "10"}
	initial := runExitLifecycleCLI[store.SettlementHistoryPage](t, f.runSettlements, query)
	if len(initial.Items) == 0 || initial.Items[0].SettlementID == "" {
		t.Fatal("missing initial settlement")
	}
	item := initial.Items[0]
	args := []string{"--period", item.Period, "--currency", item.CurrencyCode}
	before := runExitLifecycleCLI[protocol.SettlementCalculationResult](t, f.runCalculateSettlement, args)
	if !before.Duplicate || before.Receipt.SettlementID != item.SettlementID {
		t.Fatal("settlement not idempotent")
	}
	suspended := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, f.runSuspendOperatorClaim, suspend)
	if suspended.Duplicate || suspended.Receipt.Decision != protocol.OperatorClaimEligibilitySuspend || suspended.Receipt.ReasonCode != "review" || suspended.Receipt.EligibilityIndex != 1 || suspended.Receipt.Signature == "" {
		t.Fatal(suspended)
	}
	duplicate := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, f.runSuspendOperatorClaim, suspend)
	if !duplicate.Duplicate || duplicate.Receipt != suspended.Receipt {
		t.Fatal("suspension receipt changed")
	}
	f.db.nextErr = store.ErrIdempotencyConflict
	if err := f.runSuspendOperatorClaim(replaceExitLifecycleFlag(suspend, "--reason-code", "changed"), io.Discard); err == nil {
		t.Fatal("conflicting retry accepted")
	}
	restored := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, f.runReinstateOperatorClaim, reinstate)
	if restored.Duplicate || restored.Receipt.Decision != protocol.OperatorClaimEligibilityReinstate || restored.Receipt.EligibilityIndex != 2 || restored.Receipt.ReasonCode != "" || restored.Receipt.PreviousEligibilityHash != suspended.Receipt.EligibilityHash {
		t.Fatal(restored)
	}
	retry := runExitLifecycleCLI[protocol.OperatorClaimEligibilityResult](t, f.runReinstateOperatorClaim, reinstate)
	if !retry.Duplicate || retry.Receipt != restored.Receipt {
		t.Fatal("reinstatement not idempotent")
	}
	history := runExitLifecycleCLI[store.SettlementHistoryPage](t, f.runSettlements, query)
	if !slices.Equal(history.Items, initial.Items) {
		t.Fatal("changed historical beneficiary")
	}
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}
