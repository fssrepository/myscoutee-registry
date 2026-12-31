package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type exitLifecycleClaim struct {
	deploymentID  string
	claimActionID string
	groupID       string
	legalName     string
}

type exitLifecycleFixture struct {
	registryCommands
	db            *lifecycleStore
	key           *identity.SigningKey
	svc           *service.Service
	recordDate    string
	effectiveDate string
	source        exitLifecycleClaim
	target        exitLifecycleClaim
}

func TestPreparedOwnershipTransferShownByCLI(t *testing.T) {
	fixture := newExitLifecycleFixture(t)
	frozen := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runFreezeExitReview,
		[]string{
			"--record-date", fixture.recordDate,
			"--deployment-id", fixture.source.deploymentID,
			"--claim-action-id", fixture.source.claimActionID,
			"--group-id", fixture.source.groupID,
			"--actor-role", protocol.ExitReviewActorBuyer,
			"--actor-id", "reopen-buyer",
			"--reference", "deal:reopen-regression",
			"--idempotency-key", "freeze-reopen-regression-0001",
		},
	)
	verified := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runDecideExitReview,
		[]string{
			"--review-id", frozen.Review.Record.ReviewID,
			"--decision", protocol.ExitReviewActionVerify,
			"--effective-date", fixture.effectiveDate,
			"--actor-role", protocol.ExitReviewActorAuditor,
			"--actor-id", "reopen-auditor",
			"--reference", "audit:reopen-regression",
			"--idempotency-key", "verify-reopen-regression-0001",
		},
	)
	prepared := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runPrepareOwnershipTransfer,
		ownershipPrepareArgs(
			fixture,
			frozen.Review.Record.ReviewID,
			verified.Event.EventHash,
			"prepare-reopen-regression-0001",
		),
	)

	stored := runExitLifecycleCLI[protocol.OwnershipTransfer](t, fixture.runShowOwnershipTransfer, []string{"--transfer-id", prepared.Transfer.Record.TransferID})
	if stored.Status != protocol.OwnershipTransferStatusPrepared || stored.LatestEventHash != prepared.Event.EventHash {
		t.Fatalf("show prepared transfer = %+v", stored)
	}
}

func TestExitOwnershipAndFinalAllocationCLILifecycle(t *testing.T) {
	fixture := newExitLifecycleFixture(t)

	freezeArgs := []string{
		"--record-date", fixture.recordDate,
		"--deployment-id", fixture.source.deploymentID,
		"--claim-action-id", fixture.source.claimActionID,
		"--group-id", fixture.source.groupID,
		"--actor-role", protocol.ExitReviewActorBuyer,
		"--actor-id", "buyer-system",
		"--reference", "deal:exit-lifecycle",
		"--evidence-hash", protocol.Digest([]byte("exit freeze evidence")),
		"--idempotency-key", "freeze-exit-lifecycle-0001",
	}
	frozen := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runFreezeExitReview,
		freezeArgs,
	)
	if frozen.Duplicate ||
		frozen.Review.Status != protocol.ExitReviewStatusPending ||
		frozen.Event.Action != protocol.ExitReviewActionFreeze ||
		frozen.Review.Record.RecordDate != fixture.recordDate ||
		frozen.Review.Record.TargetDeploymentID !=
			fixture.source.deploymentID ||
		frozen.Review.Record.ClaimActionID != fixture.source.claimActionID ||
		frozen.Review.Record.GroupID != fixture.source.groupID {
		t.Fatalf("unexpected frozen exit review: %+v", frozen)
	}
	assertFrozenExitBoundary(t, frozen.Review.Record)

	freezeReplay := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runFreezeExitReview,
		freezeArgs,
	)
	if !freezeReplay.Duplicate ||
		!reflect.DeepEqual(freezeReplay.Event, frozen.Event) ||
		!reflect.DeepEqual(freezeReplay.Review.Record, frozen.Review.Record) {
		t.Fatalf(
			"exit freeze retry did not return the original signed event: got=%+v want=%+v",
			freezeReplay,
			frozen,
		)
	}
	duplicateFreezeArgs := replaceExitLifecycleFlag(
		freezeArgs,
		"--idempotency-key",
		"freeze-exit-lifecycle-0002",
	)
	fixture.db.nextErr = store.ErrExitReviewAlreadyFrozen
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runFreezeExitReview,
		duplicateFreezeArgs,
		"already has an exit review",
	)

	prepareBeforeVerifyArgs := ownershipPrepareArgs(
		fixture,
		frozen.Review.Record.ReviewID,
		protocol.ExitReviewZeroHash,
		"prepare-transfer-before-exit-verify",
	)
	fixture.db.nextErr = store.ErrOwnershipTransferExitBoundary
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runPrepareOwnershipTransfer,
		prepareBeforeVerifyArgs,
		"verified exit-review event",
	)

	verifyExitArgs := []string{
		"--review-id", frozen.Review.Record.ReviewID,
		"--decision", protocol.ExitReviewActionVerify,
		"--effective-date", fixture.effectiveDate,
		"--actor-role", protocol.ExitReviewActorAuditor,
		"--actor-id", "exit-auditor",
		"--reference", "audit:exit-verified",
		"--evidence-hash", protocol.Digest([]byte("verified exit evidence")),
		"--idempotency-key", "verify-exit-lifecycle-0001",
	}
	verifiedExit := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runDecideExitReview,
		verifyExitArgs,
	)
	if verifiedExit.Duplicate ||
		verifiedExit.Review.Status != protocol.ExitReviewStatusEligible ||
		verifiedExit.Event.Action != protocol.ExitReviewActionVerify ||
		verifiedExit.Event.PreviousReviewEventHash != frozen.Event.EventHash ||
		verifiedExit.Event.RecordHash != frozen.Review.Record.RecordHash {
		t.Fatalf("unexpected verified exit review: %+v", verifiedExit)
	}
	verifyExitReplay := runExitLifecycleCLI[protocol.ExitReviewMutationResult](
		t,
		fixture.runDecideExitReview,
		verifyExitArgs,
	)
	if !verifyExitReplay.Duplicate ||
		!reflect.DeepEqual(verifyExitReplay.Event, verifiedExit.Event) {
		t.Fatalf(
			"exit verification retry did not return the original event: got=%+v want=%+v",
			verifyExitReplay,
			verifiedExit,
		)
	}
	verifyExitConflictArgs := replaceExitLifecycleFlag(
		verifyExitArgs,
		"--reference",
		"audit:changed-exit-verification",
	)
	fixture.db.nextErr = store.ErrIdempotencyConflict
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runDecideExitReview,
		verifyExitConflictArgs,
		"idempotency_key conflicts",
	)
	secondVerifyArgs := replaceExitLifecycleFlag(
		verifyExitArgs,
		"--idempotency-key",
		"verify-exit-lifecycle-0002",
	)
	fixture.db.nextErr = store.ErrExitReviewTransition
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runDecideExitReview,
		secondVerifyArgs,
		"state transition is not allowed",
	)

	prepareArgs := ownershipPrepareArgs(
		fixture,
		frozen.Review.Record.ReviewID,
		verifiedExit.Event.EventHash,
		"prepare-transfer-lifecycle-0001",
	)
	prepared := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runPrepareOwnershipTransfer,
		prepareArgs,
	)
	if prepared.Duplicate ||
		prepared.Transfer.Status != protocol.OwnershipTransferStatusPrepared ||
		prepared.Event.Action != protocol.OwnershipTransferActionPrepare ||
		prepared.Transfer.Record.ExitRecordHash !=
			frozen.Review.Record.RecordHash ||
		prepared.Transfer.Record.ExitVerificationEventHash !=
			verifiedExit.Event.EventHash {
		t.Fatalf("unexpected prepared ownership transfer: %+v", prepared)
	}
	prepareReplay := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runPrepareOwnershipTransfer,
		prepareArgs,
	)
	if !prepareReplay.Duplicate ||
		!reflect.DeepEqual(prepareReplay.Event, prepared.Event) {
		t.Fatalf(
			"ownership prepare retry did not return the original event: got=%+v want=%+v",
			prepareReplay,
			prepared,
		)
	}
	conflictingPrepareArgs := replaceExitLifecycleFlag(
		prepareArgs,
		"--idempotency-key",
		"prepare-transfer-lifecycle-0002",
	)
	fixture.db.nextErr = store.ErrOwnershipTransferConflict
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runPrepareOwnershipTransfer,
		conflictingPrepareArgs,
		"conflicts with another active transfer",
	)

	completeArgs := ownershipCompleteArgs(
		prepared.Transfer.Record.TransferID,
		fixture.effectiveDate,
		"complete-transfer-lifecycle-0001",
	)
	fixture.db.nextErr = store.ErrOwnershipTransferTransition
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runCompleteOwnershipTransfer,
		completeArgs,
		"state transition is not allowed",
	)

	approveArgs := []string{
		"--transfer-id", prepared.Transfer.Record.TransferID,
		"--decision", protocol.OwnershipTransferActionApprove,
		"--effective-date", fixture.effectiveDate,
		"--manager-id", "registry-manager",
		"--reference", "decision:transfer-approved",
		"--evidence-hash", protocol.Digest([]byte("transfer approval evidence")),
		"--idempotency-key", "approve-transfer-lifecycle-0001",
	}
	approved := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runDecideOwnershipTransfer,
		approveArgs,
	)
	if approved.Duplicate ||
		approved.Transfer.Status != protocol.OwnershipTransferStatusApproved ||
		approved.Event.Action != protocol.OwnershipTransferActionApprove ||
		approved.Event.PreviousTransferEventHash != prepared.Event.EventHash {
		t.Fatalf("unexpected approved ownership transfer: %+v", approved)
	}

	completed := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runCompleteOwnershipTransfer,
		completeArgs,
	)
	if completed.Duplicate ||
		completed.Transfer.Status != protocol.OwnershipTransferStatusCompleted ||
		completed.Event.Action != protocol.OwnershipTransferActionComplete ||
		completed.Event.PreviousTransferEventHash != approved.Event.EventHash ||
		completed.Transfer.Membership == nil ||
		completed.Transfer.Membership.SourceGroupID != fixture.source.groupID ||
		completed.Transfer.Membership.TargetGroupID != fixture.target.groupID ||
		completed.Transfer.Membership.CompletionEventHash !=
			completed.Event.EventHash {
		t.Fatalf("unexpected completed ownership transfer: %+v", completed)
	}
	completedReplay := runExitLifecycleCLI[protocol.OwnershipTransferMutationResult](
		t,
		fixture.runCompleteOwnershipTransfer,
		completeArgs,
	)
	if !completedReplay.Duplicate ||
		!reflect.DeepEqual(completedReplay.Event, completed.Event) ||
		!reflect.DeepEqual(
			completedReplay.Transfer.Membership,
			completed.Transfer.Membership,
		) {
		t.Fatalf(
			"ownership completion retry did not return the original event and membership: got=%+v want=%+v",
			completedReplay,
			completed,
		)
	}
	cancelAfterCompleteArgs := []string{
		"--transfer-id", prepared.Transfer.Record.TransferID,
		"--effective-date", fixture.effectiveDate,
		"--manager-id", "registry-manager",
		"--reference", "decision:late-cancel",
		"--evidence-hash", protocol.Digest([]byte("late cancel evidence")),
		"--reason-code", "late-cancel",
		"--idempotency-key", "cancel-transfer-lifecycle-0001",
	}
	fixture.db.nextErr = store.ErrOwnershipTransferTransition
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runCancelOwnershipTransfer,
		cancelAfterCompleteArgs,
		"state transition is not allowed",
	)

	persistedReview := runExitLifecycleCLI[protocol.ExitReview](
		t,
		fixture.runShowExitReview,
		[]string{"--review-id", frozen.Review.Record.ReviewID},
	)
	if persistedReview.Status != protocol.ExitReviewStatusEligible ||
		!reflect.DeepEqual(persistedReview.Record, frozen.Review.Record) {
		t.Fatalf(
			"ownership completion changed the frozen exit boundary: got=%+v want=%+v",
			persistedReview.Record,
			frozen.Review.Record,
		)
	}

	noTransferArgs := []string{
		"--exit-review-id", frozen.Review.Record.ReviewID,
		"--exit-verification-event-hash", verifiedExit.Event.EventHash,
		"--decision-mode", protocol.ExitAllocationDecisionNoTransfer,
		"--beneficiary-id", "contract:legacy-beneficiary",
		"--contract-reference", "contract:no-transfer-invalid",
		"--contract-terms-hash", protocol.Digest([]byte("invalid no-transfer terms")),
		"--evidence-hash", protocol.Digest([]byte("invalid no-transfer evidence")),
		"--allocator-id", "allocation-system",
		"--idempotency-key", "create-allocation-no-transfer-invalid",
	}
	fixture.db.nextErr = store.ErrExitAllocationTransferBoundary
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runCreateExitAllocation,
		noTransferArgs,
		"beneficiary decision is not valid",
	)

	createAllocationArgs := []string{
		"--exit-review-id", frozen.Review.Record.ReviewID,
		"--exit-verification-event-hash", verifiedExit.Event.EventHash,
		"--decision-mode", protocol.ExitAllocationDecisionCompletedTransfer,
		"--ownership-transfer-id", completed.Transfer.Record.TransferID,
		"--ownership-transfer-completion-event-hash", completed.Event.EventHash,
		"--contract-reference", "contract:completed-transfer",
		"--contract-terms-hash", protocol.Digest([]byte("completed transfer terms")),
		"--evidence-hash", protocol.Digest([]byte("completed transfer allocation evidence")),
		"--allocator-id", "allocation-system",
		"--idempotency-key", "create-allocation-lifecycle-0001",
	}
	createdAllocation := runExitLifecycleCLI[protocol.ExitAllocationMutationResult](
		t,
		fixture.runCreateExitAllocation,
		createAllocationArgs,
	)
	if createdAllocation.Duplicate ||
		createdAllocation.Allocation.Status !=
			protocol.ExitAllocationStatusRecorded ||
		createdAllocation.Event.Action != protocol.ExitAllocationActionCreate ||
		createdAllocation.Allocation.Record.BeneficiaryType !=
			protocol.ExitAllocationBeneficiaryOperatorGroup ||
		createdAllocation.Allocation.Record.BeneficiaryID !=
			fixture.target.groupID ||
		createdAllocation.Allocation.Record.OwnershipTransferID !=
			completed.Transfer.Record.TransferID {
		t.Fatalf(
			"unexpected recorded final exit allocation: %+v",
			createdAllocation,
		)
	}
	assertExitAllocationConservation(t, createdAllocation.Allocation.Record)

	createAllocationReplay := runExitLifecycleCLI[protocol.ExitAllocationMutationResult](
		t,
		fixture.runCreateExitAllocation,
		createAllocationArgs,
	)
	if !createAllocationReplay.Duplicate ||
		!reflect.DeepEqual(
			createAllocationReplay.Event,
			createdAllocation.Event,
		) ||
		!reflect.DeepEqual(
			createAllocationReplay.Allocation.Record,
			createdAllocation.Allocation.Record,
		) {
		t.Fatalf(
			"allocation create retry did not return the original event: got=%+v want=%+v",
			createAllocationReplay,
			createdAllocation,
		)
	}
	secondAllocationArgs := replaceExitLifecycleFlag(
		createAllocationArgs,
		"--idempotency-key",
		"create-allocation-lifecycle-0002",
	)
	for _, flag := range []string{"--ownership-transfer-id", "--ownership-transfer-completion-event-hash"} {
		assertExitLifecycleCLIErrorContains(t, fixture.runCreateExitAllocation, replaceExitLifecycleFlag(createAllocationArgs, flag, ""), "requires both")
	}
	assertExitLifecycleCLIErrorContains(t, fixture.runCreateExitAllocation, append(createAllocationArgs, "--beneficiary-id", "other"), "forbids beneficiary-id")
	fixture.db.nextErr = store.ErrExitAllocationAlreadyExists
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runCreateExitAllocation,
		secondAllocationArgs,
		"already has a final allocation",
	)

	verifyAllocationArgs := []string{
		"--allocation-id",
		createdAllocation.Allocation.Record.AllocationID,
		"--verifier-id", "allocation-verifier",
		"--reference", "audit:allocation-verified",
		"--evidence-hash", protocol.Digest([]byte("final allocation verification evidence")),
		"--idempotency-key", "verify-allocation-lifecycle-0001",
	}
	verifiedAllocation := runExitLifecycleCLI[protocol.ExitAllocationMutationResult](
		t,
		fixture.runVerifyExitAllocation,
		verifyAllocationArgs,
	)
	if verifiedAllocation.Duplicate ||
		verifiedAllocation.Allocation.Status !=
			protocol.ExitAllocationStatusVerifiedFinal ||
		verifiedAllocation.Event.Action != protocol.ExitAllocationActionVerify ||
		verifiedAllocation.Event.PreviousAllocationEventHash !=
			createdAllocation.Event.EventHash ||
		verifiedAllocation.Event.RecordHash !=
			createdAllocation.Allocation.Record.RecordHash {
		t.Fatalf(
			"unexpected verified final exit allocation: %+v",
			verifiedAllocation,
		)
	}
	verifyAllocationReplay :=
		runExitLifecycleCLI[protocol.ExitAllocationMutationResult](
			t,
			fixture.runVerifyExitAllocation,
			verifyAllocationArgs,
		)
	if !verifyAllocationReplay.Duplicate ||
		!reflect.DeepEqual(
			verifyAllocationReplay.Event,
			verifiedAllocation.Event,
		) {
		t.Fatalf(
			"allocation verification retry did not return the original event: got=%+v want=%+v",
			verifyAllocationReplay,
			verifiedAllocation,
		)
	}
	secondAllocationVerifyArgs := replaceExitLifecycleFlag(
		verifyAllocationArgs,
		"--idempotency-key",
		"verify-allocation-lifecycle-0002",
	)
	fixture.db.nextErr = store.ErrExitAllocationTransition
	assertExitLifecycleCLIErrorContains(
		t,
		fixture.runVerifyExitAllocation,
		secondAllocationVerifyArgs,
		"transition is not allowed",
	)

	assertExitLifecycleLists(
		t, fixture,
		frozen.Review.Record.ReviewID,
		completed.Transfer.Record.TransferID,
		verifiedAllocation.Allocation.Record.AllocationID,
	)
	assertExitLifecycleReceipts(
		t,
		fixture,
		frozen,
		verifiedExit,
		prepared,
		completed,
		createdAllocation,
		verifiedAllocation,
	)
	shown := runExitLifecycleCLI[protocol.ExitAllocation](t, fixture.runShowExitAllocation, []string{"--allocation-id", verifiedAllocation.Allocation.Record.AllocationID})
	if !reflect.DeepEqual(shown, verifiedAllocation.Allocation) {
		t.Fatalf("shown allocation differs from verified result: %+v", shown)
	}
	fixture.db.auditErr = store.ErrInconsistentState
	fixture.db.revision++
	assertExitLifecycleCLIErrorContains(t, fixture.runShowExitAllocation, []string{"--allocation-id", verifiedAllocation.Allocation.Record.AllocationID}, "final exit allocation")
}

func newExitLifecycleFixture(t *testing.T) exitLifecycleFixture {
	t.Helper()
	now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	key, _, err := identity.LoadOrGenerate(filepath.Join(t.TempDir(), "key.pem"), true)
	if err != nil {
		t.Fatal(err)
	}
	db := &lifecycleStore{revision: 1}
	svc := service.New(db, key, service.Options{RegistryScope: "example:cli-exit", Now: func() time.Time { return now }})
	claim := func(digit, name string) exitLifecycleClaim {
		suffix := strings.Repeat(digit, 32)
		return exitLifecycleClaim{"dep_" + suffix, "opa_" + suffix, "opg_" + suffix, name}
	}
	return exitLifecycleFixture{
		registryCommands: func(op func(context.Context, *service.Service) error) error { return op(t.Context(), svc) },
		db:               db, svc: svc, key: key, recordDate: "2026-07-27", effectiveDate: "2026-07-28",
		source: claim("1", "Source Cooperative"), target: claim("2", "Target Cooperative"),
	}
}

func ownershipPrepareArgs(
	fixture exitLifecycleFixture,
	reviewID string,
	exitEventHash string,
	idempotencyKey string,
) []string {
	return []string{
		"--exit-review-id", reviewID,
		"--deployment-id", fixture.source.deploymentID,
		"--claim-action-id", fixture.source.claimActionID,
		"--source-group-id", fixture.source.groupID,
		"--target-group-id", fixture.target.groupID,
		"--exit-verification-event-hash", exitEventHash,
		"--requester-id", "transfer-request-system",
		"--reference", "request:ownership-transfer",
		"--evidence-hash", protocol.Digest([]byte("ownership transfer request evidence")),
		"--idempotency-key", idempotencyKey,
	}
}

func ownershipCompleteArgs(
	transferID string,
	effectiveDate string,
	idempotencyKey string,
) []string {
	return []string{
		"--transfer-id", transferID,
		"--effective-date", effectiveDate,
		"--manager-id", "registry-manager",
		"--reference", "decision:transfer-completed",
		"--evidence-hash", protocol.Digest([]byte("transfer completion evidence")),
		"--idempotency-key", idempotencyKey,
	}
}

func runExitLifecycleCLI[T any](
	t *testing.T,
	runner func([]string, io.Writer) error,
	args []string,
) T {
	t.Helper()
	var output bytes.Buffer
	if err := runner(args, &output); err != nil {
		t.Fatalf("run lifecycle CLI with %v: %v", args, err)
	}
	var result T
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf(
			"decode lifecycle CLI output for %v: %v; output=%s",
			args,
			err,
			output.String(),
		)
	}
	return result
}

func replaceExitLifecycleFlag(
	args []string,
	name string,
	value string,
) []string {
	replaced := append([]string(nil), args...)
	for index := 0; index+1 < len(replaced); index++ {
		if replaced[index] == name {
			replaced[index+1] = value
			return replaced
		}
	}
	panic("flag not found in lifecycle test arguments: " + name)
}

func assertFrozenExitBoundary(
	t *testing.T,
	record protocol.ExitReviewRecord,
) {
	t.Helper()
	if record.DeploymentCount != 1 ||
		len(record.Deployments) != 1 ||
		record.Deployments[0].MemberOrder != 0 ||
		record.Deployments[0].ClaimState !=
			protocol.OperatorClaimStateApproved ||
		record.Deployments[0].EligibilityState !=
			protocol.OperatorEligibilityActive ||
		record.MembershipHash !=
			protocol.ExitReviewMembershipHash(record.Deployments) ||
		record.SettlementBoundaryCount != 1 ||
		len(record.Settlements) != 1 ||
		record.Settlements[0].BoundaryOrder != 0 ||
		record.Settlements[0].CurrencyCode != "EUR" ||
		record.SettlementBoundaryHash !=
			protocol.ExitReviewSettlementBoundaryHash(record.Settlements) ||
		record.ThroughLedgerIndex != 2 ||
		record.ThroughSettlementLedgerIndex != 2 ||
		record.MerkleTreeSize != 2 {
		t.Fatalf("exit review did not pin the exact frozen boundary: %+v", record)
	}
}

func assertExitAllocationConservation(
	t *testing.T,
	record protocol.ExitAllocationRecord,
) {
	t.Helper()
	if record.SettlementSourceCount != 1 ||
		len(record.SettlementSources) != 1 ||
		record.CurrencyAllocationCount != 1 ||
		len(record.CurrencyAllocations) != 1 ||
		record.SettlementSources[0].CurrencyCode != "EUR" ||
		record.CurrencyAllocations[0].CurrencyCode != "EUR" ||
		record.CurrencyAllocations[0].DistributableMinor !=
			record.SettlementSources[0].DistributableMinor ||
		record.CurrencyAllocations[0].AllocatedMinor !=
			record.CurrencyAllocations[0].DistributableMinor ||
		record.CurrencyAllocations[0].BeneficiaryType !=
			record.BeneficiaryType ||
		record.CurrencyAllocations[0].BeneficiaryID != record.BeneficiaryID ||
		record.SettlementSourceHash !=
			protocol.ExitAllocationSettlementSourceHash(
				record.SettlementSources,
			) ||
		record.CurrencyAllocationHash !=
			protocol.ExitAllocationCurrencyHash(
				record.CurrencyAllocations,
			) {
		t.Fatalf(
			"final allocation did not conserve its frozen settlement rows: %+v",
			record,
		)
	}
}

func assertExitLifecycleLists(
	t *testing.T, fixture exitLifecycleFixture,
	reviewID string,
	transferID string,
	allocationID string,
) {
	t.Helper()
	reviews := runExitLifecycleCLI[protocol.ExitReviewPage](
		t,
		fixture.runListExitReviews,
		[]string{"--status", protocol.ExitReviewStatusEligible, "--limit", "10"},
	)
	if len(reviews.Items) != 1 ||
		reviews.Items[0].Record.ReviewID != reviewID {
		t.Fatalf("verified exit review list = %+v", reviews)
	}
	transfers := runExitLifecycleCLI[protocol.OwnershipTransferPage](
		t,
		fixture.runListOwnershipTransfers,
		[]string{
			"--status",
			protocol.OwnershipTransferStatusCompleted,
			"--limit",
			"10",
		},
	)
	if len(transfers.Items) != 1 ||
		transfers.Items[0].Record.TransferID != transferID {
		t.Fatalf("completed ownership transfer list = %+v", transfers)
	}
	allocations := runExitLifecycleCLI[protocol.ExitAllocationPage](
		t,
		fixture.runListExitAllocations,
		[]string{
			"--status",
			protocol.ExitAllocationStatusVerifiedFinal,
			"--decision-mode",
			protocol.ExitAllocationDecisionCompletedTransfer,
			"--limit",
			"10",
		},
	)
	if len(allocations.Items) != 1 ||
		allocations.Items[0].Record.AllocationID != allocationID {
		t.Fatalf("verified final allocation list = %+v", allocations)
	}
}

func assertExitLifecycleReceipts(
	t *testing.T,
	fixture exitLifecycleFixture,
	frozen protocol.ExitReviewMutationResult,
	verifiedExit protocol.ExitReviewMutationResult,
	prepared protocol.OwnershipTransferMutationResult,
	completed protocol.OwnershipTransferMutationResult,
	createdAllocation protocol.ExitAllocationMutationResult,
	verifiedAllocation protocol.ExitAllocationMutationResult,
) {
	t.Helper()
	ctx := t.Context()
	storedReview, err := fixture.db.ExitReview(
		ctx,
		frozen.Review.Record.ReviewID,
	)
	if err != nil ||
		storedReview.Status != protocol.ExitReviewStatusEligible ||
		storedReview.Record.RecordHash != frozen.Review.Record.RecordHash ||
		storedReview.LatestEventHash != verifiedExit.Event.EventHash {
		t.Fatalf(
			"persisted exit review = %+v, error=%v",
			storedReview,
			err,
		)
	}
	storedTransfer, err := fixture.db.OwnershipTransfer(
		ctx,
		prepared.Transfer.Record.TransferID,
	)
	if err != nil ||
		storedTransfer.Status != protocol.OwnershipTransferStatusCompleted ||
		storedTransfer.LatestEventHash != completed.Event.EventHash ||
		storedTransfer.Membership == nil ||
		storedTransfer.Membership.TargetGroupID != fixture.target.groupID {
		t.Fatalf(
			"persisted ownership transfer = %+v, error=%v",
			storedTransfer,
			err,
		)
	}
	storedAllocation, err := fixture.db.ExitAllocation(
		ctx,
		createdAllocation.Allocation.Record.AllocationID,
	)
	if err != nil ||
		storedAllocation.Status !=
			protocol.ExitAllocationStatusVerifiedFinal ||
		storedAllocation.LatestEventHash != verifiedAllocation.Event.EventHash ||
		storedAllocation.Record.RecordHash !=
			createdAllocation.Allocation.Record.RecordHash {
		t.Fatalf(
			"persisted final allocation = %+v, error=%v",
			storedAllocation,
			err,
		)
	}

	assertExitLifecycleSignature(
		t,
		fixture.key.PublicKey(),
		protocol.ExitReviewEventReceiptMessage(verifiedExit.Event),
		verifiedExit.Event.Signature,
	)
	assertExitLifecycleSignature(
		t,
		fixture.key.PublicKey(),
		protocol.OwnershipTransferEventReceiptMessage(completed.Event),
		completed.Event.Signature,
	)
	assertExitLifecycleSignature(
		t,
		fixture.key.PublicKey(),
		protocol.ExitAllocationEventReceiptMessage(verifiedAllocation.Event),
		verifiedAllocation.Event.Signature,
	)
	if err := fixture.svc.VerifyState(ctx); err != nil {
		t.Fatalf("verify complete persisted lifecycle state: %v", err)
	}
}

func assertExitLifecycleSignature(
	t *testing.T,
	publicKey ed25519.PublicKey,
	message []byte,
	encodedSignature string,
) {
	t.Helper()
	signature, err := protocol.ParseSignature(encodedSignature)
	if err != nil || !protocol.Verify(publicKey, message, signature) {
		t.Fatalf(
			"lifecycle event signature verification failed: error=%v",
			err,
		)
	}
}

func TestReviewStateCommands(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		f := newExitLifecycleFixture(t)
		run, action, status := f.runDisputeExitReview, protocol.ExitReviewActionDispute, protocol.ExitReviewStatusDisputed
		if withdraw {
			run, action, status = f.runWithdrawExitReview, protocol.ExitReviewActionWithdraw, protocol.ExitReviewStatusWithdrawn
		}
		t.Run(action, func(t *testing.T) {
			frozen := runExitLifecycleCLI[protocol.ExitReviewMutationResult](t, f.runFreezeExitReview, []string{
				"--record-date", f.recordDate, "--deployment-id", f.source.deploymentID, "--claim-action-id", f.source.claimActionID, "--group-id", f.source.groupID,
				"--actor-role", "buyer", "--actor-id", "buyer", "--reference", "deal:freeze", "--idempotency-key", "freeze-001"})
			args := []string{"--review-id", frozen.Review.Record.ReviewID, "--effective-date", f.effectiveDate, "--actor-role", "buyer", "--actor-id", "buyer", "--reference", "deal:change", "--reason-code", "new-evidence", "--idempotency-key", "change-001"}
			assertExitLifecycleCLIErrorContains(t, run, replaceExitLifecycleFlag(args, "--reason-code", "!"), "reason_code")
			got := runExitLifecycleCLI[protocol.ExitReviewMutationResult](t, run, args)
			if got.Event.Action != action || got.Review.Status != status || got.Event.PreviousReviewEventHash != frozen.Event.EventHash {
				t.Fatalf("unexpected state %+v", got)
			}
			retry := runExitLifecycleCLI[protocol.ExitReviewMutationResult](t, run, args)
			if !retry.Duplicate || retry.Event.EventHash != got.Event.EventHash {
				t.Fatal("retry changed review")
			}
		})
	}
}
