package sqlite

import (
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestOwnershipAuditRequiresCompleteHistory(t *testing.T) {
	f, _, input := newVerifiedTransfer(t)
	ctx, s := t.Context(), f.store
	_, transfer, _, err := s.PrepareOwnershipTransfer(ctx, input, f.signTransfer)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []store.OwnershipTransferMutationInput{
		transferStep(transfer.Record, "approve", "approved", "", 4),
		transferStep(transfer.Record, "complete", "completed", "", 5),
	} {
		if _, _, _, err := s.AppendOwnershipTransferEvent(ctx, step, f.signTransfer); err != nil {
			t.Fatal(err)
		}
	}
	verify := s.VerifyOwnershipTransfers
	f.checkAuditRows(t, verify, "ownership_transfers", map[string][]string{
		"invalid immutable metadata": {
			"transfer_id=''", "ruleset_version=''", "exit_review_id=''", "target_deployment_id=''", "claim_action_id=''",
			"source_group_id=''", "target_group_id=''", "source_group_id=target_group_id", "legal_name=''", "registry_scope=''", "registry_key_id=''",
			"exit_record_hash=''", "exit_verification_event_hash=''", "exit_evidence_hash=''", "record_hash=''", "prepared_at='yesterday'",
		},
		"record hash": {"legal_name='Changed'"},
	})
	f.checkAuditRows(t, verify, "ownership_transfer_events", map[string][]string{
		"invalid metadata or ordering": {
			"event_index=5 WHERE event_index=3", "event_id=''", "transfer_id=''", "record_hash=''", "registry_scope=''", "registry_key_id=''",
			"previous_event_hash=''", "evidence_hash=''", "payload_hash=''", "event_hash=''", "accepted_at='invalid'", "effective_date='invalid'",
			"effective_date='2026-07-28'", "accepted_at='2026-07-29T00:00:02Z' WHERE event_index=2",
			"idempotency_key=(SELECT idempotency_key FROM main.ownership_transfer_events WHERE event_index=1) WHERE event_index=2",
		},
		"invalid prepare event": {
			"resulting_status='completed' WHERE event_index=1", "actor_role='registry-manager' WHERE event_index=1",
			"reason_code='reason' WHERE event_index=1", "previous_transfer_event_hash='' WHERE event_index=1",
			"accepted_at='2026-07-29T00:00:02Z' WHERE event_index=1",
		},
		"invalid transition": {
			"action='approve' WHERE event_index=1", "actor_role='requester' WHERE event_index=2",
			"previous_transfer_event_hash='' WHERE event_index=2", "resulting_status='rejected' WHERE event_index=2",
		},
		"invalid audit fields":               {"actor_id=''", "reference=''"},
		"backdated":                          {"accepted_at='2026-07-30T00:00:05Z' WHERE event_index=3"},
		"hash/signature verification failed": {"reference='changed'"},
		"prepare count":                      {"DELETE"},
	})
	f.checkAuditRows(t, verify, "ownership_transfer_state_rows", map[string][]string{
		"does not match its event": {"event_index=5 WHERE event_index=3", "status='completed' WHERE event_index=1"},
		"row count":                {"DELETE WHERE event_index=2"},
	})
	f.checkAuditRows(t, verify, "ownership_transfer_memberships", map[string][]string{
		"inconsistent sources": {
			"transfer_id='other'", "completion_event_index=9", "completion_event_hash=''", "target_deployment_id=''", "claim_action_id=''",
			"source_group_id=''", "target_group_id=''", "effective_date=''", "completed_at=''", "audit_head_hash=''", "membership_hash=''",
		},
		"not pinned":               {"through_audit_index=0"},
		"invalid audit boundary":   {"audit_head_hash=membership_hash"},
		"hash verification failed": {"membership_hash=audit_head_hash"},
		"no membership boundary":   {"DELETE"},
	})
}

func TestExitAuditReplaysFrozenBoundaries(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t, "EUR")
	review := f.verifiedExit(t, freeze)
	s, ctx := f.store, t.Context()
	verify := s.VerifyExitReviews
	f.checkAuditRows(t, verify, "exit_reviews", map[string][]string{
		"invalid immutable fields": {
			"ruleset_version=''", "registry_scope=''", "registry_key_id=''", "review_id=''", "target_deployment_id=''", "claim_action_id=''", "group_id=''",
			"record_hash=''", "checkpoint_hash=''", "ledger_head_hash=''", "merkle_root_hash=''", "audit_head_hash=''", "claim_review_head_hash=''",
			"eligibility_head_hash=''", "settlement_boundary_hash=''", "membership_hash=''", "deployment_count=0", "settlement_boundary_count=0", "frozen_at='invalid'",
		},
		"differs from its pinned source boundaries": {"legal_name='changed'"},
	})
	f.checkAuditRows(t, verify, "exit_review_events", map[string][]string{
		"missing frozen record":  {"review_id='other'"},
		"timestamps are invalid": {"accepted_at='bad'", "accepted_at='2026-07-26T00:00:00Z'", "accepted_at='2026-07-29T00:00:00Z' WHERE event_index=2"},
		"invalid immutable fields": {
			"event_index=4 WHERE event_index=2", "previous_event_hash=''", "registry_scope=''", "registry_key_id=''", "record_hash=''", "event_id=''",
			"evidence_hash=''", "payload_hash=''", "event_hash=''", "actor_role='unknown'", "reference=''", "idempotency_key=''",
		},
		"invalid effective date":       {"effective_date='2026-02-31'", "effective_date='2026-07-27'"},
		"per-review chain":             {"previous_review_event_hash=''"},
		"invalid transition semantics": {"action='verify' WHERE event_index=1"},
		"hash or signature differs":    {"reference='changed'"},
		"no freeze event":              {"DELETE"},
	})
	f.checkAuditRows(t, verify, "exit_review_state_rows", map[string][]string{
		"differs from its immutable event": {"latest_reference='changed'"},
		"read exit review event query row": {"DELETE WHERE event_index=2"},
	})

	_, allocation, _, err := s.CreateExitAllocation(ctx, newContractAllocation(review), f.signAllocation)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.VerifyExitAllocation(ctx, allocationVerification(allocation.Record), f.signAllocation); err != nil {
		t.Fatal(err)
	}
	verify = s.VerifyExitAllocations
	f.checkAuditRows(t, verify, "exit_allocations", map[string][]string{
		"record hash or row commitment failed": {"contract_reference='changed'", "settlement_source_count=7", "currency_allocation_count=7"},
	})
	f.checkAuditRows(t, verify, "exit_allocation_events", map[string][]string{
		"invalid metadata or ordering": {
			"event_index=3 WHERE event_index=2", "event_id=''", "allocation_id=''", "record_hash=''", "registry_scope=''", "registry_key_id=''",
			"previous_event_hash=''", "evidence_hash=''", "payload_hash=''", "event_hash=''", "accepted_at='invalid'",
			"accepted_at='2026-07-28T00:00:00Z' WHERE event_index=2", "actor_id=''", "reference=''", "idempotency_key=''",
			"idempotency_key=(SELECT idempotency_key FROM main.exit_allocation_events WHERE event_index=1) WHERE event_index=2",
		},
		"invalid create event": {
			"resulting_status='other' WHERE event_index=1", "actor_role='other' WHERE event_index=1", "previous_allocation_event_hash='' WHERE event_index=1",
			"accepted_at='2026-07-29T00:00:00Z' WHERE event_index=1", "reference='changed' WHERE event_index=1", "evidence_hash=record_hash WHERE event_index=1",
		},
		"invalid verify event": {
			"action='verify' WHERE event_index=1", "actor_role='other' WHERE event_index=2", "previous_allocation_event_hash='' WHERE event_index=2", "resulting_status='other' WHERE event_index=2",
		},
		"invalid action":                     {"action='unknown'"},
		"hash/signature verification failed": {"reference='changed' WHERE event_index=2"},
		"no create event":                    {"DELETE"},
	})
	f.checkAuditRows(t, verify, "exit_allocation_state_rows", map[string][]string{
		"does not match its event": {"event_hash=''", "event_index=4 WHERE event_index=2"},
		"row count":                {"DELETE WHERE event_index=1"},
	})
}

func TestActiveTransfersConflictPerDeploymentAndClaim(t *testing.T) {
	records := map[string]store.OwnershipTransferRecord{}
	latest := map[string]store.OwnershipTransferEvent{}
	for id, pair := range map[string][2]string{"a": {"first", "claim"}, "b": {"second", "claim"}, "c": {"first", "second"}, "d": {"first", "claim"}} {
		records[id] = store.OwnershipTransferRecord{TargetDeploymentID: pair[0], ClaimActionID: pair[1]}
		latest[id] = store.OwnershipTransferEvent{ResultingStatus: "approved"}
	}
	if err := verifyNoConflictingActiveOwnershipTransfers(records, latest); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "first/claim") {
		t.Fatal(err)
	}
	latest["d"] = store.OwnershipTransferEvent{ResultingStatus: "cancelled"}
	if err := verifyNoConflictingActiveOwnershipTransfers(records, latest); err != nil {
		t.Fatal(err)
	}
}
