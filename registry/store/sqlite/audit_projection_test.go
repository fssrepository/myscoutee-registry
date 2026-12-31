package sqlite

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type projectionChange struct{ table, change, reason string }

func (f *recordFixture) checkProjections(t *testing.T, changes []projectionChange, audit func() error) {
	t.Helper()
	for _, tc := range changes {
		f.store.checkAuditTable(t, tc.table, map[string][]string{tc.reason: {tc.change}}, func() error {
			err := f.store.VerifyOperationalBoundary(t.Context(), f.publicKey, f.registryKeyID, registryCaseRegressionScope)
			other := audit()
			if errors.Is(err, store.ErrInconsistentState) && !errors.Is(other, store.ErrInconsistentState) {
				t.Errorf("%s: full audit accepted damaged projection: %v", tc.table, other)
			}
			return err
		})
	}
}

func TestPresenceAuditChecksLinksChunksAndTotals(t *testing.T) {
	f := newRecordFixture(t)
	ctx := t.Context()
	const stamp = "2026-07-28T00:00:04Z"
	const scope = registryCaseRegressionScope
	const id = registryCaseRegressionDeployment
	const suite = protocol.GlobalIdentityVOPRFSuite
	const period = "2026-06"
	key := store.GlobalIdentityVOPRFKey{KeyVersion: 1, Suite: suite, PublicKey: make([]byte, 33), ActivatedAt: stamp}
	if err := f.store.EnsureGlobalIdentityVOPRFKeys(ctx, []store.GlobalIdentityVOPRFKey{key}); err != nil {
		t.Fatal(err)
	}
	shared := protocol.Digest([]byte("shared"))
	link := store.GlobalIdentityMutationInput{
		Action: protocol.GlobalIdentityActionLink, DeploymentID: id, RegistryScope: scope, RegistryKeyID: f.registryKeyID,
		IdempotencyKey: "identity_link_001", Nonce: "nonce_identity_link_001", RequestTimestamp: stamp, AcceptedAt: stamp,
		CandidateEventID: fmt.Sprintf("gievt_%032x", 1), CandidateLinkID: fmt.Sprintf("gil_%032x", 1), CandidateGlobalIdentityID: fmt.Sprintf("gid_%032x", 1),
		KeyVersion: 1, RequiredActiveKeyVersion: 1, Suite: suite, NetworkIdentityCommitment: shared,
		VerifiedAt: stamp, EffectivePeriod: period, ConsentVersion: protocol.GlobalIdentityConsentVersion, ConsentEvidenceCommitment: protocol.Digest([]byte("consent")),
	}
	link.PayloadHash = protocol.Digest(protocol.GlobalIdentityLinkPayload(protocol.GlobalIdentityLinkRequest{
		KeyVersion: 1, Suite: suite, NetworkIdentityCommitment: shared, ConsentVersion: link.ConsentVersion,
		ConsentEvidenceCommitment: link.ConsentEvidenceCommitment, VerifiedAt: stamp, EffectivePeriod: period,
	}))
	link.RequestHash, link.RequestSignature = f.request(protocol.GlobalIdentityLinkPath, stamp, link.Nonce, link.IdempotencyKey, link.PayloadHash)
	link.PrivateEventHash = protocol.Digest(protocol.GlobalIdentityPrivateEventCommitment(link.Action, id, link.CandidateLinkID, 1, shared, link.ConsentEvidenceCommitment, "", period, link.PayloadHash))
	sign := func(e store.GlobalIdentityEvent) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.GlobalIdentityEventReceiptMessage(protocol.GlobalIdentityEvent{EventHash: e.EventHash, RegistryKeyID: e.RegistryKeyID})), nil
	}
	if _, _, _, err := f.store.ApplyGlobalIdentityMutation(ctx, link, sign); err != nil {
		t.Fatal(err)
	}
	f.snapshot(t, 1, "")
	all := []string{shared, shared}
	for index := range int64(2) {
		in := store.GlobalIdentityPresenceInput{
			DeploymentID: id, Nonce: fmt.Sprintf("nonce_presence_%d", index), IdempotencyKey: fmt.Sprintf("presence_%d", index), RequestTimestamp: stamp,
			CandidateEventID: fmt.Sprintf("gievt_%032x", index+2), CandidateBatchID: fmt.Sprintf("batch_%032x", index+2),
			SubmissionID: fmt.Sprintf("gipsub_%032x", 1), Period: period, Revision: 1, ReportedQMAUCount: 3, KeyVersion: 1, RequiredActiveKeyVersion: 1, Suite: suite,
			ChunkIndex: index, ChunkCount: 2, TotalCommitmentCount: 2, CommitmentSetHash: protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(all)),
			Commitments: all[:1], AcceptedAt: stamp, RegistryScope: scope, RegistryKeyID: f.registryKeyID,
		}
		in.PayloadHash = protocol.Digest(protocol.GlobalIdentityPresenceBatchPayload(protocol.GlobalIdentityPresenceBatchRequest{
			SubmissionID: in.SubmissionID, Period: period, Revision: 1, ReportedQMAUCount: 3, KeyVersion: 1, Suite: suite, ChunkIndex: index, ChunkCount: 2, TotalCommitmentCount: 2,
			CommitmentSetHash: in.CommitmentSetHash, Commitments: in.Commitments,
		}))
		in.RequestHash, in.RequestSignature = f.request(protocol.GlobalIdentityPresenceBatchPath, stamp, in.Nonce, in.IdempotencyKey, in.PayloadHash)
		if _, _, err := f.store.AcceptGlobalIdentityPresenceBatch(ctx, in, sign, func(r protocol.GlobalIdentityPresenceBatchResponse) ([]byte, error) {
			return ed25519.Sign(f.privateKey, protocol.GlobalIdentityPresenceChunkReceiptMessage(r)), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	f.checkProjections(t, []projectionChange{
		{"global_identity_events", "event_id='other' WHERE event_index=1", "invalid chain fields"},
		{"global_identity_events", "previous_event_hash='other' WHERE event_index=2", "invalid chain fields"},
		{"global_identity_events", "request_timestamp='unknown'", "invalid chain fields"},
		{"global_identity_events", "accepted_at='2025-01-01T00:00:00Z' WHERE event_index=2", "invalid chain fields"},
		{"global_identity_events", "request_nonce='changed' WHERE event_index=1", "fails signature or hash"},
		{"global_identity_link_history", "DELETE", "read global identity link event source"},
		{"global_identity_link_history", "link_id='other'", "does not match event"},
		{"global_identity_links", "verified_at='yesterday'", "current links differ"},
		{"global_identity_links", "DELETE", "direct link count differs"},
		{"global_identity_aliases", "global_identity_id='other'", "direct alias differs"},
		{"global_identity_aliases", "DELETE", "direct alias count differs"},
		{"global_identities", "created_at='other'", "opaque global identity differs"},
		{"global_identities", "DELETE", "opaque global identity count differs"},
		{"global_identity_presence_batches", "DELETE", "read global identity presence event source"},
		{"global_identity_presence_batches", "period='2026-03'", "does not match event"},
		{"global_identity_presence_batches", "accepted_at='other'", "does not match event"},
		{"global_identity_presence_batches", "reported_qmau_count=4,unlinked_qmau_count=2", "differs from its QMAU source"},
		{"global_identity_presence_batches", "supersedes_batch_id='other'", "supersedes another batch"},
		{"global_identity_presence_batches", "revision=2", "read global identity presence QMAU source"},
		{"global_identity_presence_items", "DELETE WHERE item_index=1", "inconsistent counts"},
		{"global_identity_presence_items", "item_index=5 WHERE item_index=1", "invalid items"},
		{"global_identity_presence_items", "key_version=2", "invalid items"},
		{"global_identity_presence_items", "network_identity_commitment='wrong'", "invalid items"},
		{"global_identity_presence_submissions", "commitment_set_hash='other'", "invalid manifest fields"},
		{"global_identity_presence_chunks", "completed_batch_id='other' WHERE complete=1", "invalid manifest fields"},
		{"global_identity_presence_chunks", "completed_event_hash='other' WHERE complete=1", "invalid manifest fields"},
		{"global_identity_presence_chunks", "item_count=2 WHERE complete=1", "invalid signed chunk payload"},
		{"global_identity_presence_chunks", "request_nonce='other' WHERE complete=0", "fails request verification"},
		{"global_identity_presence_chunks", "receipt_hash='other' WHERE complete=0", "fails receipt verification"},
		{"global_identity_presence_chunk_items", "item_index=3 WHERE chunk_index=1", "invalid chunk items"},
		{"global_identity_presence_chunk_items", "item_index=3 WHERE chunk_index=0", "invalid chunk item indexes"},
		{"global_identity_dedup_snapshots", "DELETE WHERE revision=2", "exactly one dedup snapshot"},
		{"global_identity_dedup_snapshots", "revision=9 WHERE revision=2", "is inconsistent"},
		{"global_identity_dedup_snapshots", "through_event_hash='other'", "is inconsistent"},
		{"global_identity_dedup_snapshots", "generated_at='other'", "is inconsistent"},
		{"global_identity_dedup_snapshots", "covered_deployment_count=8", "invalid aggregate commitment"},
	}, func() error { return f.store.VerifyGlobalIdentities(ctx, f.publicKey, f.registryKeyID, scope) })
}

func TestOperatorAuditChecksClaimHeadAndProjections(t *testing.T) {
	f := newRecordFixture(t)
	ctx := t.Context()
	const scope = registryCaseRegressionScope
	const id = registryCaseRegressionDeployment
	const stamp = "2026-07-28T00:00:04Z"
	q := store.OperatorActionInput{
		RegistryScope: scope, DeploymentID: id, Action: protocol.OperatorActionClaim,
		RequestTimestamp: stamp, AcceptedAt: stamp, Nonce: "nonce_operator_audit_01", IdempotencyKey: "operator_audit_01",
		LegalName: "Audit Cooperative", RegistrationNumber: "REG-2026-001", Jurisdiction: "Slovakia", RegisteredAddress: "Main Street 1, Bratislava",
		Website: "https://operator.example.test", VerificationContactName: "Review Contact", VerificationContactRole: "Director",
		VerificationContactEmail: "review@example.test", AuthorityAttested: true,
		CandidateActionID: fmt.Sprintf("opa_%032x", 1), CandidateGroupID: fmt.Sprintf("opg_%032x", 1), RegistryKeyID: f.registryKeyID,
	}
	q.PayloadHash = protocol.Digest(protocol.OperatorClaimPayload(q.LegalName, q.RegistrationNumber, q.Jurisdiction, q.RegisteredAddress,
		q.Website, q.VerificationContactName, q.VerificationContactRole, q.VerificationContactEmail, q.AuthorityAttested, q.OperatorAvatarURL))
	q.RequestHash, q.DeploymentSignature = f.request(protocol.OperatorActionPath, stamp, q.Nonce, q.IdempotencyKey, q.PayloadHash)
	claim, _, err := f.store.AppendOperatorAction(ctx, q, func(e store.OperatorAuditEvent) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.OperatorActionReceiptMessage(operatorReceipt(e, scope))), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.store.DecideOperatorClaim(ctx, store.OperatorClaimReviewInput{
		RegistryScope: scope, DeploymentID: id, ClaimActionID: claim.ActionID, GroupID: claim.GroupID, LegalName: q.LegalName,
		Decision: protocol.OperatorClaimReviewApproved, ReviewerID: "review-team", ReviewReference: "case:claim-audit",
		IdempotencyKey: "approve_claim_audit", CandidateReviewID: fmt.Sprintf("opr_%032x", 1), ReviewedAt: stamp, RegistryKeyID: f.registryKeyID,
	}, func(r store.OperatorClaimReview) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.OperatorClaimReviewReceiptMessage(operatorClaimReviewReceipt(r, scope))), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.store.DecideOperatorClaimEligibility(ctx, store.OperatorClaimEligibilityInput{
		RegistryScope: scope, DeploymentID: id, ClaimActionID: claim.ActionID, GroupID: claim.GroupID, LegalName: q.LegalName,
		Decision: protocol.OperatorClaimEligibilitySuspend, ActorID: "review-team", DecisionReference: "case:claim-audit",
		ReasonCode: "review", IdempotencyKey: "suspend_claim_audit", CandidateEligibilityID: fmt.Sprintf("ope_%032x", 1), DecidedAt: stamp, RegistryKeyID: f.registryKeyID,
	}, func(r store.OperatorClaimEligibility) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.OperatorClaimEligibilityReceiptMessage(operatorClaimEligibilityReceipt(r, scope))), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	audit := func() error { return f.store.VerifyOperatorNetwork(ctx, f.publicKey, f.registryKeyID, scope) }
	f.checkProjections(t, []projectionChange{
		{"operator_audit_events", "action_id='other'", "invalid metadata"},
		{"operator_audit_events", "registry_key_id='other'", "invalid metadata"},
		{"operator_audit_events", "previous_audit_hash='other'", "genesis link"},
		{"operator_audit_events", "payload_hash='other'", "payload hash"},
		{"operator_audit_events", "request_hash='other'", "deployment proof"},
		{"operator_audit_events", "audit_hash='other'", "registry proof"},
		{"operator_action_nonces", "DELETE", "nonce boundary"},
		{"operator_network_state_rows", "DELETE", "state boundary"},
		{"operator_claim_reviews", "review_id='other'", "claim-review head has invalid metadata"},
		{"operator_claim_reviews", "reviewed_at='other'", "claim-review head has invalid metadata"},
		{"operator_claim_reviews", "registry_key_id='other'", "claim-review head has invalid metadata"},
		{"operator_claim_reviews", "previous_review_hash='other'", "claim-review genesis link"},
		{"operator_claim_reviews", "reviewer_id='other'", "claim-review registry proof"},
		{"operator_claim_status", "DELETE", "claim-review status boundary"},
		{"operator_claim_status", "review_index=9", "claim-review status boundary"},
		{"operator_claim_status", "review_hash='other'", "claim-review status boundary"},
		{"operator_claim_eligibility_events", "eligibility_id='other'", "claim-eligibility head has invalid metadata"},
		{"operator_claim_eligibility_events", "reason_code='INVALID'", "claim-eligibility head has invalid metadata"},
		{"operator_claim_eligibility_events", "registry_key_id='other'", "claim-eligibility head has invalid metadata"},
		{"operator_claim_eligibility_events", "decided_at='other'", "claim-eligibility head has invalid metadata"},
		{"operator_claim_eligibility_events", "previous_eligibility_hash='other'", "claim-eligibility genesis link"},
		{"operator_claim_eligibility_events", "decision_reference='other'", "claim-eligibility registry proof"},
		{"operator_claim_eligibility_current", "DELETE", "current-state boundary"},
		{"operator_claim_eligibility_current", "eligibility_id='other'", "current-state boundary"},
		{"operator_claim_eligibility_current", "eligibility_index=9", "current-state boundary"},
		{"operator_claim_eligibility_current", "eligibility_hash='other'", "current-state boundary"},
	}, audit)
	f.store.checkAuditTable(t, "operator_claim_verification_submissions", map[string][]string{
		"private payload": {"registered_address='Tampered address'"},
	}, audit)
	f.store.checkAuditTable(t, "operator_audit_events", map[string][]string{
		"audit hash verification failed":       {"audit_hash='" + protocol.ZeroHash + "'"},
		"registry receipt verification failed": {"receipt_signature=zeroblob(64)"},
	}, audit)
	f.store.checkAuditTable(t, "operator_action_nonces", map[string][]string{
		"request proof verification failed": {"deployment_signature=zeroblob(64)"},
	}, audit)
	f.store.checkAuditTable(t, "operator_claim_reviews", map[string][]string{
		"signature verification failed": {"signature=zeroblob(64)"},
	}, audit)
	f.store.checkAuditTable(t, "operator_claim_status", map[string][]string{
		"direct operator claim status": {"legal_name='Tampered legal name'"},
	}, audit)
	f.store.checkAuditTable(t, "operator_network_state_rows", map[string][]string{
		"operator network state row": {"effective_group_id='opg_ffffffffffffffffffffffffffffffff'"},
	}, audit)
}
