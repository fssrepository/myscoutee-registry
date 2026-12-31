package sqlite

import (
	"errors"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func newIdentityLinkFixture(t *testing.T) (*Store, store.GlobalIdentityMutationInput) {
	t.Helper()
	ctx := t.Context()
	s := newLedgerIntegrityStore(t)
	const stamp = "2026-07-28T00:00:04Z"
	key := store.GlobalIdentityVOPRFKey{KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, ActivatedAt: stamp, PublicKey: make([]byte, 33)}
	if err := s.EnsureGlobalIdentityVOPRFKeys(ctx, []store.GlobalIdentityVOPRFKey{key}); err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	link := store.GlobalIdentityMutationInput{
		Action: protocol.GlobalIdentityActionLink, DeploymentID: ledgerIntegrityDeployment, RegistryScope: ledgerIntegrityScope,
		IdempotencyKey: "link", Nonce: "link-nonce", RequestTimestamp: stamp, RequestSignature: sig, AcceptedAt: stamp,
		CandidateEventID: "first", CandidateLinkID: "link-id", CandidateGlobalIdentityID: "identity-id",
		KeyVersion: 1, RequiredActiveKeyVersion: 1, Suite: key.Suite, NetworkIdentityCommitment: protocol.Digest([]byte("link")),
		VerifiedAt: stamp, EffectivePeriod: "2026-06", ConsentVersion: protocol.GlobalIdentityConsentVersion,
		ConsentEvidenceCommitment: protocol.ZeroHash,
	}
	return s, link
}

func TestIdentityLinksAndPresenceRollback(t *testing.T) {
	ctx := t.Context()
	s, link := newIdentityLinkFixture(t)
	stamp, sig := link.RequestTimestamp, link.RequestSignature
	sign := func(store.GlobalIdentityEvent) ([]byte, error) { return sig, nil }
	write := func() (bool, error) {
		_, _, dup, err := s.ApplyGlobalIdentityMutation(ctx, link, sign)
		return dup, err
	}
	checkInsertRollback(t, s, write,
		"global_identities",
		"global_identity_aliases",
		"global_identity_events",
		"global_identity_link_history",
		"global_identity_links",
		"global_identity_dedup_snapshots",
	)
	for _, want := range []bool{false, true} {
		if dup, err := write(); err != nil || dup != want {
			t.Fatal(dup, err)
		}
	}
	conflict := link
	conflict.Action = protocol.GlobalIdentityActionCorrect
	if _, _, _, err := s.ApplyGlobalIdentityMutation(ctx, conflict, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatal(err)
	}
	conflict.IdempotencyKey = "correct"
	conflict.Nonce = "correct-nonce"
	conflict.LinkID = "missing"
	conflict.RequiredActiveKeyVersion = 2
	if _, _, _, err := s.ApplyGlobalIdentityMutation(ctx, conflict, sign); !errors.Is(err, store.ErrGlobalIdentityKeyMismatch) {
		t.Fatal(err)
	}
	conflict.RequiredActiveKeyVersion = 1
	if _, _, _, err := s.ApplyGlobalIdentityMutation(ctx, conflict, sign); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}

	src := ledgerIntegrityBatchInput("presence")
	src.Kind, src.RulesetVersion, src.Period = protocol.QualifiedMAUKind, protocol.QualifiedMAURuleset, link.EffectivePeriod
	src.QualifiedMAUCount, src.Revision = 2, 1
	if _, _, err := s.AcceptInstallationBatch(ctx, src, func(protocol.LedgerEntry, string) ([]byte, error) { return sig, nil }); err != nil {
		t.Fatal(err)
	}
	commitments := []string{link.NetworkIdentityCommitment}
	input := store.GlobalIdentityPresenceInput{
		DeploymentID: link.DeploymentID, RegistryScope: ledgerIntegrityScope, IdempotencyKey: "presence", Nonce: "presence-nonce",
		RequestTimestamp: stamp, AcceptedAt: stamp, RequestSignature: sig, CandidateEventID: "second", CandidateBatchID: "presence-id",
		SubmissionID: "submission", Period: src.Period, Revision: src.Revision, ReportedQMAUCount: src.QualifiedMAUCount,
		KeyVersion: 1, RequiredActiveKeyVersion: 1, Suite: link.Suite, ChunkCount: 1, TotalCommitmentCount: 1, Commitments: commitments,
		CommitmentSetHash: protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(commitments)),
	}
	receipt := func(protocol.GlobalIdentityPresenceBatchResponse) ([]byte, error) { return sig, nil }
	accept := func(in store.GlobalIdentityPresenceInput) (bool, error) {
		_, dup, err := s.AcceptGlobalIdentityPresenceBatch(ctx, in, sign, receipt)
		return dup, err
	}
	for _, tc := range []struct {
		change func(*store.GlobalIdentityPresenceInput)
		want   error
	}{
		{func(p *store.GlobalIdentityPresenceInput) { p.RequiredActiveKeyVersion = 2 }, store.ErrGlobalIdentityKeyMismatch},
		{func(p *store.GlobalIdentityPresenceInput) { p.IdempotencyKey = link.IdempotencyKey }, store.ErrIdempotencyConflict},
		{func(p *store.GlobalIdentityPresenceInput) { p.ReportedQMAUCount++ }, store.ErrGlobalIdentityPresenceConflict},
		{func(p *store.GlobalIdentityPresenceInput) { p.Revision++ }, store.ErrNotFound},
		{func(p *store.GlobalIdentityPresenceInput) { p.SupersedesBatchID = "missing" }, store.ErrGlobalIdentityPresenceConflict},
	} {
		in := input
		tc.change(&in)
		if dup, err := accept(in); dup || !errors.Is(err, tc.want) {
			t.Errorf("want %v, got %v duplicate=%v", tc.want, err, dup)
		}
	}
	rejected := errors.New("signing unavailable")
	if _, _, err := s.AcceptGlobalIdentityPresenceBatch(ctx, input, sign, func(protocol.GlobalIdentityPresenceBatchResponse) ([]byte, error) { return nil, rejected }); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	checkInsertRollback(t, s, func() (bool, error) { return accept(input) },
		"global_identity_presence_submissions",
		"global_identity_presence_chunks",
		"global_identity_presence_chunk_items",
		"global_identity_events",
		"global_identity_presence_batches",
		"global_identity_presence_items",
		"global_identity_presence_completions",
		"global_identity_dedup_snapshots",
	)
	for _, want := range []bool{false, true} {
		if dup, err := accept(input); err != nil || dup != want {
			t.Fatal(dup, err)
		}
	}
	input.PayloadHash = protocol.ZeroHash
	if dup, err := accept(input); dup || !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatal(dup, err)
	}
}

func TestOperatorClaimRollbackAndNonceReuse(t *testing.T) {
	ctx := t.Context()
	s := newLedgerIntegrityStore(t)
	const stamp = "2026-07-28T00:00:04Z"
	sig := make([]byte, 64)
	in := store.OperatorActionInput{
		RegistryScope: ledgerIntegrityScope, DeploymentID: ledgerIntegrityDeployment, Action: protocol.OperatorActionClaim,
		RequestTimestamp: stamp, AcceptedAt: stamp, Nonce: "claim-nonce", IdempotencyKey: "claim",
		DeploymentSignature: sig, LegalName: "Cooperative",
		CandidateActionID: "first", CandidateGroupID: "group", AuthorityAttested: true,
		Website: "https://example.test", VerificationContactEmail: "contact@example.test",
	}
	sign := func(store.OperatorAuditEvent) ([]byte, error) { return sig, nil }
	claim := func() (bool, error) {
		_, dup, err := s.AppendOperatorAction(ctx, in, sign)
		return dup, err
	}
	rejected := errors.New("signing unavailable")
	if _, _, err := s.AppendOperatorAction(ctx, in, func(store.OperatorAuditEvent) ([]byte, error) { return nil, rejected }); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	checkInsertRollback(t, s, claim,
		"operator_audit_events",
		"operator_network_state_rows",
		"operator_claim_verification_submissions",
		"operator_claim_status",
		"operator_claim_eligibility_current",
		"operator_action_nonces",
	)
	for _, want := range []bool{false, true} {
		if dup, err := claim(); err != nil || dup != want {
			t.Fatal(dup, err)
		}
	}
	for _, tc := range []struct {
		change func(*store.OperatorActionInput)
		want   error
	}{
		{func(p *store.OperatorActionInput) { p.DeploymentID = "missing" }, store.ErrNotFound},
		{func(p *store.OperatorActionInput) { p.RequestHash = "other" }, store.ErrReplayConflict},
		{func(p *store.OperatorActionInput) { p.IdempotencyKey = "other" }, store.ErrInconsistentState},
		{func(p *store.OperatorActionInput) { p.PayloadHash = "other" }, store.ErrInconsistentState},
		{func(p *store.OperatorActionInput) { p.Nonce = "other"; p.PayloadHash = "other" }, store.ErrIdempotencyConflict},
	} {
		changed := in
		tc.change(&changed)
		if _, dup, err := s.AppendOperatorAction(ctx, changed, sign); dup || !errors.Is(err, tc.want) {
			t.Errorf("want %v got %v duplicate=%v", tc.want, err, dup)
		}
	}
	in.Nonce = "retry"
	checkInsertRollback(t, s, claim,
		"operator_action_nonces",
	)
	if dup, err := claim(); err != nil || !dup {
		t.Fatal(dup, err)
	}
}
