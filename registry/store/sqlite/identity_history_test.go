package sqlite

import (
	"errors"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestIdentityHistoryReplaysMergedAliasesAndUnlink(t *testing.T) {
	s, first := newIdentityLinkFixture(t)
	ctx := t.Context()
	apply := func(id string, input store.GlobalIdentityMutationInput, want error) store.GlobalIdentityLink {
		t.Helper()
		input.CandidateEventID, input.IdempotencyKey, input.Nonce = id, id, "nonce-"+id
		link, _, duplicate, err := s.ApplyGlobalIdentityMutation(ctx, input, func(store.GlobalIdentityEvent) ([]byte, error) { return make([]byte, 64), nil })
		if !errors.Is(err, want) || duplicate {
			t.Fatalf("%s: duplicate=%v err=%v", id, duplicate, err)
		}
		return link
	}
	original := apply("first", first, nil)
	second := first
	second.CandidateLinkID, second.CandidateGlobalIdentityID = "second-link", "second-id"
	second.NetworkIdentityCommitment = protocol.Digest([]byte("other"))
	second.AcceptedAt = "2026-07-28T00:00:05Z"
	target := apply("second", second, nil)
	correction := second
	correction.LinkID = original.LinkID
	correction.Action = protocol.GlobalIdentityActionCorrect
	if merged := apply("merge", correction, nil); merged.GlobalIdentityID != target.GlobalIdentityID {
		t.Fatal(merged)
	}
	removal := correction
	removal.Action = protocol.GlobalIdentityActionUnlink
	if removed := apply("remove", removal, nil); removed.Status != protocol.GlobalIdentityLinkUnlinked {
		t.Fatal(removed)
	}
	apply("repeat", removal, store.ErrGlobalIdentityLinkConflict)
	apply("correct-removed", correction, store.ErrGlobalIdentityLinkConflict)
	// Linking the original alias again after the merge must resolve to the target.
	again := first
	again.AcceptedAt = second.AcceptedAt
	again.CandidateLinkID = "relinked"
	if got := apply("relink", again, nil); got.GlobalIdentityID != target.GlobalIdentityID {
		t.Fatal(got)
	}

	replay := func() error { return s.verifyGlobalIdentityDirectRows(ctx) }
	s.checkAuditTable(t, "global_identity_link_history", map[string][]string{
		"scan global identity history": {"key_version=NULL"},
		"invalid creation transition": {
			"link_id='link-id' WHERE event_index=2",
			"status='UNLINKED' WHERE event_index=1",
			"active_from_period='2026-05' WHERE event_index=1",
			"inactive_from_period='2026-07' WHERE event_index=1",
		},
		"multiple creation points":              {"global_identity_id='identity-id' WHERE event_index=2"},
		"conflicts with the replayed alias map": {"global_identity_id='wrong' WHERE event_index=5", "global_identity_id='identity-id' WHERE event_index=3"},
		"invalid correction transition": {
			"link_id='unknown' WHERE event_index=3",
			"status='UNLINKED' WHERE event_index=3",
			"active_from_period='2026-05' WHERE event_index=3",
			"inactive_from_period='2026-07' WHERE event_index=3",
		},
		"invalid unlink transition": {
			"link_id='unknown' WHERE event_index=4",
			"status='ACTIVE' WHERE event_index=4",
			"global_identity_id='other' WHERE event_index=4",
			"key_version=2 WHERE event_index=4",
			"suite='invalid' WHERE event_index=4",
			"network_identity_commitment='wrong' WHERE event_index=4",
			"consent_version='other' WHERE event_index=4",
			"consent_evidence_commitment='other' WHERE event_index=4",
			"verified_at='yesterday' WHERE event_index=4",
			"active_from_period='2026-05' WHERE event_index=4",
			"inactive_from_period='' WHERE event_index=4",
		},
		"events and immutable history differ": {"DELETE WHERE event_index=5"},
	}, replay)
	s.checkAuditTable(t, "global_identity_aliases", map[string][]string{
		"scan global identity direct alias": {"key_version=NULL"},
		"direct alias differs":              {"key_version=3"},
	}, replay)
	s.checkAuditTable(t, "global_identities", map[string][]string{
		"scan opaque global identity":    {"created_at=NULL"},
		"opaque global identity differs": {"global_identity_id='unknown'"},
	}, replay)
}
