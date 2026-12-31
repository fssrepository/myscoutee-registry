package sqlite

import (
	"database/sql/driver"
	"errors"
	"slices"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	identityEvents     = "FROM global_identity_events"
	identityHead       = "ORDER BY event_index DESC"
	identityRequest    = "SELECT EXISTS"
	identityKey        = "FROM global_identity_voprf_keys"
	identityAlias      = "FROM global_identity_aliases"
	identityLink       = "FROM global_identity_links"
	snapshotTotals     = "FROM current_batches"
	snapshotIdentities = "SELECT DISTINCT a.global_identity_id"
	snapshotRevision   = "FROM global_identity_dedup_snapshots"
)

func identityEventRow(match, action, subject, at string) sqlStep {
	return readSQL(match, 1, "event", action, "actor", "2026-07", "aggregate", 3, 2, at,
		protocol.ZeroHash, "hash", "scope", "kid", []byte("signed"), "key", "nonce", issuedAt, "request",
		"payload", []byte("proof"), "private", subject)
}

func activeLinkRow(match, actor, status, period string) sqlStep {
	return readSQL(match, "link", actor, "source", status, 1, "suite", "original", "v1", "consent", issuedAt, period, "", 1, "hash")
}

func signIdentityEvent(store.GlobalIdentityEvent) ([]byte, error) { return []byte("signed"), nil }

func TestIdentitySQLMutation(t *testing.T) {
	const (
		link    = protocol.GlobalIdentityActionLink
		unlink  = protocol.GlobalIdentityActionUnlink
		correct = protocol.GlobalIdentityActionCorrect
	)
	in := store.GlobalIdentityMutationInput{
		DeploymentID: "actor", CandidateGlobalIdentityID: "new",
		CandidateEventID: "next", CandidateLinkID: "link", LinkID: "link",
		AcceptedAt: operatorAt, EffectivePeriod: "2026-07",
		NetworkIdentityCommitment: "updated", RequiredActiveKeyVersion: 2,
		KeyVersion: 2, Suite: "suite", PayloadHash: "payload",
		RequestHash: "request", Nonce: "nonce", IdempotencyKey: "key",
	}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	head := identityEventRow(identityHead, link, "link", issuedAt)
	prefix := []sqlStep{begin, readSQL(identityEvents), readSQL(identityRequest, false, nil),
		readSQL(networkSQL), readSQL(identityLookup, issuedAt), head}
	current := activeLinkRow(identityLink, "actor", protocol.GlobalIdentityLinkActive, "2026-06")
	key := readSQL(identityKey, "suite", []byte("public"))
	source := readSQL(identityAlias, "source")
	createAlias := writeSQL("INSERT INTO global_identity_aliases")
	update := writeSQL("UPDATE global_identity_links")
	insert := writeSQL("INSERT INTO global_identity_links")
	snapshot := []sqlStep{readSQL(snapshotTotals, "actor", 3, 2, 1), readSQL(snapshotIdentities, "source"), readSQL(snapshotRevision, 2)}
	for _, tc := range []struct {
		name, action, wantID string
		prepare              []sqlStep
		persist              sqlStep
	}{
		{"create", link, "new", []sqlStep{key, readSQL(identityAlias), writeSQL("INSERT INTO global_identities"), createAlias}, insert},
		{"reuse", link, "source", []sqlStep{key, source}, insert},
		{"unlink", unlink, "source", []sqlStep{current}, update},
		{"rotate", correct, "source", []sqlStep{current, key, source, readSQL(identityAlias), createAlias}, update},
		{"merge", correct, "target", []sqlStep{current, key, source, readSQL(identityAlias, "target"),
			writeSQL("UPDATE global_identity_aliases")}, update},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := in
			input.Action = tc.action
			steps := slices.Concat(prefix, tc.prepare, snapshot, []sqlStep{
				writeSQL("INSERT INTO global_identity_events"), tc.persist,
				writeSQL("INSERT INTO global_identity_link_history"),
				writeSQL("INSERT INTO global_identity_dedup_snapshots"), commit,
			})
			got, event, dup, err := scriptedStore(t, steps...).ApplyGlobalIdentityMutation(t.Context(), input, signIdentityEvent)
			if err != nil || dup || got.GlobalIdentityID != tc.wantID || got.LinkID != "link" ||
				got.LatestEventIndex != 2 || got.LatestEventHash != event.EventHash || event.PreviousEventHash != "hash" ||
				event.Action != tc.action || event.SubjectID != "link" || event.ReportedCount != 3 ||
				event.DeduplicatedCount != 2 || string(event.ReceiptSignature) != "signed" {
				t.Fatal(got, event, dup, err)
			}
			if tc.action == unlink {
				if got.Status != protocol.GlobalIdentityLinkUnlinked || got.InactiveFromPeriod != input.EffectivePeriod {
					t.Fatal(got)
				}
			} else if got.Status != protocol.GlobalIdentityLinkActive || got.NetworkIdentityCommitment != "updated" || got.KeyVersion != 2 {
				t.Fatal(got)
			}
			checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
				l, e, dup, err := s.ApplyGlobalIdentityMutation(t.Context(), input, signIdentityEvent)
				if dup || l.LinkID != "" || e.EventID != "" {
					t.Fatal("failed transaction returned saved identity")
				}
				return err
			})
		})
	}
	in.Action = link
	prior := identityEventRow(identityEvents, link, "link", issuedAt)
	const history = "FROM global_identity_link_history"
	replay := []sqlStep{begin, prior, activeLinkRow(history, "actor", protocol.GlobalIdentityLinkActive, "2026-07"), commit}
	t.Run("replay", func(t *testing.T) {
		got, event, dup, err := scriptedStore(t, replay...).ApplyGlobalIdentityMutation(t.Context(), in, nil)
		if err != nil || !dup || got.GlobalIdentityID != "source" || event.EventID != "event" || event.EventHash != got.LatestEventHash {
			t.Fatal(got, event, dup, err)
		}
		checkTransactionFailures(t, replay, func(t *testing.T, s *Store) error {
			_, _, _, err := s.ApplyGlobalIdentityMutation(t.Context(), in, nil)
			return err
		})
	})
	refuse := func(t *testing.T, input store.GlobalIdentityMutationInput, steps []sqlStep, want error) {
		t.Helper()
		sign := func(store.GlobalIdentityEvent) ([]byte, error) { return nil, sqlFailure }
		l, e, dup, err := scriptedStore(t, append(slices.Clone(steps), rollback)...).ApplyGlobalIdentityMutation(t.Context(), input, sign)
		if !errors.Is(err, want) || dup || l.LinkID != "" || e.EventID != "" {
			t.Fatal(l, e, dup, err)
		}
	}
	for _, tc := range []struct {
		name string
		n    int
		last sqlStep
		want error
	}{
		{"changed payload", 1, prior, store.ErrIdempotencyConflict},
		{"different action", 1, identityEventRow(identityEvents, correct, "link", issuedAt), store.ErrIdempotencyConflict},
		{"missing history", 2, readSQL(history), store.ErrNotFound},
		{"used by chunk", 2, readSQL(identityRequest, true, nil), store.ErrIdempotencyConflict},
		{"nonce reused", 2, readSQL(identityRequest, false, "another"), store.ErrReplayConflict},
		{"orphan request", 2, readSQL(identityRequest, false, "request"), store.ErrInconsistentState},
		{"inactive", 3, operatorStateRead("actor", "", "", 1, false), store.ErrDeploymentInactive},
		{"expired", 4, readSQL(identityLookup, expiresAt), store.ErrAcceptedAtBeforeIdentity},
		{"future head", 5, identityEventRow(identityHead, link, "link", expiresAt), store.ErrAcceptedAtBeforeHead},
		{"invalid head", 5, identityEventRow(identityHead, link, "link", "invalid"), store.ErrAcceptedAtBeforeHead},
		{"no key", 6, readSQL(identityKey), store.ErrNotFound},
		{"suite mismatch", 6, readSQL(identityKey, "old", []byte("old")), store.ErrGlobalIdentityKeyMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := in
			steps := append(slices.Clone(prefix[:tc.n]), tc.last)
			if tc.name == "changed payload" {
				input.PayloadHash = "other"
			}
			if tc.name == "missing history" {
				steps[1] = prior
			}
			refuse(t, input, steps, tc.want)
		})
	}
	for _, action := range []string{correct, unlink} {
		t.Run(action, func(t *testing.T) {
			input := in
			input.Action = action
			for _, row := range []sqlStep{
				activeLinkRow(identityLink, "foreign", protocol.GlobalIdentityLinkActive, "2026-07"),
				activeLinkRow(identityLink, "actor", protocol.GlobalIdentityLinkUnlinked, "2026-07"),
				activeLinkRow(identityLink, "actor", protocol.GlobalIdentityLinkActive, "2026-08"),
			} {
				refuse(t, input, append(slices.Clone(prefix), row), store.ErrGlobalIdentityLinkConflict)
			}
			refuse(t, input, append(slices.Clone(prefix), readSQL(identityLink)), store.ErrNotFound)
		})
	}
	for _, version := range []int64{0, 3} {
		input := in
		input.RequiredActiveKeyVersion = version
		refuse(t, input, prefix[:4], store.ErrGlobalIdentityKeyMismatch)
	}
	in.Action = "unknown"
	refuse(t, in, prefix, store.ErrGlobalIdentityLinkConflict)
	in.Action = unlink
	beforeSign := slices.Concat(prefix, []sqlStep{current}, snapshot)
	refuse(t, in, beforeSign, sqlFailure)
	for _, result := range []driver.Result{driver.RowsAffected(0), driver.ResultNoRows} {
		update.result = result
		steps := append(slices.Clone(beforeSign), writeSQL("INSERT INTO global_identity_events"), update, rollback)
		if _, _, _, err := scriptedStore(t, steps...).ApplyGlobalIdentityMutation(t.Context(), in, signIdentityEvent); !errors.Is(err, store.ErrGlobalIdentityLinkConflict) {
			t.Fatal(err)
		}
	}
}
