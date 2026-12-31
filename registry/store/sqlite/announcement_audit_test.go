package sqlite

import (
	"crypto/ed25519"
	"database/sql/driver"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func announcementDraftInput(id, keyID string) store.AnnouncementInput {
	in := store.AnnouncementInput{
		RegistryScope: registryCaseRegressionScope, RegistryKeyID: keyID,
		PublicationID: "publication_" + id, CandidateAnnouncementID: "ann_" + strings.Repeat(id, 32),
		PublishedAt: "2026-07-28T00:00:02Z", AcceptedAt: "2026-07-28T00:00:03Z", ExpiresAt: "2026-08-01T00:00:00Z",
		TitleKey: "title", BodyKey: "body", Kind: protocol.AnnouncementKindGeneral, Severity: protocol.AnnouncementSeverityNotice,
		Localizations:      []protocol.AnnouncementLocalization{{Locale: "en", Title: "Notice", Body: "News"}},
		Links:              []protocol.AnnouncementLink{{Relation: "info", URL: "https://example.org/news"}},
		UpdateManifestHash: protocol.AnnouncementZeroHash,
	}
	in.ContentHash = protocol.Digest(protocol.AnnouncementContentMessage(in.TitleKey, in.BodyKey, in.Localizations))
	in.LinksHash = protocol.Digest(protocol.AnnouncementLinksMessage(in.Links))
	in.DraftHash = protocol.Digest(protocol.AnnouncementDraftMessage(in.PublicationID, in.Kind, in.Severity, in.PublishedAt, in.ExpiresAt, in.ContentHash, in.LinksHash, in.UpdateManifestHash))
	return in
}

func TestAnnouncementHistoryAndHead(t *testing.T) {
	f := newRegistryCaseRegressionFixture(t)
	s, ctx := f.store, t.Context()
	sign := func(e protocol.AnnouncementEntry) ([]byte, error) {
		return ed25519.Sign(f.privateKey, protocol.AnnouncementReceiptMessage(e)), nil
	}
	first, second := announcementDraftInput("a", f.registryKeyID), announcementDraftInput("b", f.registryKeyID)
	if _, dup, err := s.AppendAnnouncement(ctx, first, sign); err != nil || dup {
		t.Fatal(err, dup)
	}
	f.checkAuditRows(t, s.verifyAnnouncementBoundary, "announcements", map[string][]string{
		"invalid metadata":                  {"sequence=0", "announcement_id='bad'", "protocol_version='bad'", "registry_scope='bad'", "registry_key_id='bad'", "accepted_at='bad'", "published_at='bad'", "expires_at='bad'"},
		"genesis link":                      {"previous_announcement_hash='bad'"},
		"head proof":                        {"content_hash='bad'", "links_hash='bad'", "update_manifest_hash='bad'", "update_channel='bad'", "draft_hash='bad'", "announcement_hash='bad'", "signature=zeroblob(64)"},
		"decode announcement localizations": {"localizations_json='{'", "localizations_json='[] []'", "localizations_json='[] %'", "localizations_json=' []'"},
		"decode announcement links":         {"links_json='[{}'"},
		"decode update manifest":            {"update_manifest_json='{'"},
	})
	failed := errors.New("signing unavailable")
	if _, _, err := s.AppendAnnouncement(ctx, second, func(protocol.AnnouncementEntry) ([]byte, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	earlier := second
	earlier.AcceptedAt = "2026-07-28T00:00:01Z"
	if _, _, err := s.AppendAnnouncement(ctx, earlier, sign); !errors.Is(err, store.ErrAnnouncementClockBeforeHead) {
		t.Fatal(err)
	}
	if e, dup, err := s.AppendAnnouncement(ctx, second, sign); err != nil || dup || e.Sequence != 2 {
		t.Fatal(e.Sequence, dup, err)
	}
	f.checkAuditRows(t, s.verifyAnnouncementBoundary, "announcements", map[string][]string{
		"does not extend its predecessor": {"sequence=0 WHERE sequence=1", "announcement_hash='bad' WHERE sequence=1"},
	})
	f.checkAuditRows(t, s.VerifyAnnouncements, "announcements", map[string][]string{
		"sequence discontinuity":        {"DELETE WHERE sequence=1"},
		"malformed ID":                  {"announcement_id='bad'"},
		"registry metadata":             {"protocol_version='bad'", "registry_scope='bad'", "registry_key_id='bad'"},
		"invalid previous hash":         {"previous_announcement_hash='bad'"},
		"invalid accepted_at":           {"accepted_at='bad'", "accepted_at='2026-07-28T00:00:00+00:00'"},
		"non-monotonic":                 {"accepted_at='2026-07-28T00:00:01Z' WHERE sequence=2"},
		"invalid published_at":          {"published_at='bad'"},
		"invalid expires_at":            {"expires_at='bad'"},
		"nested content hash":           {"title_key='changed'", "links_json='[]'", "update_manifest_hash='bad'", "update_channel='bad'"},
		"publication hash":              {"draft_hash='bad'"},
		"chain hash":                    {"announcement_hash='bad'"},
		"signature verification failed": {"signature=zeroblob(64)"},
		"scan announcement chain":       {"links_json='invalid'"},
	})
}

func TestAnnouncementSQLPublicationAndFeed(t *testing.T) {
	const lookup = "WHERE publication_id = ?"
	const head = "ORDER BY sequence DESC LIMIT 1"
	const boundary = "WHERE sequence = ?"
	const feed = "WHERE sequence <= ?"
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	draft := announcementDraftInput("a", "key")
	manifest := protocol.UpdateManifest{Channel: "stable", ReleaseVersion: "1.6.1", PublishedAt: draft.PublishedAt}
	draft.Kind = protocol.AnnouncementKindUpdate
	draft.UpdateManifest = &manifest
	draft.UpdateManifestHash = protocol.Digest(protocol.UpdateManifestMessage(manifest))
	draft.DraftHash = protocol.Digest(protocol.AnnouncementDraftMessage(draft.PublicationID, draft.Kind, draft.Severity, draft.PublishedAt, draft.ExpiresAt, draft.ContentHash, draft.LinksHash, draft.UpdateManifestHash))
	sign := func(e protocol.AnnouncementEntry) ([]byte, error) { return []byte("receipt"), nil }
	var saved []driver.Value
	insert := writeSQL("INSERT INTO announcements")
	insert.check = func(t *testing.T, args []driver.NamedValue) {
		saved = make([]driver.Value, len(args))
		for i, arg := range args {
			saved[i] = arg.Value
		}
		if saved[14] != "stable" || saved[18] != draft.DraftHash {
			t.Fatal("missing channel or draft hash")
		}
	}
	publish := []sqlStep{begin, readSQL(lookup), readSQL("FROM registry_identity", draft.PublishedAt), readSQL(head, 2, "previous", draft.PublishedAt), insert, commit}
	entry, dup, err := scriptedStore(t, publish...).AppendAnnouncement(t.Context(), draft, sign)
	if err != nil || dup || entry.Sequence != 3 || entry.PreviousAnnouncementHash != "previous" || entry.UpdateManifest == draft.UpdateManifest || *entry.UpdateManifest != manifest {
		t.Fatal(entry, dup, err)
	}
	row := readSQL(lookup, saved...)
	replay := []sqlStep{begin, row, commit}
	got, dup, err := scriptedStore(t, replay...).AppendAnnouncement(t.Context(), draft, nil)
	if err != nil || !dup || !reflect.DeepEqual(got, entry) {
		t.Fatal(got, dup, err)
	}
	for name, steps := range map[string][]sqlStep{"publish": publish, "replay": replay} {
		t.Run(name, func(t *testing.T) {
			checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
				e, dup, err := s.AppendAnnouncement(t.Context(), draft, sign)
				if dup || e.Signature != "" {
					t.Fatal("failed write exposed an announcement")
				}
				return err
			})
		})
	}
	changed := draft
	changed.DraftHash = "changed"
	if _, dup, err := scriptedStore(t, begin, row, rollback).AppendAnnouncement(t.Context(), changed, nil); dup || !errors.Is(err, store.ErrAnnouncementConflict) {
		t.Fatal(dup, err)
	}
	if _, _, err := scriptedStore(t, begin, readSQL(lookup), publish[2], readSQL(head, 2, "previous", "bad"), rollback).AppendAnnouncement(t.Context(), draft, nil); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}

	ctx := t.Context()
	s := scriptedStore(t, readSQL(head), readSQL(head, 3, "hash", operatorAt), readSQL(boundary, 3, "hash", operatorAt), readSQL(boundary), sqlStep{match: boundary, err: sqlFailure})
	zero, err := s.AnnouncementHead(ctx)
	if err != nil || zero.AnnouncementHash != protocol.AnnouncementZeroHash {
		t.Fatal(zero, err)
	}
	if got, err := s.AnnouncementBoundary(ctx, 0); err != nil || got != zero {
		t.Fatal(got, err)
	}
	latest, err := s.AnnouncementHead(ctx)
	if err != nil || latest.Sequence != 3 || latest.AnnouncementHash != "hash" {
		t.Fatal(latest, err)
	}
	if got, err := s.AnnouncementBoundary(ctx, 3); err != nil || got != latest {
		t.Fatal(got, err)
	}
	if _, err := s.AnnouncementBoundary(ctx, 4); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.AnnouncementBoundary(ctx, 3); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	q := store.AnnouncementQuery{ThroughSequence: 5, AsOf: operatorAt, Kind: draft.Kind, Severity: draft.Severity, Channel: "stable", HasAfter: true, AfterSequence: 4, Limit: 1}
	filtered := readSQL("AND kind = ? AND severity = ? AND update_channel = ? AND sequence < ? ORDER BY sequence DESC LIMIT ?", saved...)
	filtered.check = func(t *testing.T, args []driver.NamedValue) {
		want := []driver.Value{int64(5), operatorAt, operatorAt, q.Kind, q.Severity, q.Channel, int64(4), int64(1)}
		if len(args) != len(want) {
			t.Fatal(args)
		}
		for i, arg := range args {
			if arg.Value != want[i] {
				t.Fatal(i, arg)
			}
		}
	}
	list, err := scriptedStore(t, filtered).Announcements(ctx, q)
	if err != nil || !reflect.DeepEqual(list, []protocol.AnnouncementEntry{entry}) {
		t.Fatal(list, err)
	}
	q = store.AnnouncementQuery{ThroughSequence: 5, AsOf: operatorAt, IncludeExpired: true, Limit: 10}
	if list, err := scriptedStore(t, readSQL("julianday(?) ORDER BY sequence DESC LIMIT ?")).Announcements(ctx, q); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	for _, step := range []sqlStep{{match: feed, err: sqlFailure}, {match: feed, rows: filtered.rows, iterationErr: sqlFailure}} {
		if list, err := scriptedStore(t, step).Announcements(ctx, q); !errors.Is(err, sqlFailure) || list != nil {
			t.Fatal(list, err)
		}
	}
	bad := slices.Clone(saved)
	bad[13] = "{}"
	if list, err := scriptedStore(t, readSQL(feed, bad...)).Announcements(ctx, q); !errors.Is(err, store.ErrInconsistentState) || list != nil {
		t.Fatal(list, err)
	}
}

type unencodableAnnouncement struct{}

func (unencodableAnnouncement) MarshalJSON() ([]byte, error) { return nil, sqlFailure }

func TestAnnouncementSignedContentReplay(t *testing.T) {
	ctx := t.Context()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	sign := func(e protocol.AnnouncementEntry) ([]byte, error) {
		return ed25519.Sign(key, protocol.AnnouncementReceiptMessage(e)), nil
	}
	if err := decodeCanonicalJSON("{}", &unencodableAnnouncement{}); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, kind, severity string
		manifest, valid      bool
	}{
		{"update", protocol.AnnouncementKindUpdate, protocol.AnnouncementSeverityNotice, true, true},
		{"general", protocol.AnnouncementKindGeneral, protocol.AnnouncementSeverityNotice, false, true},
		{"unknown kind", "UNKNOWN", protocol.AnnouncementSeverityNotice, false, false},
		{"unknown severity", protocol.AnnouncementKindGeneral, "UNKNOWN", false, false},
		{"missing manifest", protocol.AnnouncementKindUpdate, protocol.AnnouncementSeverityNotice, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := announcementDraftInput("a", "key")
			draft.Localizations = nil
			draft.Links = nil
			draft.Kind, draft.Severity = tc.kind, tc.severity
			draft.ExpiresAt = ""
			draft.ContentHash = protocol.Digest(protocol.AnnouncementContentMessage(draft.TitleKey, draft.BodyKey, nil))
			draft.LinksHash = protocol.Digest(protocol.AnnouncementLinksMessage(nil))
			if tc.manifest {
				draft.UpdateManifest = &protocol.UpdateManifest{Channel: "stable", ReleaseVersion: "1.2.3", PublishedAt: draft.PublishedAt}
				draft.UpdateManifestHash = protocol.Digest(protocol.UpdateManifestMessage(*draft.UpdateManifest))
			}
			draft.DraftHash = protocol.Digest(protocol.AnnouncementDraftMessage(draft.PublicationID, draft.Kind, draft.Severity, draft.PublishedAt, draft.ExpiresAt, draft.ContentHash, draft.LinksHash, draft.UpdateManifestHash))
			var row sqlStep
			s := scriptedStore(t, sqlStep{match: "BEGIN"}, readSQL("WHERE publication_id"), readSQL("FROM registry_identity", draft.PublishedAt), readSQL("ORDER BY sequence DESC LIMIT 1"), captureInsert("announcements", 0, &row), sqlStep{match: "COMMIT"})
			if _, _, err := s.AppendAnnouncement(ctx, draft, sign); err != nil {
				t.Fatal(err)
			}
			verify := func(step sqlStep) error {
				return scriptedStore(t, step).VerifyAnnouncements(ctx, pub, "key", draft.RegistryScope)
			}
			boundary := func(step sqlStep) error {
				return scriptedStore(t, step).verifyAnnouncementBoundary(ctx, pub, "key", draft.RegistryScope)
			}
			for _, check := range []func(sqlStep) error{verify, boundary} {
				err := check(row)
				if tc.valid && err != nil || !tc.valid && !errors.Is(err, store.ErrInconsistentState) {
					t.Fatal(err)
				}
			}
			if err := boundary(row.withColumn(0, 2)); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "genesis") {
				t.Fatal(err)
			}
			row.iterationErr = sqlFailure
			if err := verify(row); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
}
