package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type announcementMock struct {
	auditStore
	head      store.AnnouncementHead
	rows      []protocol.AnnouncementEntry
	input     store.AnnouncementInput
	appendErr error
	duplicate bool
	writes    int
}

func (db *announcementMock) AnnouncementHead(context.Context) (store.AnnouncementHead, error) {
	return db.head, db.check("head")
}
func (db *announcementMock) AnnouncementBoundary(_ context.Context, seq int64) (store.AnnouncementHead, error) {
	if seq != db.head.Sequence {
		return store.AnnouncementHead{}, store.ErrNotFound
	}
	return db.head, db.check("snapshot")
}
func (db *announcementMock) Announcements(_ context.Context, q store.AnnouncementQuery) ([]protocol.AnnouncementEntry, error) {
	return db.rows, db.check("list")
}
func (db *announcementMock) AppendAnnouncement(_ context.Context, input store.AnnouncementInput, sign store.AnnouncementSigner) (protocol.AnnouncementEntry, bool, error) {
	db.writes++
	db.input = input
	if db.appendErr != nil {
		return protocol.AnnouncementEntry{}, false, db.appendErr
	}
	entry := protocol.AnnouncementEntry{AnnouncementHash: db.head.AnnouncementHash, RegistryKeyID: input.RegistryKeyID, RegistryScope: input.RegistryScope, PublicationID: input.PublicationID}
	sig, err := sign(entry)
	entry.Signature = protocol.EncodeSignature(sig)
	return entry, db.duplicate, err
}

func announcementService(t *testing.T) (*Service, *announcementMock) {
	t.Helper()
	db := &announcementMock{head: store.AnnouncementHead{Sequence: 5, AnnouncementHash: protocol.Digest([]byte("head"))}}
	db.failure = errors.New("read failed")
	return signedService(t, db), db
}

func assertAnnouncementError(t *testing.T, err error, code string) {
	t.Helper()
	var request *RequestError
	if !errors.As(err, &request) || request.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestAnnouncementPublicationUsesNormalizedDraftAndMapsWriteErrors(t *testing.T) {
	s, db := announcementService(t)
	draft := validGeneralAnnouncementDraft()
	draft.Kind = protocol.AnnouncementKindUpdate
	manifest := validUpdateManifest()
	draft.UpdateManifest = &manifest
	for _, retry := range []bool{false, true} {
		db.duplicate = retry
		result, err := s.PublishAnnouncement(t.Context(), draft)
		if err != nil || result.Duplicate != retry {
			t.Fatalf("retry %v: %+v %v", retry, result, err)
		}
		entry := result.Announcement
		sig, err := protocol.ParseSignature(entry.Signature)
		if err != nil || !protocol.Verify(s.signingKey.PublicKey(), protocol.AnnouncementReceiptMessage(entry), sig) {
			t.Fatal("wrong receipt signature")
		}
		in := db.input
		content := protocol.Digest(protocol.AnnouncementContentMessage("", "", draft.Localizations))
		links := protocol.Digest(protocol.AnnouncementLinksMessage(draft.Links))
		update := protocol.Digest(protocol.UpdateManifestMessage(manifest))
		hash := protocol.Digest(protocol.AnnouncementDraftMessage(draft.PublicationID, draft.Kind, draft.Severity, draft.PublishedAt, draft.ExpiresAt, content, links, update))
		if in.DraftHash != hash || in.UpdateManifestHash != update || in.ContentHash != content || in.LinksHash != links || in.RegistryScope != "example:news" || in.RegistryKeyID != s.signingKey.KeyID() || !announcementIDPattern.MatchString(in.CandidateAnnouncementID) {
			t.Fatalf("wrong append input: %+v", in)
		}
	}
	for cause, code := range map[error]string{store.ErrAnnouncementConflict: "announcement_conflict", store.ErrAnnouncementClockBeforeHead: "registry_clock_before_announcement_head"} {
		db.appendErr = cause
		_, err := s.PublishAnnouncement(t.Context(), draft)
		assertAnnouncementError(t, err, code)
	}
	before := db.writes
	for _, cause := range []error{nil, db.failure} {
		s.newID = func(string) (string, error) { return "malformed", cause }
		if _, err := s.PublishAnnouncement(t.Context(), draft); err == nil {
			t.Fatal("invalid id reached store")
		}
	}
	db.fail = "after"
	_, err := s.PublishAnnouncement(t.Context(), draft)
	assertAnnouncementError(t, err, "registry_integrity_unavailable")
	if db.writes != before {
		t.Fatal("publication after failed precondition")
	}
}

func TestAnnouncementFeedRejectsChangedFiltersAndUnavailableSnapshots(t *testing.T) {
	s, db := announcementService(t)
	ctx := t.Context()
	db.rows = []protocol.AnnouncementEntry{{Sequence: 4}, {Sequence: 3}, {Sequence: 1}}
	opt := AnnouncementFeedOptions{Limit: 2, Kind: "UPDATE", Severity: "INFO", Channel: "stable", IncludeExpired: true}
	first, err := s.AnnouncementFeed(ctx, opt)
	if err != nil || len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatal(first, err)
	}
	opt.Cursor = first.NextCursor
	for _, change := range []func(*AnnouncementFeedOptions){
		func(o *AnnouncementFeedOptions) { o.Kind = "" },
		func(o *AnnouncementFeedOptions) { o.Severity = "WARNING" },
		func(o *AnnouncementFeedOptions) { o.Channel = "beta" },
		func(o *AnnouncementFeedOptions) { o.IncludeExpired = false },
	} {
		modified := opt
		change(&modified)
		_, err := s.AnnouncementFeed(ctx, modified)
		assertAnnouncementError(t, err, "invalid_cursor")
	}
	for _, bad := range []string{"bad", "x.y.z", "!.x", "e30.!", "e30.e30", strings.Repeat("x", 4097)} {
		modified := opt
		modified.Cursor = bad
		_, err := s.AnnouncementFeed(ctx, modified)
		assertAnnouncementError(t, err, "invalid_cursor")
	}
	db.fail = "snapshot"
	_, err = s.AnnouncementFeed(ctx, opt)
	assertAnnouncementError(t, err, "invalid_cursor")
	db.fail = ""
	db.head.AnnouncementHash = protocol.ZeroHash
	_, err = s.AnnouncementFeed(ctx, opt)
	assertAnnouncementError(t, err, "invalid_cursor")
	opt.Cursor = ""
	for _, db.fail = range []string{"head", "list"} {
		if _, err := s.AnnouncementFeed(ctx, opt); !errors.Is(err, db.failure) {
			t.Fatal(err)
		}
	}
	db.revision++
	db.fail = "boundary"
	_, err = s.AnnouncementFeed(ctx, opt)
	assertAnnouncementError(t, err, "registry_integrity_unavailable")
}

func TestAnnouncementPublicationFailures(t *testing.T) {
	s, db := announcementService(t)
	_, err := s.PublishAnnouncement(t.Context(), protocol.AnnouncementDraft{})
	assertAnnouncementError(t, err, "unsupported_protocol")
	db.appendErr = db.failure
	if _, err := s.PublishAnnouncement(t.Context(), validGeneralAnnouncementDraft()); !errors.Is(err, db.failure) {
		t.Fatal(err)
	}
	manifest := validUpdateManifest()
	manifest.PublishedAt = "unknown"
	assertAnnouncementError(t, validateUpdateManifest(manifest, manifest.PublishedAt), "invalid_request")
	if !validSemanticIdentifiers("RC-Z.1", true) || allASCIIDigits("/") {
		t.Fatal("incorrect semantic version classification")
	}
}

func TestAnnouncementInvalidSignedCursors(t *testing.T) {
	s, db := announcementService(t)
	state, _, err := s.announcementState(t.Context(), AnnouncementFeedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	state.AfterSequence = 1
	for name, change := range map[string]func(*announcementCursor){
		"version":   func(c *announcementCursor) { c.Version = 2 },
		"as of":     func(c *announcementCursor) { c.AsOf = "bad" },
		"creation":  func(c *announcementCursor) { c.CreatedAt = "bad" },
		"boundary":  func(c *announcementCursor) { c.ThroughSequence = -1 },
		"zero":      func(c *announcementCursor) { c.AfterSequence = 0 },
		"past head": func(c *announcementCursor) { c.AfterSequence = 6 },
		"hash":      func(c *announcementCursor) { c.AnnouncementHeadHash = "bad" },
		"filter":    func(c *announcementCursor) { c.Kind = "bad" },
		"snapshot":  func(c *announcementCursor) { c.SnapshotID = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			c := state
			change(&c)
			if name != "snapshot" {
				c.SnapshotID = announcementSnapshotID(c)
			}
			encoded, err := s.encodeAnnouncementCursor(c)
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.decodeAnnouncementCursor(encoded)
			assertAnnouncementError(t, err, "invalid_cursor")
		})
	}
	payload, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{[]byte(`{"unexpected":1}`), append(payload, '{', '}')} {
		signature := s.signingKey.Sign(announcementCursorMessage(body))
		encoded := base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(signature)
		_, err = s.decodeAnnouncementCursor(encoded)
		assertAnnouncementError(t, err, "invalid_cursor")
	}
	db.head.AnnouncementHash = strings.Repeat("a", 4096)
	db.rows = []protocol.AnnouncementEntry{{Sequence: 4}, {Sequence: 3}}
	if page, err := s.AnnouncementFeed(t.Context(), AnnouncementFeedOptions{Limit: 1}); err == nil || page.NextCursor != "" {
		t.Fatal("issued oversize cursor")
	}
	if _, err := s.encodeCursor(json.RawMessage("{"), announcementCursorMessage); err == nil {
		t.Fatal("accepted malformed JSON")
	}
}
