package service

import (
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

func TestValidateAndNormalizeAnnouncement(t *testing.T) {
	t.Run("localized general announcement is normalized", func(t *testing.T) {
		draft := validGeneralAnnouncementDraft()
		draft.Localizations = []protocol.AnnouncementLocalization{
			{Locale: "hu", Title: "Karbantartás", Body: "Részletek"},
			{Locale: "en", Title: "Maintenance", Body: "Details"},
		}
		draft.Links = []protocol.AnnouncementLink{
			{Relation: "status", URL: "https://status.example.test/current"},
			{Relation: "details", URL: "https://example.test/details"},
		}
		normalized, err := validateAndNormalizeAnnouncement(draft)
		if err != nil {
			t.Fatalf("validate announcement: %v", err)
		}
		if normalized.Localizations[0].Locale != "en" ||
			normalized.Links[0].Relation != "details" {
			t.Fatalf("announcement collections were not normalized: %+v", normalized)
		}
	})

	t.Run("localization keys are accepted instead of inline text", func(t *testing.T) {
		draft := validGeneralAnnouncementDraft()
		draft.Localizations = nil
		draft.TitleKey = "operator.announcement.title"
		draft.BodyKey = "operator.announcement.body"
		normalized, err := validateAndNormalizeAnnouncement(draft)
		if err != nil {
			t.Fatalf("validate keyed announcement: %v", err)
		}
		if normalized.Localizations == nil {
			t.Fatalf("normalized keyed announcement must use an empty localization list")
		}
	})

	tests := []struct {
		name   string
		mutate func(*protocol.AnnouncementDraft)
	}{
		{"protocol version", func(d *protocol.AnnouncementDraft) { d.ProtocolVersion = "0" }},
		{"no publication id", func(d *protocol.AnnouncementDraft) { d.PublicationID = "" }},
		{"non UTC publication", func(d *protocol.AnnouncementDraft) { d.PublishedAt = "2026-07-28T02:00:00+02:00" }},
		{"malformed expiry", func(d *protocol.AnnouncementDraft) { d.ExpiresAt = "tomorrowZ" }},
		{"expiry at publication", func(d *protocol.AnnouncementDraft) { d.ExpiresAt = d.PublishedAt }},
		{"missing text", func(d *protocol.AnnouncementDraft) { d.Localizations = nil }},
		{"title key alone", func(d *protocol.AnnouncementDraft) { d.Localizations = nil; d.TitleKey = "app.title" }},
		{"body key alone", func(d *protocol.AnnouncementDraft) { d.Localizations = nil; d.BodyKey = "app.body" }},
		{"invalid locale", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Locale = "en-GB" }},
		{"invalid UTF-8", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Title = "\xff" }},
		{"empty title", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Title = "" }},
		{"multiline title", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Title = "one\ntwo" }},
		{"title byte limit", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Title = strings.Repeat("ü", 101) }},
		{"body byte limit", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Body = strings.Repeat("a", 10001) }},
		{"body carriage return", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Body = "line\r" }},
		{"body NUL", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Body = "line\x00" }},
		{"body control", func(d *protocol.AnnouncementDraft) { d.Localizations[0].Body = "a\bb" }},
		{"too many translations", func(d *protocol.AnnouncementDraft) {
			for _, lang := range strings.Fields("hu de fr es pt nl it da ro bg sl sk sv no fi pl") {
				d.Localizations = append(d.Localizations, protocol.AnnouncementLocalization{Locale: lang, Title: lang, Body: "text"})
			}
		}},
		{"too many links", func(d *protocol.AnnouncementDraft) {
			for _, rel := range strings.Fields("one two three four five six seven eight nine") {
				d.Links = append(d.Links, protocol.AnnouncementLink{Relation: rel, URL: "https://example.test/"})
			}
		}},
		{"invalid relation", func(d *protocol.AnnouncementDraft) {
			d.Links = []protocol.AnnouncementLink{{Relation: "Not Valid", URL: "https://example.test/"}}
		}},
		{"repeated link", func(d *protocol.AnnouncementDraft) {
			link := protocol.AnnouncementLink{Relation: "details", URL: "https://example.test/"}
			d.Links = []protocol.AnnouncementLink{link, link}
		}},
		{
			name: "unknown kind",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.Kind = "OTHER"
			},
		},
		{
			name: "unknown severity",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.Severity = "LOUD"
			},
		},
		{
			name: "expired before publication",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.ExpiresAt = "2026-07-27T00:00:00Z"
			},
		},
		{
			name: "keys and inline content conflict",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.TitleKey = "operator.title"
				draft.BodyKey = "operator.body"
			},
		},
		{
			name: "duplicate locale",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.Localizations = append(
					draft.Localizations,
					draft.Localizations[0],
				)
			},
		},
		{
			name: "unsafe HTTP link",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.Links = []protocol.AnnouncementLink{{
					Relation: "details",
					URL:      "http://example.test/details",
				}}
			},
		},
		{
			name: "update manifest on general announcement",
			mutate: func(draft *protocol.AnnouncementDraft) {
				manifest := validUpdateManifest()
				draft.UpdateManifest = &manifest
			},
		},
		{
			name: "missing update manifest",
			mutate: func(draft *protocol.AnnouncementDraft) {
				draft.Kind = protocol.AnnouncementKindUpdate
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			draft := validGeneralAnnouncementDraft()
			test.mutate(&draft)
			if _, err := validateAndNormalizeAnnouncement(draft); err == nil {
				t.Fatalf("invalid announcement unexpectedly passed validation")
			}
		})
	}
}

func TestValidateUpdateManifest(t *testing.T) {
	valid := validGeneralAnnouncementDraft()
	valid.Kind = protocol.AnnouncementKindUpdate
	manifest := validUpdateManifest()
	valid.UpdateManifest = &manifest
	if _, err := validateAndNormalizeAnnouncement(valid); err != nil {
		t.Fatalf("validate complete update manifest: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*protocol.UpdateManifest)
	}{
		{"minimum version", func(m *protocol.UpdateManifest) { m.MinimumCompatibleVersion = "1.0.01" }},
		{"maximum version", func(m *protocol.UpdateManifest) { m.MaximumCompatibleVersion = "bad" }},
		{"channel", func(m *protocol.UpdateManifest) { m.Channel = "Beta" }},
		{"empty package", func(m *protocol.UpdateManifest) { m.ArtifactSizeBytes = 0 }},
		{"package over 16 GiB", func(m *protocol.UpdateManifest) { m.ArtifactSizeBytes = 16<<30 + 1 }},
		{"release notes fragment", func(m *protocol.UpdateManifest) { m.ReleaseNotesURL += "#download" }},
		{"negative downtime", func(m *protocol.UpdateManifest) { m.ExpectedDowntimeSeconds = -1 }},
		{"downtime over a day", func(m *protocol.UpdateManifest) { m.ExpectedDowntimeSeconds = 86401 }},
		{"unknown status", func(m *protocol.UpdateManifest) { m.Status = "NEW" }},
		{"available with a successor", func(m *protocol.UpdateManifest) { m.SupersededByVersion = "2.0.0" }},
		{"available with a revocation", func(m *protocol.UpdateManifest) { m.RevocationReason = "withdrawn" }},
		{"malformed predecessor", func(m *protocol.UpdateManifest) { m.SupersedesVersion = "1.x" }},
		{"self as predecessor", func(m *protocol.UpdateManifest) { m.SupersedesVersion = m.ReleaseVersion }},
		{"revoked with a predecessor", func(m *protocol.UpdateManifest) {
			m.Status = protocol.UpdateStatusRevoked
			m.RevocationReason = "withdrawn"
		}},
		{"revoked with a successor", func(m *protocol.UpdateManifest) {
			m.Status = protocol.UpdateStatusRevoked
			m.SupersedesVersion = ""
			m.SupersededByVersion = "1.3.0"
			m.RevocationReason = "withdrawn"
		}},
		{"superseded with a predecessor", func(m *protocol.UpdateManifest) {
			m.Status = protocol.UpdateStatusSuperseded
			m.SupersededByVersion = "1.3.0"
		}},
		{"superseded with a revocation", func(m *protocol.UpdateManifest) {
			m.Status = protocol.UpdateStatusSuperseded
			m.SupersedesVersion = ""
			m.SupersededByVersion = "1.3.0"
			m.RevocationReason = "withdrawn"
		}},
		{"self as successor", func(m *protocol.UpdateManifest) {
			m.Status = protocol.UpdateStatusSuperseded
			m.SupersedesVersion = ""
			m.SupersededByVersion = m.ReleaseVersion
		}},
		{
			name: "unknown manifest version",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.ManifestVersion = "2"
			},
		},
		{
			name: "non semantic release",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.ReleaseVersion = "v1"
			},
		},
		{
			name: "inverted compatibility range",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.MinimumCompatibleVersion = "2.0.0"
				manifest.MaximumCompatibleVersion = "1.0.0"
			},
		},
		{
			name: "non deb artifact",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.ArtifactURL = "https://github.com/example/releases/download/v1/package.tar"
			},
		},
		{
			name: "http artifact",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.ArtifactURL = "http://github.com/example/releases/download/v1/package.deb"
			},
		},
		{
			name: "invalid artifact digest",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.ArtifactSHA256 = "sha256:ABC"
			},
		},
		{
			name: "invalid package key ID",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.PackageSigningKeyID = "pkgkey_00000000000000000000000000000000"
			},
		},
		{
			name: "invalid package signature",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.PackageSignature = "not-base64"
			},
		},
		{
			name: "mismatched publication time",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.PublishedAt = "2026-07-29T00:00:00Z"
			},
		},
		{
			name: "revoked without reason",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.SupersedesVersion = ""
				manifest.Status = protocol.UpdateStatusRevoked
			},
		},
		{
			name: "superseded without successor",
			mutate: func(manifest *protocol.UpdateManifest) {
				manifest.SupersedesVersion = ""
				manifest.Status = protocol.UpdateStatusSuperseded
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			draft := validGeneralAnnouncementDraft()
			draft.Kind = protocol.AnnouncementKindUpdate
			manifest := validUpdateManifest()
			test.mutate(&manifest)
			draft.UpdateManifest = &manifest
			if _, err := validateAndNormalizeAnnouncement(draft); err == nil {
				t.Fatalf("invalid update manifest unexpectedly passed validation")
			}
		})
	}

	t.Run("revocation is explicit and signed as a new manifest", func(t *testing.T) {
		draft := validGeneralAnnouncementDraft()
		draft.Kind = protocol.AnnouncementKindUpdate
		manifest := validUpdateManifest()
		manifest.Status = protocol.UpdateStatusRevoked
		manifest.SupersedesVersion = ""
		manifest.RevocationReason = "Package withdrawn after a failed health check."
		draft.UpdateManifest = &manifest
		if _, err := validateAndNormalizeAnnouncement(draft); err != nil {
			t.Fatalf("validate revoked manifest: %v", err)
		}
	})

	t.Run("supersession names the replacement", func(t *testing.T) {
		draft := validGeneralAnnouncementDraft()
		draft.Kind = protocol.AnnouncementKindUpdate
		manifest := validUpdateManifest()
		manifest.Status = protocol.UpdateStatusSuperseded
		manifest.SupersedesVersion = ""
		manifest.SupersededByVersion = "1.2.4"
		draft.UpdateManifest = &manifest
		if _, err := validateAndNormalizeAnnouncement(draft); err != nil {
			t.Fatalf("validate superseded manifest: %v", err)
		}
	})
}

func TestSemanticVersionOrdering(t *testing.T) {
	versions := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-alpha.beta",
		"1.0.0-alpha-beta",
		"1.0.0-beta",
		"1.0.0", "1.0.1", "1.1.0", "2.0.0",
	}
	for index := 0; index < len(versions)-1; index++ {
		left, err := parseSemanticVersion("left", versions[index])
		if err != nil {
			t.Fatalf("parse %s: %v", versions[index], err)
		}
		right, err := parseSemanticVersion("right", versions[index+1])
		if err != nil {
			t.Fatalf("parse %s: %v", versions[index+1], err)
		}
		if compareSemanticVersions(left, right) >= 0 || compareSemanticVersions(right, left) <= 0 {
			t.Fatalf("%s should precede %s", versions[index], versions[index+1])
		}
	}
}

func validGeneralAnnouncementDraft() protocol.AnnouncementDraft {
	return protocol.AnnouncementDraft{
		ProtocolVersion: protocol.Version,
		PublicationID:   "publication_general_0001",
		Kind:            protocol.AnnouncementKindGeneral,
		Severity:        protocol.AnnouncementSeverityNotice,
		PublishedAt:     "2026-07-28T00:00:00Z",
		ExpiresAt:       "2026-08-28T00:00:00Z",
		Localizations: []protocol.AnnouncementLocalization{{
			Locale: "en",
			Title:  "Operator announcement",
			Body:   "A registry-signed notice for operators.",
		}},
	}
}

func validUpdateManifest() protocol.UpdateManifest {
	return protocol.UpdateManifest{
		ManifestVersion:          protocol.UpdateManifestVersion,
		ReleaseVersion:           "1.2.3",
		Channel:                  "stable",
		PublishedAt:              "2026-07-28T00:00:00Z",
		MinimumCompatibleVersion: "1.0.0",
		MaximumCompatibleVersion: "1.2.2",
		ArtifactURL: "https://github.com/example/myscoutee/releases/download/v1.2.3/" +
			"myscoutee_1.2.3_amd64.deb",
		ArtifactSizeBytes:       123456,
		ArtifactSHA256:          "sha256:" + strings.Repeat("a", 64),
		PackageSigningKeyID:     "pkey_" + strings.Repeat("b", 32),
		PackageSignature:        protocol.EncodeSignature(make([]byte, 64)),
		ReleaseNotesURL:         "https://github.com/example/myscoutee/releases/tag/v1.2.3",
		BackupRequired:          true,
		ExpectedDowntimeSeconds: 180,
		Status:                  protocol.UpdateStatusAvailable,
		SupersedesVersion:       "1.2.2",
	}
}
func TestAnnouncementLinkContract(t *testing.T) {
	for _, link := range []string{"", "https://example.test/a\nb", "https://example.test/" + strings.Repeat("a", 2048),
		"https:///empty", "https://:8080/a", "https://user@example.test/a", "https:opaque", "/local",
		"https://example.test/page#details", "https://example.test/?q=two#details", "https://example.test/#"} {
		d := validGeneralAnnouncementDraft()
		d.Links = []protocol.AnnouncementLink{{Relation: "details", URL: link}}
		if _, err := validateAndNormalizeAnnouncement(d); err == nil {
			t.Errorf("accepted invalid link %.55q", link)
		}
	}
	d := validGeneralAnnouncementDraft()
	d.Links = []protocol.AnnouncementLink{{Relation: "details", URL: "https://example.test/b"}, {Relation: "details", URL: "https://example.test/a%23part"}}
	d.Localizations[0].Title = strings.Repeat("á", 100)
	d.Localizations[0].Body = strings.Repeat("a\tb\n", 2500)
	normalized, err := validateAndNormalizeAnnouncement(d)
	if err != nil || normalized.Links[0].URL != "https://example.test/a%23part" {
		t.Fatalf("encoded path or link order: %v, %v", normalized.Links, err)
	}
}

func TestUpdateVersionSyntaxAndBuildMetadata(t *testing.T) {
	for _, s := range []string{"1.0.0\n", "1.2.3.4", "1..12", "1.2.x", "1.00.3", "1.2.18446744073709551616",
		"1.0.0+", "1.0.0+one+two", "1.0.0-", "1.0.0-beta.01", "1.0.0-a..b", "1.0.0-ä", "1.0.0+bad_name", "1.2.3+" + strings.Repeat("a", 123)} {
		if _, err := parseSemanticVersion("release_version", s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, version := range []string{"1.2.3", "1.2.3-beta.1"} {
		a, err := parseSemanticVersion("minimum", version+"+build.002")
		if err != nil {
			t.Fatal(err)
		}
		b, err := parseSemanticVersion("maximum", version+"+build.001")
		if err != nil || compareSemanticVersions(a, b) != 0 {
			t.Errorf("build identifiers affected compatibility: %s (%v)", version, err)
		}
	}
}
func TestAnnouncementFeedValidationPrecedesStateCheck(t *testing.T) {
	registry, _ := auditedRegistry()
	const invalid = "invalid_request"
	const unavailable = "registry_integrity_unavailable"
	for _, tc := range []struct {
		name    string
		options AnnouncementFeedOptions
		code    string
	}{
		{"defaults", AnnouncementFeedOptions{}, unavailable},
		{"valid update channel", AnnouncementFeedOptions{Kind: "UPDATE", Channel: "stable", Severity: "INFO", Limit: 100}, unavailable},
		{"negative", AnnouncementFeedOptions{Limit: -1}, invalid},
		{"oversized", AnnouncementFeedOptions{Limit: 101}, invalid},
		{"kind", AnnouncementFeedOptions{Kind: "unknown"}, invalid},
		{"severity", AnnouncementFeedOptions{Severity: "critical"}, invalid},
		{"channel", AnnouncementFeedOptions{Channel: "Beta"}, invalid},
		{"channel on general", AnnouncementFeedOptions{Channel: "stable", Kind: "GENERAL"}, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := registry.AnnouncementFeed(t.Context(), tc.options)
			if result, ok := err.(*RequestError); !ok || result.Code != tc.code {
				t.Fatalf("expected %s, got %v", tc.code, err)
			}
		})
	}
	_, err := registry.PublishAnnouncement(t.Context(), validGeneralAnnouncementDraft())
	if result, ok := err.(*RequestError); !ok || result.Code != unavailable {
		t.Fatalf("publication while audit unavailable: %v", err)
	}
}
