package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type leaderboardStore struct {
	auditStore
	dates       []string
	rows        []store.LeaderboardRecord
	deployments []store.LeaderboardDeploymentRecord
}

func (s *leaderboardStore) LeaderboardBoundary(context.Context) (store.LeaderboardBoundary, error) {
	return store.LeaderboardBoundary{
		LedgerHash: protocol.ZeroHash, AuditHash: protocol.ZeroHash, ReviewHash: protocol.ZeroHash,
		EligibilityHash: protocol.ZeroHash, TransferEventHash: protocol.ZeroHash,
	}, s.check("snapshot")
}
func (s *leaderboardStore) LeaderboardTotalsAtOwnershipTransfer(_ context.Context, _, _ string, _, _, _, _, _ int64, date string) (store.LeaderboardTotals, error) {
	s.dates = append(s.dates, date)
	return store.LeaderboardTotals{}, s.check("totals")
}
func (s *leaderboardStore) LeaderboardRows(context.Context, store.LeaderboardQuery) ([]store.LeaderboardRecord, error) {
	return s.rows, s.check("page")
}
func (s *leaderboardStore) LeaderboardDeployments(context.Context, store.LeaderboardDeploymentQuery) ([]store.LeaderboardDeploymentRecord, error) {
	return s.deployments, s.check("page")
}
func leaderboardFixture(t *testing.T) (*Service, *leaderboardStore) {
	t.Helper()
	key, _, err := identity.LoadOrGenerate(filepath.Join(t.TempDir(), "registry.pem"), true)
	if err != nil {
		t.Fatal(err)
	}
	db := &leaderboardStore{}
	db.failure = errors.New("unavailable")
	return New(db, key, Options{RegistryScope: "example:checks", Now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }}), db
}

func TestLeaderboardCursorDatesAndVersions(t *testing.T) {
	r, db := leaderboardFixture(t)
	ctx := t.Context()
	state, existing, err := r.leaderboardState(ctx, "rows", "claimed", "", "", "")
	if err != nil || existing || state.FromPeriod != "2025-07" || state.ThroughPeriod != "2025-12" {
		t.Fatal(state, err)
	}
	state.AfterID = "previous"
	for _, version := range []int{1, 2, 3} {
		state.Version = version
		state.ThroughTransferEventIndex = 42
		payload, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		sig := r.signingKey.Sign(leaderboardCursorMessageForVersion(payload, version))
		encoded := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
		got, resumed, err := r.leaderboardState(ctx, "rows", "claimed", "", "2025-12", encoded)
		if version == 1 {
			if e, ok := IsRequestError(err); !ok || e.Code != "invalid_cursor" {
				t.Fatal(err)
			}
			continue
		}
		if version == 2 {
			state.ThroughTransferEventIndex = 0
		}
		if err != nil || !resumed || got != state {
			t.Fatal(got, err)
		}
		for _, change := range [][4]string{
			{"deployments", "claimed", "", ""},
			{"rows", "founder", "", ""},
			{"rows", "claimed", "group", ""},
			{"rows", "claimed", "", "2025-11"},
		} {
			if _, _, err := r.leaderboardState(ctx, change[0], change[1], change[2], change[3], encoded); err == nil {
				t.Fatal(change)
			}
		}
		if _, err := r.Leaderboard(ctx, "claimed", "", 1, encoded); err != nil {
			t.Fatal(err)
		}
	}
	if len(db.dates) != 2 || db.dates[0] != "2026-01-01" || db.dates[1] != db.dates[0] {
		t.Fatal(db.dates)
	}
}

func TestLeaderboardRejectsIncompleteSnapshots(t *testing.T) {
	r, _ := leaderboardFixture(t)
	state, _, err := r.leaderboardState(t.Context(), "rows", "claimed", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	state.AfterID = "previous"
	for name, change := range map[string]func(*leaderboardCursor){
		"id":                func(c *leaderboardCursor) { c.SnapshotID = "" },
		"start":             func(c *leaderboardCursor) { c.FromPeriod = "2025-00" },
		"end":               func(c *leaderboardCursor) { c.ThroughPeriod = "2025-13" },
		"ledger":            func(c *leaderboardCursor) { c.LedgerHeadHash = "" },
		"audit":             func(c *leaderboardCursor) { c.AuditHeadHash = "" },
		"review":            func(c *leaderboardCursor) { c.ReviewHeadHash = "" },
		"eligibility":       func(c *leaderboardCursor) { c.EligibilityHeadHash = "" },
		"transfer":          func(c *leaderboardCursor) { c.TransferEventHeadHash = "" },
		"ledger index":      func(c *leaderboardCursor) { c.ThroughLedgerIndex = -1 },
		"audit index":       func(c *leaderboardCursor) { c.ThroughAuditIndex = -1 },
		"review index":      func(c *leaderboardCursor) { c.ThroughReviewIndex = -1 },
		"eligibility index": func(c *leaderboardCursor) { c.ThroughEligibilityIndex = -1 },
		"transfer index":    func(c *leaderboardCursor) { c.ThroughTransferEventIndex = -1 },
		"weight":            func(c *leaderboardCursor) { c.AfterWeight = -1 },
		"after":             func(c *leaderboardCursor) { c.AfterID = "" },
		"missing timestamp": func(c *leaderboardCursor) { c.CreatedAt = "" },
		"invalid date":      func(c *leaderboardCursor) { c.CreatedAt = "2026-02-31T00:00:00Z" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := state
			change(&candidate)
			value, err := r.encodeLeaderboardCursor(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.decodeLeaderboardCursor(value); err == nil {
				t.Fatal("accepted incomplete snapshot")
			}
		})
	}
	payload := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, value := range []string{
		"bad", "!..", "!.x", strings.Repeat("x", 4097),
		payload(`{"version":4}`) + ".x",
		payload(`{"version":3,"other":true}`) + ".x",
		payload(`{"version":3}`) + ".!",
		payload(`{"version":3}`) + ".YWJj",
	} {
		if _, err := r.decodeLeaderboardCursor(value); err == nil {
			t.Fatal("accepted malformed cursor")
		}
	}
}

func TestLeaderboardReadFailures(t *testing.T) {
	const group = "opg_00000000000000000000000000000001"
	for _, step := range []string{"boundary", "snapshot", "totals", "page"} {
		for _, deployments := range []bool{false, true} {
			r, db := leaderboardFixture(t)
			db.fail = step
			var err error
			if deployments {
				_, err = r.LeaderboardDeployments(t.Context(), group, "", 1, "")
			} else {
				_, err = r.Leaderboard(t.Context(), "claimed", "", 1, "")
			}
			if step == "boundary" {
				if e, ok := IsRequestError(err); !ok || e.Code != "registry_integrity_unavailable" {
					t.Fatal(step, err)
				}
			} else if !errors.Is(err, db.failure) {
				t.Fatal(step, err)
			}
		}
	}
	r, _ := leaderboardFixture(t)
	for _, limit := range []int{-1, 101} {
		if _, err := r.LeaderboardDeployments(t.Context(), group, "", limit, ""); err == nil {
			t.Fatal(limit)
		}
	}
	for _, month := range []string{"2026-01", "2025-13", "bad"} {
		if _, err := r.LeaderboardDeployments(t.Context(), group, month, 1, ""); err == nil {
			t.Fatal(month)
		}
	}
	if share := founderShare(protocol.FounderContributionUnits * operatorWeightMonths * 10); share.RatString() != "1/10" {
		t.Fatal(share)
	}
	if share := r.leaderboardShare("claimed", protocol.OperatorClaimStateApproved, 0,
		store.LeaderboardTotals{ClaimedWeight: 1},
		protocol.LeaderboardSnapshotDto{FounderShareNumerator: "1", FounderShareDenominator: "10"}); share.Sign() != 0 {
		t.Fatal(share)
	}
}

func TestOperatorContactAndActionErrors(t *testing.T) {
	for _, email := range []string{
		".a@b.test", "a.@b.test", "a b@b.test", "a..b@b.test", "x@-b.test",
		"X@a.test", "a@b@c.test", strings.Repeat("a", 65) + "@b.test",
	} {
		if err := validateOperatorEmail(email); err == nil {
			t.Error(email)
		}
	}
	for _, u := range []string{
		"https://:443/avatar", "https://[]/logo", "https://cdn.test/logo#", "https://cdn.test/#fragment",
		"https:///logo", "https://name@cdn.test/logo", "https://cdn.test/%", "http://cdn.test/logo",
	} {
		if err := validateOperatorAvatarURL(u); err == nil {
			t.Error("accepted", u)
		}
	}
	if err := validateOperatorAvatarURL("https://cdn.test:443/logo%23blue?size=64"); err != nil {
		t.Fatal(err)
	}
	for original, code := range map[error]string{
		store.ErrNotFound:               "operator_reference_not_found",
		store.ErrClientTokenExpired:     "client_token_expired",
		store.ErrDeploymentInactive:     "deployment_inactive",
		store.ErrOperatorActionConflict: "operator_action_conflict",
	} {
		if e, ok := IsRequestError(mapOperatorStoreError(original)); !ok || e.Code != code {
			t.Error(original, e)
		}
	}
}

func TestLeaderboardContinuation(t *testing.T) {
	r, db := leaderboardFixture(t)
	ctx := t.Context()
	state, _, err := r.leaderboardState(ctx, "rows", "founder", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	state.AfterID = "founder"
	cursor, err := r.encodeLeaderboardCursor(state)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := r.Leaderboard(ctx, "founder", "", 1, cursor); err != nil || len(page.Items) != 0 || page.NextCursor != "" {
		t.Fatal(page, err)
	}
	const group = "opg_00000000000000000000000000000001"
	for _, size := range []int{32, 4096} {
		id := strings.Repeat("x", size)
		db.rows = []store.LeaderboardRecord{{RowID: id}, {RowID: "next"}}
		db.deployments = []store.LeaderboardDeploymentRecord{{DeploymentID: id}, {DeploymentID: "next"}}
		rows, e1 := r.Leaderboard(ctx, "claimed", "", 1, "")
		deployments, e2 := r.LeaderboardDeployments(ctx, group, "", 1, "")
		if size == 4096 {
			if e1 == nil || e2 == nil || rows.NextCursor != "" || deployments.NextCursor != "" {
				t.Fatal("issued oversize cursor", e1, e2)
			}
			continue
		}
		if e1 != nil || e2 != nil {
			t.Fatal(e1, e2)
		}
		for _, encoded := range []string{rows.NextCursor, deployments.NextCursor} {
			if got, err := r.decodeLeaderboardCursor(encoded); err != nil || got.AfterID != id {
				t.Fatal(got, err)
			}
		}
	}
}
