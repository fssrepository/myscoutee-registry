package sqlite

import (
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestExitReviewTransitionAndReplayAgree(t *testing.T) {
	const (
		pending   = "review-pending"
		eligible  = "verified-eligible"
		disputed  = "disputed"
		rejected  = "rejected"
		withdrawn = "withdrawn"
		date      = "2026-03-01"
	)
	type step struct{ from, action, to string }
	allowed := map[step]bool{
		{pending, "verify", eligible}: true, {disputed, "verify", eligible}: true,
		{pending, "reject", rejected}: true, {disputed, "reject", rejected}: true,
		{eligible, "dispute", disputed}: true, {rejected, "dispute", disputed}: true,
		{pending, "withdraw", withdrawn}: true, {eligible, "withdraw", withdrawn}: true,
		{disputed, "withdraw", withdrawn}: true, {rejected, "withdraw", withdrawn}: true,
	}
	states := []string{pending, eligible, disputed, rejected, withdrawn}
	for _, from := range states {
		for _, action := range []string{"verify", "reject", "dispute", "withdraw", "unknown"} {
			for _, to := range states {
				st := step{from, action, to}
				want := allowed[st]
				if got := validExitReviewTransition(from, action, to); got != want {
					t.Errorf("transition %+v accepted=%v", st, got)
				}
				event := store.ExitReviewEvent{Action: action, ResultingStatus: to, EffectiveDate: date}
				if action != "verify" {
					event.ReasonCode = "review-1"
				}
				if got := validExitReviewVerifierSemantics(event, from, true, date); got != want {
					t.Errorf("replay %+v accepted=%v", st, got)
				}
				if !want {
					continue
				}
				if validExitReviewVerifierSemantics(event, from, false, date) {
					t.Errorf("unfrozen review %+v", st)
				}
				event.ReasonCode = "NOT-VALID"
				if validExitReviewVerifierSemantics(event, from, true, date) {
					t.Errorf("invalid reason for %+v", st)
				}
			}
		}
	}
	freeze := store.ExitReviewEvent{Action: "freeze", ResultingStatus: pending, EffectiveDate: date}
	if !validExitReviewVerifierSemantics(freeze, "", false, date) || validExitReviewVerifierSemantics(freeze, "", true, date) || validExitReviewVerifierSemantics(freeze, eligible, false, date) || validExitReviewVerifierSemantics(freeze, "", false, "2026-02-28") {
		t.Fatal("freeze must establish the initial record once on the selected date")
	}
	wrong := freeze
	wrong.ResultingStatus = eligible
	if validExitReviewVerifierSemantics(wrong, "", false, date) {
		t.Fatal("freeze granted eligibility")
	}
	wrong = freeze
	wrong.ReasonCode = "rejected"
	if validExitReviewVerifierSemantics(wrong, "", false, date) {
		t.Fatal("unexpected freeze reason")
	}
	if validExitReviewVerifierSemantics(store.ExitReviewEvent{Action: "withdraw", ReasonCode: "cancel", ResultingStatus: withdrawn}, "", true, date) {
		t.Fatal("withdrew an absent review")
	}
}

func TestTransferStatusMatrix(t *testing.T) {
	type step struct{ from, action, to string }
	allowed := map[step]bool{
		{"prepared", "approve", "approved"}: true, {"prepared", "reject", "rejected"}: true,
		{"prepared", "cancel", "cancelled"}: true, {"approved", "cancel", "cancelled"}: true,
		{"approved", "complete", "completed"}: true,
	}
	states := []string{"prepared", "approved", "rejected", "cancelled", "completed"}
	for _, from := range states {
		for _, action := range []string{"approve", "reject", "cancel", "complete", "unknown"} {
			for _, to := range states {
				s := step{from, action, to}
				if got := validOwnershipTransferTransition(from, action, to); got != allowed[s] {
					t.Errorf("%+v accepted=%v", s, got)
				}
			}
		}
	}
}

func TestAuditActorAndReasonByAction(t *testing.T) {
	event := store.OwnershipTransferEvent{Action: "approve", ActorID: "A1.x_y:z/a-b", Reference: "Ügy 123", IdempotencyKey: "request-1"}
	for _, tc := range []struct {
		id    string
		valid bool
	}{
		{"9", true}, {"a", true}, {event.ActorID, true}, {strings.Repeat("Z", 120), true},
		{"", false}, {"_starts", false}, {"a b", false}, {"a\nb", false}, {"á", false}, {strings.Repeat("Z", 121), false},
	} {
		row := event
		row.ActorID = tc.id
		if protocol.IsExitPartyID(tc.id) != tc.valid || validOwnershipTransferAuditFields(row) != tc.valid || validExitReviewVerifierActor("auditor", tc.id) != tc.valid || validExitReviewVerifierActor("buyer", tc.id) != tc.valid || validExitReviewVerifierActor("operator", tc.id) {
			t.Errorf("unexpected actor rule for %q", tc.id)
		}
	}
	for _, action := range []string{"prepare", "approve", "complete", "reject", "cancel", "unknown"} {
		for _, reason := range []string{"", "audit-1", "bad reason", "XX"} {
			row := event
			row.Action, row.ReasonCode = action, reason
			want := false
			switch action {
			case "prepare", "approve", "complete":
				want = reason == ""
			case "reject", "cancel":
				want = reason == "audit-1"
			}
			if validOwnershipTransferAuditFields(row) != want {
				t.Errorf("action %q with reason %q", action, reason)
			}
		}
	}
	for _, reference := range []string{"", " padded", "padded ", "a\nb", string([]byte{255}), strings.Repeat("a", 241)} {
		row := event
		row.Reference = reference
		if validOwnershipTransferAuditFields(row) {
			t.Error("accepted invalid reference")
		}
	}
	for _, key := range []string{"short", "not ok 123", "not-good\x7f", strings.Repeat("a", 129)} {
		row := event
		row.IdempotencyKey = key
		if validOwnershipTransferAuditFields(row) {
			t.Error("accepted invalid idempotency key")
		}
	}
}

func TestExitClocksAllowSameInstantButNeverGoBackwards(t *testing.T) {
	const now = "2026-01-01T10:00:00Z"
	for _, clock := range []struct {
		name  string
		check func(string, string) error
		err   error
	}{
		{"review", ensureExitReviewAcceptedAt, store.ErrExitReviewClockBeforeHead},
		{"allocation", ensureExitAllocationAcceptedAt, store.ErrExitAllocationClockBeforeHead},
		{"transfer", ensureOwnershipTransferAcceptedAt, store.ErrOwnershipTransferClockBeforeHead},
	} {
		t.Run(clock.name, func(t *testing.T) {
			for _, values := range [][2]string{{"", now}, {now, now}, {now, "2026-01-01T10:00:00.000000001Z"}} {
				if err := clock.check(values[0], values[1]); err != nil {
					t.Fatal(err)
				}
			}
			for _, values := range [][2]string{{"invalid", now}, {now, "invalid"}, {now, "2026-01-01T09:59:59.999999999Z"}} {
				if err := clock.check(values[0], values[1]); !errors.Is(err, clock.err) {
					t.Fatal(values, err)
				}
			}
		})
	}
}
