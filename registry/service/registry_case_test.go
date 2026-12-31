package service

import (
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

func TestRegistryCaseValidation(t *testing.T) {
	s, audit := auditedRegistry()
	ctx := t.Context()
	id := strings.Repeat("a", 32)
	for kind, subject := range map[string]string{
		protocol.RegistryCaseSubjectDeployment: "dep_" + id,
		protocol.RegistryCaseSubjectClaim:      "opa_" + id,
		protocol.RegistryCaseSubjectGroup:      "opg_" + id,
		protocol.RegistryCaseSubjectQMAU:       "batch_" + id,
		protocol.RegistryCaseSubjectRevenue:    "revbatch_" + id,
		protocol.RegistryCaseSubjectLedger:     "1",
	} {
		if !validRegistryCaseSubjectID(kind, subject) || validRegistryCaseSubjectID(kind, "bad") {
			t.Error(kind, subject)
		}
	}
	for _, bad := range []string{"0", "-1", "01", "+1", "9223372036854775808"} {
		if validRegistryCaseSubjectID(protocol.RegistryCaseSubjectLedger, bad) {
			t.Error(bad)
		}
	}
	flag := RegistryCaseFlag{SubjectType: protocol.RegistryCaseSubjectLedger, SubjectID: " 1 ", Category: " complaint ", Severity: " warning ", Reference: "ref", ActorID: "actor", IdempotencyKey: "case-flag"}
	normalized, err := validateRegistryCaseFlag(flag)
	if err != nil || normalized.SubjectID != "1" || normalized.Category != "complaint" || normalized.Severity != "warning" || normalized.EvidenceHash != protocol.RegistryCaseZeroHash {
		t.Fatal(normalized, err)
	}
	for _, tc := range []struct {
		field  string
		change func(*RegistryCaseFlag)
	}{
		{"", func(*RegistryCaseFlag) {}},
		{"subject_id", func(q *RegistryCaseFlag) { q.SubjectType = "other" }},
		{"category", func(q *RegistryCaseFlag) { q.Category = "INVALID" }},
		{"severity", func(q *RegistryCaseFlag) { q.Severity = "high" }},
		{"reference", func(q *RegistryCaseFlag) { q.Reference = "" }},
		{"actor_id", func(q *RegistryCaseFlag) { q.ActorID = "" }},
		{"evidence_hash", func(q *RegistryCaseFlag) { q.EvidenceHash = "bad" }},
		{"idempotency_key", func(q *RegistryCaseFlag) { q.IdempotencyKey = "short" }},
	} {
		q := flag
		tc.change(&q)
		_, err := s.FlagRegistryCase(ctx, q)
		checkExitError(t, err, audit, tc.field)
		switch tc.field {
		case "subject_id", "category", "severity":
			continue
		}
		_, err = s.ClearRegistryCase(ctx, RegistryCaseClear{CaseID: "case_" + id, Reference: q.Reference, ActorID: q.ActorID, EvidenceHash: q.EvidenceHash, IdempotencyKey: q.IdempotencyKey})
		checkExitError(t, err, audit, tc.field)
	}
	_, err = s.ClearRegistryCase(ctx, RegistryCaseClear{})
	checkExitError(t, err, audit, "case_id")
	for _, tc := range []struct {
		status string
		limit  int
		before int64
		field  string
	}{
		{"", 0, 0, ""}, {" open ", 200, 1, ""}, {"CLEARED", 1, 0, ""}, {"UNKNOWN", 0, 0, "status"}, {"", -1, 0, "limit"}, {"", 201, 0, "limit"}, {"", 1, -1, "before_event_index"},
	} {
		_, err := s.RegistryCases(ctx, tc.status, tc.limit, tc.before)
		checkExitError(t, err, audit, tc.field)
	}
	_, err = s.RegistryCase(ctx, "bad")
	checkExitError(t, err, audit, "case_id")
	_, err = s.RegistryCase(ctx, "case_"+id)
	checkExitError(t, err, audit, "")
}
