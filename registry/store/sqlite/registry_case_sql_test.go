package sqlite

import (
	"crypto/ed25519"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	caseEvents  = "FROM registry_case_events"
	caseState   = "FROM registry_cases"
	caseSubject = "FROM deployments"
)

func caseEventRow(match, action, at string) sqlStep {
	return readSQL(match, 1, "event", "case", action, protocol.RegistryCaseSubjectDeployment, "actor", "category", "severity",
		"evidence", "reference", "buyer", "key", "payload", at, protocol.RegistryCaseZeroHash, "hash", "scope", "kid", []byte("signed"))
}

func caseStateRow(status string) sqlStep {
	row := readSQL(caseState, "case", status, protocol.RegistryCaseSubjectDeployment, "actor", "category", "severity",
		"evidence", "reference", "buyer", issuedAt, 1, "hash", "", "", "", "", 0, "", 1, "hash")
	if status == protocol.RegistryCaseStatusCleared {
		copy(row.rows[0][12:], []driver.Value{"evidence2", "ref2", "seller", operatorAt, 2, "next", 2, "next"})
	}
	return row
}

func TestRegistryCaseSQLTransactions(t *testing.T) {
	const flag = protocol.RegistryCaseActionFlag
	const clearAction = protocol.RegistryCaseActionClear
	input := store.RegistryCaseEventInput{CaseID: "case", CandidateEventID: "next", Action: flag, SubjectType: protocol.RegistryCaseSubjectDeployment,
		SubjectID: "actor", Category: "category", Severity: "severity", EvidenceHash: "evidence2", Reference: "ref2", ActorID: "seller",
		IdempotencyKey: "key", PayloadHash: "payload", AcceptedAt: operatorAt, RegistryScope: "scope", RegistryKeyID: "kid"}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	base := []sqlStep{begin, readSQL(caseEvents), readSQL(identityLookup, issuedAt)}
	head := caseEventRow("ORDER BY event_index DESC", flag, issuedAt)
	open, closed := caseStateRow(protocol.RegistryCaseStatusOpen), caseStateRow(protocol.RegistryCaseStatusCleared)
	check := slices.Concat(base, []sqlStep{head, open})
	create := slices.Concat(base, []sqlStep{readSQL(head.match), readSQL(caseState), readSQL(caseSubject, 1)})
	insert := writeSQL("INSERT INTO registry_case_events")
	update := writeSQL("UPDATE registry_cases")
	previous := caseEventRow(caseEvents, flag, issuedAt)
	sign := func(store.RegistryCaseEvent) ([]byte, error) { return []byte("signed"), nil }
	for _, tc := range []struct {
		name, action, status string
		dup                  bool
		steps                []sqlStep
	}{
		{"flag", flag, protocol.RegistryCaseStatusOpen, false, slices.Concat(create, []sqlStep{insert, writeSQL("INSERT INTO registry_cases"), commit})},
		{"clear", clearAction, protocol.RegistryCaseStatusCleared, false, slices.Concat(check, []sqlStep{insert, update, closed, commit})},
		{"retry after clear", flag, protocol.RegistryCaseStatusCleared, true, []sqlStep{begin, previous, closed, commit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := input
			in.Action = tc.action
			event, current, dup, err := scriptedStore(t, tc.steps...).AppendRegistryCaseEvent(t.Context(), in, sign)
			if err != nil || dup != tc.dup || current.Status != tc.status || event.CaseID != current.CaseID || event.Action != in.Action ||
				string(event.Signature) != "signed" {
				t.Fatal(event, current, dup, err)
			}
			if tc.dup && (event.EventHash != "hash" || current.LatestEventIndex != 2) {
				t.Fatal("did not return original receipt with latest state")
			}
			if tc.action == clearAction && (event.PreviousEventHash != "hash" || event.EventIndex != 2) {
				t.Fatal(event)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
				event, item, dup, err := s.AppendRegistryCaseEvent(t.Context(), in, sign)
				if dup || item.CaseID != "" || event.EventID != "" {
					t.Fatal("failed transaction returned a case")
				}
				return err
			})
		})
	}
	refuse := func(in store.RegistryCaseEventInput, steps []sqlStep, want error) {
		t.Helper()
		signer := sign
		if want == sqlFailure {
			signer = func(store.RegistryCaseEvent) ([]byte, error) { return nil, sqlFailure }
		}
		s := scriptedStore(t, append(slices.Clone(steps), rollback)...)
		if _, _, _, err := s.AppendRegistryCaseEvent(t.Context(), in, signer); !errors.Is(err, want) {
			t.Fatal(want, err)
		}
	}
	refuse(input, create, sqlFailure)
	refuse(input, check, store.ErrIdempotencyConflict)
	refuse(input, append(slices.Clone(create[:5]), readSQL(caseSubject, 0)), store.ErrNotFound)
	refuse(input, []sqlStep{begin, previous, readSQL(caseState)}, store.ErrNotFound)
	for _, at := range []string{"bad", expiresAt} {
		refuse(input, append(slices.Clone(base), caseEventRow(head.match, flag, at)), store.ErrRegistryCaseClockBeforeHead)
	}
	in := input
	in.Action = "unsupported"
	refuse(in, check[:4], store.ErrInconsistentState)
	in = input
	in.PayloadHash = "other"
	refuse(in, []sqlStep{begin, previous}, store.ErrIdempotencyConflict)
	in = input
	in.Action = clearAction
	refuse(in, []sqlStep{begin, previous}, store.ErrIdempotencyConflict)
	refuse(in, append(slices.Clone(check[:4]), closed), store.ErrRegistryCaseAlreadyCleared)
	for _, result := range []driver.Result{driver.ResultNoRows, driver.RowsAffected(0)} {
		update.result = result
		refuse(in, append(slices.Clone(check), insert, update), store.ErrRegistryCaseAlreadyCleared)
	}
	for index := 2; index <= 5; index++ {
		changed := caseStateRow(protocol.RegistryCaseStatusOpen)
		changed.rows[0][index] = "other"
		refuse(in, append(slices.Clone(check[:4]), changed), store.ErrInconsistentState)
	}
	in.CaseID = "other"
	refuse(in, []sqlStep{begin, caseEventRow(caseEvents, clearAction, operatorAt)}, store.ErrIdempotencyConflict)
}

func TestRegistryCaseSQLSubjectsAndPages(t *testing.T) {
	for subject, table := range map[string]string{
		protocol.RegistryCaseSubjectDeployment: caseSubject, protocol.RegistryCaseSubjectGroup: networkSQL,
		protocol.RegistryCaseSubjectClaim: "FROM operator_audit_events", protocol.RegistryCaseSubjectQMAU: "FROM mau_batches",
		protocol.RegistryCaseSubjectRevenue: "FROM revenue_batches", protocol.RegistryCaseSubjectLedger: "FROM ledger_entries",
	} {
		t.Run(subject, func(t *testing.T) {
			step := readSQL(table, 1)
			step.check = func(t *testing.T, args []driver.NamedValue) {
				n := 1
				if subject == protocol.RegistryCaseSubjectGroup {
					n = 2
				}
				if len(args) != n {
					t.Fatal(args)
				}
				for _, arg := range args {
					if arg.Value != "123" {
						t.Fatal(args)
					}
				}
			}
			ok, err := registryCaseSubjectExists(t.Context(), scriptedTx(t, step), subject, "123")
			if err != nil || !ok {
				t.Fatal(err)
			}
		})
	}
	if _, err := registryCaseSubjectExists(t.Context(), scriptedTx(t), "other", "id"); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	q := store.RegistryCaseQuery{Status: protocol.RegistryCaseStatusOpen, BeforeEventIndex: 4, Limit: 1}
	first := caseStateRow(q.Status)
	first.rows[0][10] = 3
	second := caseStateRow(q.Status)
	second.rows[0][0] = "other"
	first.rows = append(first.rows, second.rows...)
	first.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != 3 || args[0].Value != q.Status || args[1].Value != int64(4) || args[2].Value != int64(2) {
			t.Fatal(args)
		}
	}
	page, err := scriptedStore(t, first).RegistryCases(t.Context(), q)
	if err != nil || len(page.Items) != 1 || page.NextEventIndex != 3 || page.Items[0].CaseID != "case" {
		t.Fatal(page, err)
	}
	for _, fault := range []sqlStep{{match: caseState, err: sqlFailure}, readSQL(caseState, nil), {match: caseState, rows: first.rows, iterationErr: sqlFailure}} {
		page, err := scriptedStore(t, fault).RegistryCases(t.Context(), q)
		if err == nil || len(page.Items) > 0 {
			t.Fatal(page, err)
		}
	}
}

func TestRegistryCaseSQLAudit(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	verify := func(t *testing.T, s *Store) error { return s.VerifyRegistryCases(t.Context(), public, "kid", "scope") }
	suffix := strings.Repeat("a", 32)
	flag := store.RegistryCaseEvent{EventID: "cse_" + suffix, CaseID: "case_" + suffix, EventIndex: 1,
		Action: protocol.RegistryCaseActionFlag, SubjectType: protocol.RegistryCaseSubjectDeployment, SubjectID: "dep_" + suffix,
		Category: "data-1", Severity: protocol.RegistryCaseSeverityWarning, EvidenceHash: protocol.ZeroHash, Reference: "evidence", ActorID: "manager",
		IdempotencyKey: "request-1", AcceptedAt: operatorAt, PreviousEventHash: protocol.RegistryCaseZeroHash, RegistryKeyID: "kid", RegistryScope: "scope"}
	signed := func(e store.RegistryCaseEvent) []driver.Value {
		e.PayloadHash = protocol.Digest(protocol.RegistryCasePayloadMessage(e.Action, e.CaseID, e.SubjectType, e.SubjectID, e.Category,
			e.Severity, e.EvidenceHash, e.Reference, e.ActorID))
		e.EventHash = protocol.Digest(protocol.RegistryCaseEventHashMessage(registryCaseProtocolEvent(e)))
		e.Signature = ed25519.Sign(key, protocol.RegistryCaseEventReceiptMessage(registryCaseProtocolEvent(e)))
		return []driver.Value{e.EventIndex, e.EventID, e.CaseID, e.Action, e.SubjectType, e.SubjectID, e.Category, e.Severity,
			e.EvidenceHash, e.Reference, e.ActorID, e.IdempotencyKey, e.PayloadHash, e.AcceptedAt, e.PreviousEventHash, e.EventHash, e.RegistryScope, e.RegistryKeyID, e.Signature}
	}
	first := signed(flag)
	clearEvent := flag
	clearEvent.Action = protocol.RegistryCaseActionClear
	clearEvent.EventIndex = 2
	clearEvent.EventID = "cse_" + strings.Repeat("b", 32)
	clearEvent.IdempotencyKey = "request-2"
	clearEvent.PreviousEventHash = first[15].(string)
	clearEvent.AcceptedAt = expiresAt
	second := signed(clearEvent)
	identity := readSQL(identityLookup, issuedAt)
	chain := sqlStep{match: caseEvents, rows: [][]driver.Value{first, second}}
	subject := readSQL(caseSubject, 1)
	projection := readSQL(caseState, flag.CaseID, protocol.RegistryCaseStatusCleared, flag.SubjectType, flag.SubjectID, flag.Category,
		flag.Severity, flag.EvidenceHash, flag.Reference, flag.ActorID, operatorAt, 1, first[15], flag.EvidenceHash, flag.Reference, flag.ActorID, expiresAt,
		2, second[15], 2, second[15])
	checkAuditQueries(t, []sqlStep{identity, chain, subject, projection}, verify)
	if err := scriptedStore(t).VerifyRegistryCases(t.Context(), nil, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	reject := func(reason string, steps ...sqlStep) {
		t.Helper()
		err := verify(t, scriptedStore(t, steps...))
		if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected %q got %v", reason, err)
		}
	}
	for _, stamp := range []string{"bad", "2026-07-28T13:00:00+00:00"} {
		reject("identity timestamp", readSQL(identityLookup, stamp))
	}
	for col, value := range map[int]driver.Value{0: 2, 1: "other", 2: "other", 3: "different", 4: "unknown", 5: "invalid", 6: "!", 7: "info",
		8: "invalid", 9: " ", 10: "", 11: "key", 12: "invalid", 13: "bad", 14: "different", 15: "different", 16: "different", 17: "different", 18: []byte("bad")} {
		row := slices.Clone(first)
		row[col] = value
		want := "immutable fields"
		switch col {
		case 3, 7:
			want = "payload hash"
		case 13:
			want = "timestamps"
		case 15, 18:
			want = "hash or signature"
		}
		reject(want, identity, readSQL(caseEvents, row...))
	}
	for name, change := range map[string]func(*store.RegistryCaseEvent){
		"first clear":      func(e *store.RegistryCaseEvent) { e.Action = protocol.RegistryCaseActionClear },
		"invalid severity": func(e *store.RegistryCaseEvent) { e.Severity = "unknown" },
		"invalid action":   func(e *store.RegistryCaseEvent) { e.Action = "unknown" },
	} {
		e := flag
		change(&e)
		reason := "invalid semantics"
		if name == "invalid action" {
			reason = "action is invalid"
		}
		reject(reason, identity, readSQL(caseEvents, signed(e)...))
	}
	for _, change := range []func(*store.RegistryCaseEvent){
		func(e *store.RegistryCaseEvent) { e.Action = protocol.RegistryCaseActionFlag },
		func(e *store.RegistryCaseEvent) {
			e.SubjectType = protocol.RegistryCaseSubjectGroup
			e.SubjectID = "opg_" + suffix
		},
		func(e *store.RegistryCaseEvent) { e.SubjectID = "dep_" + strings.Repeat("b", 32) },
		func(e *store.RegistryCaseEvent) { e.Category = "other" },
		func(e *store.RegistryCaseEvent) { e.Severity = protocol.RegistryCaseSeverityCritical },
	} {
		e := clearEvent
		change(&e)
		reject("invalid semantics", identity, sqlStep{match: caseEvents, rows: [][]driver.Value{first, signed(e)}})
	}
	repeated := clearEvent
	repeated.EventIndex, repeated.EventID, repeated.IdempotencyKey, repeated.PreviousEventHash = 3, "cse_"+strings.Repeat("c", 32), "request-3", second[15].(string)
	reject("invalid semantics", identity, sqlStep{match: caseEvents, rows: [][]driver.Value{first, second, signed(repeated)}})
	reject("timestamps", identity, chain.withColumn(13, "2026-07-28T13:03:00+00:00"))
	earlier := clearEvent
	earlier.AcceptedAt = issuedAt
	reject("timestamps", identity, sqlStep{match: caseEvents, rows: [][]driver.Value{first, signed(earlier)}})
	reject("timestamps", readSQL(identityLookup, expiresAt), chain)
	reject("missing subject", identity, chain, readSQL(caseSubject, 0))
	reject("incomplete", identity, chain, subject, readSQL(caseState))
	reject("differs", identity, chain, subject, sqlStep{match: caseState, rows: [][]driver.Value{projection.rows[0], projection.rows[0]}})
	changed := slices.Clone(projection.rows[0])
	changed[19] = "different"
	reject("differs", identity, chain, subject, readSQL(caseState, changed...))
}

func TestRegistryCaseAuditInputs(t *testing.T) {
	for subject, prefix := range map[string]string{
		protocol.RegistryCaseSubjectDeployment: "dep_", protocol.RegistryCaseSubjectClaim: "opa_",
		protocol.RegistryCaseSubjectGroup: "opg_", protocol.RegistryCaseSubjectQMAU: "batch_", protocol.RegistryCaseSubjectRevenue: "revbatch_",
	} {
		if !validRegistryCaseSubjectID(subject, prefix+strings.Repeat("d", 32)) || validRegistryCaseSubjectID(subject, prefix+"bad") {
			t.Fatal(subject)
		}
	}
	for _, id := range []string{"0", "-1", "1.5", "001", "abc", "+1", "9223372036854775808"} {
		if validRegistryCaseSubjectID(protocol.RegistryCaseSubjectLedger, id) {
			t.Fatal(id)
		}
	}
	if !validRegistryCaseSubjectID(protocol.RegistryCaseSubjectLedger, "1") {
		t.Fatal("valid ledger record rejected")
	}
	for _, category := range []string{"ab", strings.Repeat("a", 65), "0ab", "{ab", "a*b", "a:b", "a_b", "a{b"} {
		if validRegistryCaseCategory(category) {
			t.Fatal(category)
		}
	}
	for _, key := range []string{strings.Repeat("x", 129), "abcdefgh ", "abcdefg\x7f"} {
		if validAuditToken(key) {
			t.Fatal(key)
		}
	}
}
