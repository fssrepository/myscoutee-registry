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
	operatorAt = "2026-07-28T13:03:00Z"
	issuedAt   = "2026-07-28T13:01:00Z"
	expiresAt  = "2026-07-28T13:06:00Z"
	networkSQL = "FROM operator_network_state_rows"
)

func operatorInput(action string) store.OperatorActionInput {
	return store.OperatorActionInput{
		DeploymentID: "actor", Action: action, AcceptedAt: operatorAt, Nonce: "nonce", IdempotencyKey: "key", PayloadHash: "payload", RequestHash: "request",
		CandidateActionID: "new", CandidateGroupID: "new-group", LegalName: "Company", Website: "https://example.test", AuthorityAttested: true,
		CandidateLinkID: "link", CandidateTokenID: "token", CandidateClientTokenHash: "digest", CandidateTokenExpiresAt: expiresAt, TokenTTLSeconds: 180,
		LinkID: "link", TokenID: "token", ClientTokenHash: "digest",
	}
}

func operatorStateRead(id, group, link string, index int64, active bool) sqlStep {
	step := readSQL(networkSQL, index, "claim", id, group != "", active, "pending-review", index, index, group, group, "Company", "avatar", "pending-review", link, "", "hash", issuedAt)
	step.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != id {
			t.Errorf("looked up %v instead of %s", args[0].Value, id)
		}
	}
	return step
}

func operatorSource() []sqlStep {
	return []sqlStep{
		readSQL("FROM operator_claim_status", "claim", issuedAt),
		readSQL("FROM operator_claim_verification_submissions", "claim", "issuer", "group", "Source", "123", "HU", "Address", "https://example.test", "Contact", "Officer", "contact@example.test", true, "avatar", "hash", issuedAt, "private"),
	}
}

func tokenReads(issuer string) []sqlStep {
	return []sqlStep{readSQL("a.client_token_hash = ?", issuer, "group", "token", "digest", expiresAt, issuedAt, 4), readSQL("action_type = 'revoke-client-token'", 0), readSQL("action_type = 'redeem-client-token'", 0)}
}

func operatorPrefix() []sqlStep {
	return []sqlStep{{match: "BEGIN"}, readSQL("FROM deployments", 1), readSQL("FROM operator_action_nonces"), readSQL("AND idempotency_key = ?"), readSQL("FROM registry_identity", issuedAt), readSQL("ORDER BY audit_index DESC"), readSQL("FROM ownership_transfer_memberships")}
}

func checkOperatorWrite(t *testing.T, steps []sqlStep, in store.OperatorActionInput, duplicate bool, check func(store.OperatorAuditEvent)) {
	t.Helper()
	sign := func(event store.OperatorAuditEvent) ([]byte, error) {
		if duplicate || event.AuditIndex != 1 || event.AuditHash == "" || event.PreviousAuditHash != protocol.OperatorAuditZeroHash {
			t.Errorf("unexpected signing request %+v", event)
		}
		return []byte("receipt"), nil
	}
	s := scriptedStore(t, steps...)
	event, repeat, err := s.AppendOperatorAction(t.Context(), in, sign)
	if err != nil || repeat != duplicate || string(event.ReceiptSignature) != "receipt" {
		t.Fatal(event, repeat, err)
	}
	check(event)
	checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
		e, repeated, err := s.AppendOperatorAction(t.Context(), in, sign)
		if repeated || e.ActionID != "" || len(e.ReceiptSignature) > 0 {
			t.Fatal("failed transaction returned a receipt")
		}
		return err
	})
}

func TestOperatorSQLActions(t *testing.T) {
	blank := readSQL(networkSQL)
	claimed := operatorStateRead("actor", "group", "", 2, true)
	inactive := operatorStateRead("actor", "", "", 2, false)
	linked := operatorStateRead("actor", "other", "link", 2, true)
	issuer := operatorStateRead("issuer", "group", "", 2, true)
	source := operatorSource()
	pending := []sqlStep{writeSQL("INSERT INTO operator_claim_verification_submissions"), writeSQL("INSERT INTO operator_claim_status"), writeSQL("INSERT INTO operator_claim_eligibility_current")}
	withdrawal := []sqlStep{writeSQL("UPDATE operator_claim_status"), writeSQL("UPDATE operator_claim_eligibility_current")}
	redeem := slices.Concat(tokenReads("issuer"), []sqlStep{issuer, issuer}, source)
	for _, tc := range []struct {
		name, action                                string
		state                                       sqlStep
		reads, writes                               []sqlStep
		group, claim, token, link, subject, related string
	}{
		{"first claim", "claim", blank, nil, pending, "new-group", "pending-review", "", "", "actor", ""},
		{"replacement", "claim", claimed, nil, pending, "group", "pending-review", "", "", "actor", ""},
		{"withdraw", "withdraw-claim", claimed, nil, withdrawal, "group", "withdrawn", "", "", "actor", ""},
		{"issue", "issue-client-token", claimed, append([]sqlStep{claimed}, source...), nil, "group", "pending-review", "token", "", "actor", ""},
		{"revoke", "revoke-client-token", claimed, []sqlStep{readSQL("a.token_id = ?", "actor", "group", "token", "digest", expiresAt, issuedAt, 4), readSQL("action_type = 'revoke-client-token'", 0)}, nil, "group", "", "token", "", "actor", ""},
		{"claim copy", "redeem-client-token", blank, append([]sqlStep{blank}, redeem...), slices.Concat(source, pending), "group", "pending-review", "token", "", "actor", "issuer"},
		{"group link", "redeem-client-token", operatorStateRead("actor", "other", "", 2, true), append([]sqlStep{operatorStateRead("actor", "other", "", 2, true)}, redeem...), nil, "group", "pending-review", "token", "link", "actor", "issuer"},
		{"unlink as issuer", "revoke-group-link", claimed, []sqlStep{readSQL("AND link_id = ?", "target", "actor", "group", "link", "token", 4), readSQL("action_type = 'revoke-group-link'", 0), claimed}, nil, "group", "", "token", "link", "target", "actor"},
		{"unlink as target", "revoke-group-link", linked, []sqlStep{readSQL("AND link_id = ?", "actor", "issuer", "group", "link", "token", 4), readSQL("action_type = 'revoke-group-link'", 0), linked}, nil, "group", "", "token", "link", "actor", "issuer"},
		{"deactivate linked", "deactivate-deployment", linked, []sqlStep{linked}, withdrawal, "other", "withdrawn", "", "link", "actor", ""},
		{"deactivate unclaimed", "deactivate-deployment", blank, nil, nil, "", "", "", "", "actor", ""},
		{"reactivate", "reactivate-deployment", inactive, nil, nil, "", "", "", "", "actor", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := operatorInput(tc.action)
			network := writeSQL("INSERT INTO operator_network_state_rows")
			network.check = func(t *testing.T, args []driver.NamedValue) {
				if args[2].Value != tc.subject || args[15].Value == "" || args[16].Value != operatorAt {
					t.Fatal("wrong network projection", args)
				}
			}
			steps := slices.Concat(operatorPrefix(), []sqlStep{tc.state, tc.state}, tc.reads,
				[]sqlStep{writeSQL("INSERT INTO operator_audit_events"), readSQL("AND audit_index < ?"), network}, tc.writes,
				[]sqlStep{writeSQL("INSERT INTO operator_action_nonces"), {match: "COMMIT"}})
			checkOperatorWrite(t, steps, in, false, func(e store.OperatorAuditEvent) {
				if e.ActionID != "new" || e.Action != tc.action || e.GroupID != tc.group || e.ClaimState != tc.claim || e.TokenID != tc.token || e.LinkID != tc.link || e.SubjectDeploymentID != tc.subject || e.RelatedDeploymentID != tc.related {
					t.Fatal(e)
				}
				if tc.name == "claim copy" && (e.SourceClaimActionID != "claim" || e.SourcePrivateRecordHash != "private" || e.OperatorName != "Source") {
					t.Fatal(e)
				}
				if tc.name == "issue" && (e.TokenTTLSeconds != 180 || e.ClientTokenHash != "digest" || e.TokenExpiresAt != expiresAt) {
					t.Fatal(e)
				}
			})
		})
	}
}

func operatorReceiptRead(match string) sqlStep {
	return readSQL(match, 1, "original", "actor", "actor", "", "claim", issuedAt, "nonce", "key", "payload", "request", []byte("signed"), "Company", "", "pending-review", "group", "", "", "", "", "", 0, "", issuedAt, "previous", "audit", "registry", []byte("receipt"))
}

func TestOperatorSQLReplay(t *testing.T) {
	in := operatorInput("claim")
	nonce := readSQL("FROM operator_action_nonces", "original", "request")
	replay := append(operatorPrefix()[:2:2], nonce, operatorReceiptRead("WHERE action_id = ?"), sqlStep{match: "COMMIT"})
	retry := append(operatorPrefix()[:3:3], operatorReceiptRead("AND idempotency_key = ?"), writeSQL("INSERT INTO operator_action_nonces"), sqlStep{match: "COMMIT"})
	for name, steps := range map[string][]sqlStep{"nonce": replay, "idempotency": retry} {
		t.Run(name, func(t *testing.T) {
			checkOperatorWrite(t, steps, in, true, func(e store.OperatorAuditEvent) {
				if e.ActionID != "original" || e.AuditHash != "audit" {
					t.Fatal(e)
				}
			})
		})
	}
	for _, tc := range []struct {
		name   string
		steps  []sqlStep
		change func(*store.OperatorActionInput)
		want   error
	}{
		{"changed request", replay[:3], func(i *store.OperatorActionInput) { i.RequestHash = "other" }, store.ErrReplayConflict},
		{"changed key", replay[:4], func(i *store.OperatorActionInput) { i.IdempotencyKey = "other" }, store.ErrInconsistentState},
		{"changed payload", replay[:4], func(i *store.OperatorActionInput) { i.PayloadHash = "other" }, store.ErrInconsistentState},
		{"conflicting retry", retry[:4], func(i *store.OperatorActionInput) { i.PayloadHash = "other" }, store.ErrIdempotencyConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := in
			tc.change(&changed)
			assertOperatorRefusal(t, changed, tc.steps, tc.want)
		})
	}
}

func assertOperatorRefusal(t *testing.T, in store.OperatorActionInput, steps []sqlStep, want error) {
	t.Helper()
	s := scriptedStore(t, append(slices.Clone(steps), sqlStep{match: "ROLLBACK"})...)
	event, duplicate, err := s.AppendOperatorAction(t.Context(), in, func(store.OperatorAuditEvent) ([]byte, error) { return nil, sqlFailure })
	if !errors.Is(err, want) || event.ActionID != "" || duplicate {
		t.Fatal(event, duplicate, err, want)
	}
}

func TestOperatorSQLRefusals(t *testing.T) {
	blank := readSQL(networkSQL)
	inactive := operatorStateRead("actor", "", "", 2, false)
	linked := operatorStateRead("actor", "other", "link", 2, true)
	claim := operatorStateRead("actor", "group", "", 2, true)
	issuer := operatorStateRead("issuer", "group", "", 2, true)
	revoked := readSQL("action_type = 'revoke-client-token'", 1)
	used := readSQL("action_type = 'redeem-client-token'", 1)
	token := tokenReads("issuer")
	link := readSQL("AND link_id = ?", "other", "issuer", "group", "link", "token", 3)
	required, conflict := store.ErrOperatorClaimRequired, store.ErrOperatorActionConflict
	for _, tc := range []struct {
		name, action string
		state        sqlStep
		reads        []sqlStep
		want         error
	}{
		{"unknown", "other", blank, nil, conflict},
		{"inactive claim", "claim", inactive, nil, store.ErrDeploymentInactive},
		{"no withdrawal", "withdraw-claim", blank, nil, required},
		{"inactive issue", "issue-client-token", inactive, []sqlStep{inactive}, required},
		{"no claim", "issue-client-token", blank, []sqlStep{blank}, required},
		{"unapproved", "issue-client-token", claim, []sqlStep{claim, readSQL("FROM operator_claim_status")}, required},
		{"foreign revoke", "revoke-client-token", blank, []sqlStep{readSQL("a.token_id = ?", "issuer", "group", "token", "digest", expiresAt, issuedAt, 4), token[1]}, conflict},
		{"inactive redeem", "redeem-client-token", inactive, nil, store.ErrDeploymentInactive},
		{"already linked", "redeem-client-token", linked, []sqlStep{linked}, conflict},
		{"missing code", "redeem-client-token", blank, []sqlStep{blank, readSQL("a.client_token_hash = ?")}, store.ErrNotFound},
		{"revoked", "redeem-client-token", blank, []sqlStep{blank, token[0], revoked}, store.ErrClientTokenRevoked},
		{"used", "redeem-client-token", blank, []sqlStep{blank, token[0], token[1], used}, store.ErrClientTokenUsed},
		{"self", "redeem-client-token", blank, append([]sqlStep{blank}, tokenReads("actor")...), conflict},
		{"inactive issuer", "redeem-client-token", blank, slices.Concat([]sqlStep{blank}, token, []sqlStep{operatorStateRead("issuer", "group", "", 2, false), issuer}), required},
		{"withdrawn issuer", "redeem-client-token", blank, slices.Concat([]sqlStep{blank}, token, []sqlStep{blank, blank}), required},
		{"same second replacement", "redeem-client-token", blank, slices.Concat([]sqlStep{blank}, token, []sqlStep{issuer, operatorStateRead("issuer", "group", "", 5, true)}), required},
		{"changed group", "redeem-client-token", blank, slices.Concat([]sqlStep{blank}, token, []sqlStep{issuer, operatorStateRead("issuer", "other", "", 2, true)}), conflict},
		{"late approval", "redeem-client-token", blank, slices.Concat([]sqlStep{blank}, token, []sqlStep{issuer, issuer, readSQL("FROM operator_claim_status", "claim", operatorAt)}), required},
		{"same group", "redeem-client-token", claim, slices.Concat([]sqlStep{claim}, token, []sqlStep{issuer, issuer}, operatorSource()), conflict},
		{"unknown link", "revoke-group-link", claim, []sqlStep{readSQL("AND link_id = ?")}, store.ErrNotFound},
		{"revoked link", "revoke-group-link", claim, []sqlStep{link, readSQL("action_type = 'revoke-group-link'", 1)}, conflict},
		{"unrelated link", "revoke-group-link", blank, []sqlStep{link, readSQL("action_type = 'revoke-group-link'", 0), blank}, conflict},
		{"already active", "reactivate-deployment", blank, nil, conflict},
		{"already inactive", "deactivate-deployment", inactive, nil, conflict},
		{"signing failed", "claim", blank, nil, sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := slices.Concat(operatorPrefix(), []sqlStep{tc.state, tc.state}, tc.reads)
			assertOperatorRefusal(t, operatorInput(tc.action), steps, tc.want)
		})
	}
	for _, tc := range []struct {
		name  string
		step  int
		value sqlStep
		want  error
	}{
		{"unregistered", 1, readSQL("FROM deployments", 0), store.ErrNotFound},
		{"before creation", 4, readSQL("FROM registry_identity", expiresAt), store.ErrAcceptedAtBeforeIdentity},
		{"at transfer", 6, readSQL("FROM ownership_transfer_memberships", operatorAt), store.ErrAcceptedAtBeforeHead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := operatorPrefix()
			steps[tc.step] = tc.value
			assertOperatorRefusal(t, operatorInput("claim"), steps[:tc.step+1], tc.want)
		})
	}
}

func TestOperatorSQLTokenTime(t *testing.T) {
	for _, tc := range []struct {
		name, expiry, now string
		want              error
	}{
		{"bad expiry", "unknown", operatorAt, store.ErrInconsistentState},
		{"bad clock", expiresAt, "unknown", store.ErrInconsistentState},
		{"at deadline", expiresAt, expiresAt, store.ErrClientTokenExpired},
		{"after deadline", issuedAt, operatorAt, store.ErrClientTokenExpired},
		{"before deadline", expiresAt, operatorAt, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := tokenReads("issuer")
			reads[0].rows[0][4] = tc.expiry
			tx := scriptedTx(t, reads...)
			token, err := activeClientTokenTx(t.Context(), tx, "", "digest", tc.now)
			if !errors.Is(err, tc.want) || (err == nil) != (token.TokenID == "token") {
				t.Fatal(token, err)
			}
		})
	}
}

func TestOperatorSQLWithdrawalProjection(t *testing.T) {
	for _, tc := range []struct {
		name                string
		status, eligibility driver.Result
		want                error
	}{
		{"no projection", driver.RowsAffected(0), driver.RowsAffected(0), nil},
		{"missing eligibility", driver.RowsAffected(1), driver.RowsAffected(0), store.ErrInconsistentState},
		{"missing status", driver.RowsAffected(0), driver.RowsAffected(1), store.ErrInconsistentState},
		{"unknown eligibility", driver.RowsAffected(1), driver.ResultNoRows, store.ErrInconsistentState},
		{"unknown status", driver.ResultNoRows, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := []sqlStep{{match: "UPDATE operator_claim_status", result: tc.status}}
			if tc.eligibility != nil {
				steps = append(steps, sqlStep{match: "UPDATE operator_claim_eligibility_current", result: tc.eligibility})
			}
			tx := scriptedTx(t, steps...)
			e := store.OperatorAuditEvent{Action: "withdraw-claim", ClaimState: "withdrawn", SubjectDeploymentID: "actor", AcceptedAt: operatorAt}
			err := writeOperatorClaimStateTx(t.Context(), tx, operatorInput(e.Action), e)
			if tc.eligibility == nil {
				if err == nil {
					t.Fatal("missing row count accepted")
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
}

func TestOperatorSQLClaimSourceBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, approved, accepted string }{
		{"bad approval", "broken", operatorAt}, {"bad acceptance", issuedAt, "broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := scriptedTx(t, readSQL("FROM operator_claim_status", "claim", tc.approved))
			if _, err := approvedOperatorClaimSubmissionTx(t.Context(), tx, "issuer", "group", tc.accepted); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct{ name, id, hash string }{
		{"different claim", "other", "private"}, {"different private record", "claim", "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := scriptedTx(t, operatorSource()...)
			event := store.OperatorAuditEvent{Action: "redeem-client-token", ClaimState: "pending-review", OperatorName: "Source", GroupID: "group", RelatedDeploymentID: "issuer", AcceptedAt: operatorAt, SourceClaimActionID: tc.id, SourcePrivateRecordHash: tc.hash}
			if err := writeOperatorClaimStateTx(t.Context(), tx, operatorInput(event.Action), event); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
	late := operatorReceiptRead("ORDER BY audit_index DESC")
	late.rows[0][23] = expiresAt
	assertOperatorRefusal(t, operatorInput("claim"), append(operatorPrefix()[:5:5], late), store.ErrAcceptedAtBeforeHead)
}

func TestOperatorSQLHistoricalMembership(t *testing.T) {
	state := operatorStateRead("actor", "original", "link", 2, true)
	state.rows[0][9] = "joined"
	state.match = "AND audit_index <= ?"
	state.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != 2 || args[0].Value != "actor" || args[1].Value != int64(4) {
			t.Fatal(args)
		}
	}
	tx := scriptedTx(t, state, state)
	claim, err := operatorClaimTx(t.Context(), tx, "actor", 4)
	if err != nil || claim.GroupID != "original" {
		t.Fatal(claim, err)
	}
	member, err := operatorMembershipTx(t.Context(), tx, "actor", 4)
	if err != nil || member.GroupID != "joined" || member.LinkID != "link" {
		t.Fatal(member, err)
	}
	for _, claimed := range []bool{false, true} {
		state := operatorNetworkStateRow{Claimed: claimed, ClaimGroupID: "original", EffectiveGroupID: "joined", LinkID: "link", RelatedDeploymentID: "issuer", Active: true}
		applyOperatorNetworkEvent(&state, store.OperatorAuditEvent{Action: "revoke-group-link", SubjectDeploymentID: "actor"})
		want := ""
		if claimed {
			want = "original"
		}
		if state.LinkID != "" || state.RelatedDeploymentID != "" || state.EffectiveGroupID != want {
			t.Fatal(state)
		}
		applyOperatorNetworkEvent(&state, store.OperatorAuditEvent{Action: "deactivate-deployment", ClaimState: "withdrawn", SubjectDeploymentID: "actor"})
		if state.Active || state.Claimed || state.EffectiveGroupID != "" {
			t.Fatal(state)
		}
	}
}
