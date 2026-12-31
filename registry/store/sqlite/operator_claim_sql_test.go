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
	claimStatusSQL     = "FROM operator_claim_status"
	reviewSQL          = "FROM operator_claim_reviews"
	eligibilitySQL     = "FROM operator_claim_eligibility_events"
	eligibilityCurrent = "FROM operator_claim_eligibility_current"
	eligibilityUpdate  = "UPDATE operator_claim_eligibility_current"
)

func claimStatusRow(state string) sqlStep {
	return readSQL(claimStatusSQL, "actor", "claim", 1, "audit", "group", "Company", state, issuedAt,
		"review", 1, "hash", issuedAt, issuedAt, "private", protocol.OperatorEligibilityActive, "", 0, "")
}

// Both decisions pin the approved claim generation. A concurrent change
// must roll back the history append as well as any direct status updates.
func checkDecisionTransaction(t *testing.T, steps []sqlStep, prior sqlStep, stale error,
	call func(*testing.T, *Store, bool) error) {
	t.Helper()
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	replay := []sqlStep{begin, prior, commit}
	for _, tc := range []struct {
		name  string
		steps []sqlStep
		dup   bool
	}{
		{"apply", steps, false}, {"replay", replay, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := call(t, scriptedStore(t, tc.steps...), tc.dup); err != nil {
				t.Fatal(err)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error { return call(t, s, tc.dup) })
		})
	}
	for i, step := range steps {
		if step.match != "UPDATE operator_claim_status" && step.match != eligibilityUpdate {
			continue
		}
		for _, result := range []driver.Result{driver.RowsAffected(0), driver.ResultNoRows} {
			script := append(slices.Clone(steps[:i+1]), rollback)
			script[i].result = result
			if err := call(t, scriptedStore(t, script...), false); !errors.Is(err, stale) {
				t.Fatal(step.match, err)
			}
		}
	}
	for i, field := range []string{"deployment", "claim", "group", "legal name", "decision", "actor", "reference", "reason"} {
		t.Run("reused key different "+field, func(t *testing.T) {
			row := slices.Clone(prior.rows[0])
			row[i+2] = "changed"
			err := call(t, scriptedStore(t, begin, readSQL(prior.match, row...), rollback), false)
			if !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatal(err)
			}
		})
	}
}

func TestOperatorSQLReview(t *testing.T) {
	const approved = protocol.OperatorClaimReviewApproved
	const rejected = protocol.OperatorClaimReviewRejected
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	input := store.OperatorClaimReviewInput{DeploymentID: "actor", ClaimActionID: "claim", GroupID: "group", LegalName: "Company",
		Decision: approved, ReviewerID: "manager", ReviewReference: "reference", IdempotencyKey: "key", CandidateReviewID: "new",
		ReviewedAt: operatorAt, RegistryKeyID: "kid", RegistryScope: "scope"}
	pending := claimStatusRow(protocol.OperatorClaimStatePendingReview)
	prior := func(decision, reason, at string) sqlStep {
		return readSQL(reviewSQL, 1, "new", "actor", "claim", "group", "Company", decision, "manager", "reference", reason,
			"key", at, protocol.OperatorClaimReviewZeroHash, "hash", "kid", []byte("signed"))
	}
	prefix := []sqlStep{begin, readSQL(reviewSQL), pending, readSQL("ORDER BY review_index DESC")}
	for _, tc := range []struct{ decision, reason, state, eligibility string }{
		{approved, "", protocol.OperatorClaimStateApproved, protocol.OperatorEligibilityActive},
		{rejected, "invalid", protocol.OperatorClaimStateRejected, protocol.OperatorEligibilityInactive},
	} {
		t.Run(tc.decision, func(t *testing.T) {
			in := input
			in.Decision = tc.decision
			in.ReasonCode = tc.reason
			status := writeSQL("UPDATE operator_claim_status")
			status.check = func(t *testing.T, args []driver.NamedValue) {
				if args[0].Value != tc.state || args[6].Value != in.DeploymentID || args[7].Value != in.ClaimActionID ||
					args[8].Value != protocol.OperatorClaimStatePendingReview {
					t.Fatal(args)
				}
			}
			eligibility := writeSQL(eligibilityUpdate)
			eligibility.check = func(t *testing.T, args []driver.NamedValue) {
				if args[0].Value != tc.eligibility || (args[1].Value == int64(0)) != (tc.decision == rejected) {
					t.Fatal(args)
				}
			}
			steps := slices.Concat(prefix, []sqlStep{writeSQL("INSERT INTO operator_claim_reviews"), status, eligibility, commit})
			checkDecisionTransaction(t, steps, prior(tc.decision, tc.reason, operatorAt), store.ErrOperatorClaimStale,
				func(t *testing.T, s *Store, replay bool) error {
					got, dup, err := s.DecideOperatorClaim(t.Context(), in, func(review store.OperatorClaimReview) ([]byte, error) {
						if replay || review.ReviewIndex != 1 || review.ReviewHash == "" || review.PreviousReviewHash != protocol.OperatorClaimReviewZeroHash {
							t.Fatal(review)
						}
						return []byte("signed"), nil
					})
					if err == nil && (dup != replay || got.ReviewID != "new" || got.Decision != in.Decision || string(got.Signature) != "signed") {
						t.Fatal(got, dup)
					}
					return err
				})
		})
	}
	refuse := func(in store.OperatorClaimReviewInput, steps []sqlStep, want error) {
		t.Helper()
		s := scriptedStore(t, steps...)
		_, _, err := s.DecideOperatorClaim(t.Context(), in, func(store.OperatorClaimReview) ([]byte, error) { return nil, sqlFailure })
		if !errors.Is(err, want) {
			t.Fatal(want, err)
		}
	}
	for _, pair := range [][2]string{{approved, "invalid"}, {rejected, ""}, {rejected, "INVALID"}, {"unknown", ""}} {
		in := input
		in.Decision = pair[0]
		in.ReasonCode = pair[1]
		refuse(in, nil, store.ErrInconsistentState)
	}
	atStatus := func(step sqlStep) []sqlStep { return []sqlStep{begin, readSQL(reviewSQL), step, rollback} }
	for _, i := range []int{1, 4, 5} {
		row := slices.Clone(pending.rows[0])
		row[i] = "another"
		refuse(input, atStatus(readSQL(claimStatusSQL, row...)), store.ErrOperatorClaimStale)
	}
	refuse(input, atStatus(readSQL(claimStatusSQL)), store.ErrNotFound)
	refuse(input, atStatus(claimStatusRow(protocol.OperatorClaimStateApproved)), store.ErrOperatorClaimAlreadyReviewed)
	in := input
	in.ReviewedAt = "2026-01-01T00:00:00Z"
	refuse(in, atStatus(pending), store.ErrInconsistentState)
	for _, at := range []string{expiresAt, "invalid"} {
		refuse(input, append(slices.Clone(prefix[:3]), prior(approved, "", at), rollback), store.ErrInconsistentState)
	}
	refuse(input, append(slices.Clone(prefix), rollback), sqlFailure)
}

func TestOperatorSQLEligibility(t *testing.T) {
	const (
		suspend   = protocol.OperatorClaimEligibilitySuspend
		reinstate = protocol.OperatorClaimEligibilityReinstate
		active    = protocol.OperatorEligibilityActive
		suspended = protocol.OperatorEligibilitySuspended
	)
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	input := store.OperatorClaimEligibilityInput{DeploymentID: "actor", ClaimActionID: "claim", GroupID: "group", LegalName: "Company",
		Decision: suspend, ActorID: "manager", DecisionReference: "reference", ReasonCode: "blocked", IdempotencyKey: "key", CandidateEligibilityID: "new",
		DecidedAt: operatorAt, RegistryKeyID: "kid", RegistryScope: "scope"}
	approved := claimStatusRow(protocol.OperatorClaimStateApproved)
	current := func(state string) sqlStep {
		return readSQL(eligibilityCurrent, "claim", "group", "Company", state, 1, "hash")
	}
	prior := func(decision, reason, at string) sqlStep {
		return readSQL(eligibilitySQL, 1, "new", "actor", "claim", "group", "Company", decision, "manager", "reference", reason,
			"key", at, protocol.OperatorClaimEligibilityZeroHash, "hash", "kid", []byte("signed"))
	}
	prefix := []sqlStep{begin, readSQL(eligibilitySQL), approved}
	for _, tc := range []struct{ decision, reason, from, to string }{
		{suspend, "blocked", active, suspended}, {reinstate, "", suspended, active},
	} {
		t.Run(tc.decision, func(t *testing.T) {
			in := input
			in.Decision = tc.decision
			in.ReasonCode = tc.reason
			update := writeSQL(eligibilityUpdate)
			update.check = func(t *testing.T, args []driver.NamedValue) {
				if args[0].Value != tc.to || args[5].Value != in.DeploymentID || args[6].Value != in.ClaimActionID || args[7].Value != tc.from {
					t.Fatal(args)
				}
			}
			steps := slices.Concat(prefix, []sqlStep{current(tc.from), readSQL("ORDER BY eligibility_index DESC"),
				writeSQL("INSERT INTO operator_claim_eligibility_events"), update, commit})
			checkDecisionTransaction(t, steps, prior(tc.decision, tc.reason, operatorAt), store.ErrOperatorClaimEligibilityStale,
				func(t *testing.T, s *Store, replay bool) error {
					got, dup, err := s.DecideOperatorClaimEligibility(t.Context(), in, func(event store.OperatorClaimEligibility) ([]byte, error) {
						if replay || event.EligibilityIndex != 1 || event.EligibilityHash == "" || event.PreviousEligibilityHash != protocol.OperatorClaimEligibilityZeroHash {
							t.Fatal(event)
						}
						return []byte("signed"), nil
					})
					if err == nil && (dup != replay || got.EligibilityID != "new" || got.Decision != in.Decision || string(got.Signature) != "signed") {
						t.Fatal(got, dup)
					}
					return err
				})
		})
	}
	refuse := func(in store.OperatorClaimEligibilityInput, steps []sqlStep, want error) {
		t.Helper()
		s := scriptedStore(t, steps...)
		_, _, err := s.DecideOperatorClaimEligibility(t.Context(), in, func(store.OperatorClaimEligibility) ([]byte, error) { return nil, sqlFailure })
		if !errors.Is(err, want) {
			t.Fatal(want, err)
		}
	}
	for _, pair := range [][2]string{{suspend, ""}, {suspend, "INVALID"}, {reinstate, "unexpected"}, {"unknown", ""}} {
		in := input
		in.Decision = pair[0]
		in.ReasonCode = pair[1]
		refuse(in, nil, store.ErrInconsistentState)
	}
	atStatus := func(step sqlStep) []sqlStep { return []sqlStep{begin, readSQL(eligibilitySQL), step, rollback} }
	for _, i := range []int{1, 4, 5} {
		row := slices.Clone(approved.rows[0])
		row[i] = "another"
		refuse(input, atStatus(readSQL(claimStatusSQL, row...)), store.ErrOperatorClaimEligibilityStale)
	}
	refuse(input, atStatus(claimStatusRow(protocol.OperatorClaimStatePendingReview)), store.ErrOperatorClaimNotEligible)
	atCurrent := func(row sqlStep) []sqlStep { return append(slices.Clone(prefix), row, rollback) }
	refuse(input, atCurrent(readSQL(eligibilityCurrent)), store.ErrOperatorClaimEligibilityStale)
	for i, bad := range map[int]driver.Value{0: "other", 1: "other", 2: "other", 4: 2, 5: "other"} {
		step := current(active)
		step.rows[0][i] = bad
		refuse(input, atCurrent(step), store.ErrOperatorClaimEligibilityStale)
	}
	refuse(input, atCurrent(current(suspended)), store.ErrOperatorClaimNotEligible)
	in := input
	in.Decision = reinstate
	in.ReasonCode = ""
	refuse(in, atCurrent(current(active)), store.ErrOperatorClaimNotSuspended)
	atHead := func(step sqlStep) []sqlStep { return append(slices.Clone(prefix), current(active), step, rollback) }
	in = input
	in.DecidedAt = "2026-01-01T00:00:00Z"
	refuse(in, atHead(readSQL(eligibilitySQL)), store.ErrInconsistentState)
	for _, at := range []string{expiresAt, "invalid"} {
		refuse(input, atHead(prior(suspend, "blocked", at)), store.ErrInconsistentState)
	}
	refuse(input, atHead(readSQL(eligibilitySQL)), sqlFailure)
}

const privateSubmissionSQL = "FROM operator_claim_verification_submissions"

func TestOperatorSQLClaimReads(t *testing.T) {
	const approved = protocol.OperatorClaimStateApproved
	query := store.OperatorClaimQuery{Status: approved, AfterDeploymentID: "a", Limit: 1}
	rows := claimStatusRow(approved)
	rows.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != approved || args[1].Value != approved || args[2].Value != "a" || args[3].Value != int64(2) {
			t.Fatal(args)
		}
	}
	for _, next := range []string{"", "actor"} {
		if next != "" {
			extra := slices.Clone(rows.rows[0])
			extra[0] = "second"
			rows.rows = append(rows.rows, extra)
		}
		page, err := scriptedStore(t, rows).OperatorClaims(t.Context(), query)
		if err != nil || len(page.Items) != 1 || page.Items[0].DeploymentID != "actor" || page.NextDeploymentID != next {
			t.Fatal(page, err)
		}
	}
	if _, err := scriptedStore(t).OperatorClaims(t.Context(), store.OperatorClaimQuery{}); err == nil {
		t.Fatal("zero page size accepted")
	}
	for _, bad := range []sqlStep{{match: claimStatusSQL, err: sqlFailure}, {match: claimStatusSQL, iterationErr: sqlFailure}, readSQL(claimStatusSQL, nil)} {
		if _, err := scriptedStore(t, bad).OperatorClaims(t.Context(), query); err == nil {
			t.Fatal("failed page accepted")
		}
	}
	status := claimStatusRow(approved)
	private := readSQL(privateSubmissionSQL, "claim", "actor", "group", "Company", "123", "HU", "address", "website", "name", "role", "email", 1, "avatar", "hash", issuedAt, "private")
	private.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != "claim" {
			t.Fatal(args)
		}
	}
	got, st, err := scriptedStore(t, status, private).OperatorClaimSubmission(t.Context(), "actor")
	if err != nil || got.ClaimActionID != st.ClaimActionID || got.VerificationContactEmail != "email" || got.PrivateRecordHash != "private" {
		t.Fatal(got, st, err)
	}
	for _, steps := range [][]sqlStep{{readSQL(claimStatusSQL)}, {status, readSQL(privateSubmissionSQL)}} {
		if _, _, err := scriptedStore(t, steps...).OperatorClaimSubmission(t.Context(), "actor"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
}

func TestOperatorSQLClaimAudit(t *testing.T) {
	steps := []sqlStep{readSQL("FROM operator_audit_events"), readSQL("FROM deployments"), readSQL(privateSubmissionSQL),
		readSQL("FROM operator_action_nonces"), readSQL(networkSQL), readSQL(reviewSQL), readSQL(eligibilitySQL), readSQL(claimStatusSQL), readSQL(eligibilityCurrent)}
	checkAuditQueries(t, steps, func(t *testing.T, s *Store) error {
		return s.VerifyOperatorNetwork(t.Context(), make([]byte, 32), "kid", "scope")
	})
}

func TestOperatorSQLEligibilityAudit(t *testing.T) {
	const suspend = protocol.OperatorClaimEligibilitySuspend
	const reinstate = protocol.OperatorClaimEligibilityReinstate
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	claim := store.OperatorAuditEvent{DeploymentID: "actor", AuditIndex: 1}
	submission := store.OperatorClaimSubmission{DeploymentID: "actor", GroupID: "group", LegalName: "Company"}
	review := store.OperatorClaimReview{Decision: protocol.OperatorClaimReviewApproved, ReviewedAt: issuedAt}
	actions := map[string]verifiedOperatorAction{"claim": {event: claim}}
	submissions := map[string]store.OperatorClaimSubmission{"claim": submission}
	reviews := map[string]store.OperatorClaimReview{"claim": review}
	signed := func(n int, previous, decision, at string) []driver.Value {
		ev := store.OperatorClaimEligibility{EligibilityIndex: int64(n), EligibilityID: "ope_" + strings.Repeat(string(rune('a'+n)), 32),
			DeploymentID: "actor", ClaimActionID: "claim", GroupID: "group", LegalName: "Company", Decision: decision,
			ActorID: "manager", DecisionReference: "reference", IdempotencyKey: "key", DecidedAt: at, PreviousEligibilityHash: previous, RegistryKeyID: "kid"}
		if decision == suspend {
			ev.ReasonCode = "blocked"
		}
		ev.EligibilityHash = protocol.Digest(protocol.OperatorClaimEligibilityHashMessage(operatorClaimEligibilityReceipt(ev, "scope")))
		sig := ed25519.Sign(key, protocol.OperatorClaimEligibilityReceiptMessage(operatorClaimEligibilityReceipt(ev, "scope")))
		return []driver.Value{ev.EligibilityIndex, ev.EligibilityID, ev.DeploymentID, ev.ClaimActionID, ev.GroupID, ev.LegalName, ev.Decision, ev.ActorID, ev.DecisionReference, ev.ReasonCode, ev.IdempotencyKey, ev.DecidedAt, ev.PreviousEligibilityHash, ev.EligibilityHash, ev.RegistryKeyID, sig}
	}
	first := signed(1, protocol.OperatorClaimEligibilityZeroHash, suspend, operatorAt)
	second := signed(2, first[13].(string), reinstate, expiresAt)
	t.Run("operational boundary", func(t *testing.T) {
		verify := func(steps ...sqlStep) error {
			return scriptedStore(t, steps...).verifyClaimEligibilityBoundary(t.Context(), pub, "kid", "scope")
		}
		head := readSQL(eligibilitySQL, first...)
		pair := sqlStep{match: eligibilitySQL, rows: [][]driver.Value{second, first}}
		current := readSQL(claimStatusSQL, "claim")
		status := readSQL(eligibilityCurrent, second[1], second[0], second[13])
		if err := verify(pair, current, status); err != nil {
			t.Fatal(err)
		}
		if err := verify(head, readSQL(claimStatusSQL, "newer")); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []sqlStep{head.withColumn(0, 0), head.withColumn(0, 2), head.withColumn(12, "other"), head.withColumn(13, "damaged"), head.withColumn(15, []byte("bad")), pair.withColumn(0, 3), pair.withColumn(12, "other")} {
			if err := verify(bad); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
		if err := verify(head, readSQL(claimStatusSQL)); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		for _, bad := range []sqlStep{readSQL(eligibilityCurrent), status.withColumn(0, "bad"), status.withColumn(1, 1), status.withColumn(2, "bad")} {
			if err := verify(pair, current, bad); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
	})
	verify := func(rows ...[]driver.Value) (map[string]store.OperatorClaimEligibility, error) {
		return scriptedStore(t, sqlStep{match: eligibilitySQL, rows: rows}).verifiedOperatorClaimEligibilityRows(t.Context(), actions, submissions, reviews, pub, "kid", "scope")
	}
	got, err := verify(first, second, signed(3, second[13].(string), suspend, expiresAt))
	if err != nil || got["claim"].EligibilityIndex != 3 {
		t.Fatal(got, err)
	}
	reject := func(rows ...[]driver.Value) {
		t.Helper()
		if _, err := verify(rows...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(rows, err)
		}
	}
	for i, bad := range map[int]driver.Value{0: 2, 1: "bad", 2: "other", 3: "missing", 4: "other", 5: "Other", 6: "unknown", 7: "", 8: "", 9: "", 10: "modified", 11: "bad", 12: "invalid", 13: "other", 14: "invalid", 15: []byte("bad")} {
		row := slices.Clone(first)
		row[i] = bad
		reject(row)
	}
	delete(submissions, "claim")
	reject(first)
	submissions["claim"] = submission
	delete(reviews, "claim")
	reject(first)
	for _, bad := range []store.OperatorClaimReview{{Decision: protocol.OperatorClaimReviewRejected}, {Decision: review.Decision, ReviewedAt: "bad"}, {Decision: review.Decision, ReviewedAt: expiresAt}} {
		reviews["claim"] = bad
		reject(first)
	}
	reviews["claim"] = review
	reject(signed(1, protocol.OperatorClaimEligibilityZeroHash, reinstate, operatorAt))
	reject(first, signed(2, first[13].(string), suspend, expiresAt))
	reject(first, signed(2, first[13].(string), reinstate, issuedAt))
	reject(first, second, signed(3, second[13].(string), reinstate, expiresAt))
	for _, tc := range []struct {
		action, state, at string
		stale             bool
	}{
		{protocol.OperatorActionClaim, "", issuedAt, true},
		{protocol.OperatorActionWithdrawClaim, "", issuedAt, true},
		{protocol.OperatorActionDeactivateDeployment, "", issuedAt, true},
		{protocol.OperatorActionRedeemClientToken, protocol.OperatorClaimStatePendingReview, issuedAt, true},
		{protocol.OperatorActionRedeemClientToken, "", issuedAt, false},
		{protocol.OperatorActionClaim, "", operatorAt, false},
		{protocol.OperatorActionClaim, "", "invalid", false},
	} {
		actions["later"] = verifiedOperatorAction{event: store.OperatorAuditEvent{SubjectDeploymentID: "actor", Action: tc.action, AuditIndex: 2, ClaimState: tc.state, AcceptedAt: tc.at}}
		if tc.stale {
			reject(first)
		} else if _, err := verify(first); err != nil {
			t.Fatal(tc, err)
		}
	}
}

func TestOperatorSQLReviewBoundary(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	review := store.OperatorClaimReview{
		ReviewIndex: 1, ReviewID: "opr_" + strings.Repeat("a", 32), DeploymentID: "actor", ClaimActionID: "claim",
		GroupID: "group", LegalName: "Company", Decision: protocol.OperatorClaimReviewApproved,
		ReviewerID: "manager", ReviewReference: "reference", IdempotencyKey: "key", ReviewedAt: issuedAt,
		PreviousReviewHash: protocol.OperatorClaimReviewZeroHash, RegistryKeyID: "kid",
	}
	review.ReviewHash = protocol.Digest(protocol.OperatorClaimReviewHashMessage(operatorClaimReviewReceipt(review, "scope")))
	signature := ed25519.Sign(key, protocol.OperatorClaimReviewReceiptMessage(operatorClaimReviewReceipt(review, "scope")))
	head := readSQL(reviewSQL, review.ReviewIndex, review.ReviewID, review.DeploymentID, review.ClaimActionID, review.GroupID, review.LegalName,
		review.Decision, review.ReviewerID, review.ReviewReference, review.ReasonCode, review.IdempotencyKey, review.ReviewedAt,
		review.PreviousReviewHash, review.ReviewHash, review.RegistryKeyID, signature)
	current := readSQL(claimStatusSQL, "claim", 1, review.ReviewHash)
	replaced := readSQL(claimStatusSQL, "replacement", 0, protocol.OperatorClaimReviewZeroHash)
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).verifyClaimReviewBoundary(t.Context(), pub, "kid", "scope")
	}
	if err := verify(head, current); err != nil {
		t.Fatal(err)
	}
	pair := sqlStep{match: reviewSQL, rows: [][]driver.Value{head.withColumn(0, 2).rows[0], head.rows[0]}}
	for _, bad := range []sqlStep{head.withColumn(0, 0), head.withColumn(0, 2), head.withColumn(12, "bad"), head.withColumn(6, "unknown"), head.withColumn(15, []byte("bad")), head.withColumn(13, "bad"), pair, pair.withColumn(0, 3)} {
		if err := verify(bad); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	following := review
	following.ReviewIndex, following.PreviousReviewHash = 2, review.ReviewHash
	following.ReviewHash = protocol.Digest(protocol.OperatorClaimReviewHashMessage(operatorClaimReviewReceipt(following, "scope")))
	nextSignature := ed25519.Sign(key, protocol.OperatorClaimReviewReceiptMessage(operatorClaimReviewReceipt(following, "scope")))
	next := pair.withColumn(12, following.PreviousReviewHash).withColumn(13, following.ReviewHash).withColumn(15, nextSignature)
	if err := verify(next, current.withColumn(1, 2).withColumn(2, following.ReviewHash)); err != nil {
		t.Fatal(err)
	}
	proof := readSQL("JOIN operator_audit_events prior", 1)
	proof.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != "claim" || args[1].Value != "actor" || args[2].Value != "replacement" {
			t.Fatal(args)
		}
	}
	if err := verify(head, replaced, proof); err != nil {
		t.Fatal(err)
	}
	for _, steps := range [][]sqlStep{
		{readSQL(claimStatusSQL)}, {readSQL(claimStatusSQL, "claim", 0, review.ReviewHash)}, {readSQL(claimStatusSQL, "claim", 1, "other")},
		{readSQL(claimStatusSQL, "replacement", 1, review.ReviewHash)}, {readSQL(claimStatusSQL, "replacement", 0, review.ReviewHash)},
		{replaced, readSQL(proof.match, 0)}, {replaced, {match: proof.match, err: sqlFailure}},
	} {
		if err := verify(append([]sqlStep{head}, steps...)...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(steps, err)
		}
	}
}
func TestOperatorSQLReviewAudit(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	action := store.OperatorAuditEvent{Action: protocol.OperatorActionClaim, ClaimState: protocol.OperatorClaimStatePendingReview}
	actions := map[string]verifiedOperatorAction{"claim": {event: action}}
	submission := store.OperatorClaimSubmission{DeploymentID: "actor", GroupID: "group", LegalName: "Company", SubmittedAt: issuedAt}
	submissions := map[string]store.OperatorClaimSubmission{"claim": submission}
	first := store.OperatorClaimReview{
		ReviewIndex: 1, ReviewID: "opr_" + strings.Repeat("a", 32), DeploymentID: "actor", ClaimActionID: "claim",
		GroupID: "group", LegalName: "Company", Decision: protocol.OperatorClaimReviewApproved,
		ReviewerID: "manager", ReviewReference: "reference", IdempotencyKey: "key", ReviewedAt: operatorAt,
		PreviousReviewHash: protocol.OperatorClaimReviewZeroHash, RegistryKeyID: "kid",
	}
	signed := func(r store.OperatorClaimReview) []driver.Value {
		r.ReviewHash = protocol.Digest(protocol.OperatorClaimReviewHashMessage(operatorClaimReviewReceipt(r, "scope")))
		sig := ed25519.Sign(key, protocol.OperatorClaimReviewReceiptMessage(operatorClaimReviewReceipt(r, "scope")))
		return []driver.Value{r.ReviewIndex, r.ReviewID, r.DeploymentID, r.ClaimActionID, r.GroupID, r.LegalName, r.Decision, r.ReviewerID, r.ReviewReference, r.ReasonCode, r.IdempotencyKey, r.ReviewedAt, r.PreviousReviewHash, r.ReviewHash, r.RegistryKeyID, sig}
	}
	verify := func(rows ...[]driver.Value) error {
		_, err := scriptedStore(t, sqlStep{match: reviewSQL, rows: rows}).verifiedOperatorClaimReviewRows(t.Context(), actions, submissions, pub, "kid", "scope")
		return err
	}
	row := signed(first)
	if err := verify(row); err != nil {
		t.Fatal(err)
	}
	reject := func(reason string, rows ...[]driver.Value) {
		t.Helper()
		if err := verify(rows...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
			t.Fatal(reason, err)
		}
	}
	for column, values := range map[int][]driver.Value{
		0: {int64(0)}, 1: {"bad"}, 2: {"other"}, 3: {"missing"}, 4: {"different"}, 5: {"changed"}, 6: {"unknown"},
		7: {"", strings.Repeat("a", 121), "a\rb"}, 8: {"", strings.Repeat("x", 241), "x\ny"}, 9: {"blocked"},
		11: {"invalid", "2026-07-27T00:00:00Z"}, 12: {"bad"}, 13: {"bad"}, 14: {"other"}, 15: {[]byte("corrupt")},
	} {
		for _, value := range values {
			changed := slices.Clone(row)
			changed[column] = value
			reason := "metadata"
			switch column {
			case 7, 8:
				reason = "audit fields"
			case 11:
				reason = "ordering"
			case 13:
				reason = "hash verification"
			case 15:
				reason = "signature verification"
			}
			reject(reason, changed)
		}
	}
	delete(submissions, "claim")
	reject("metadata", row)
	broken := submission
	broken.SubmittedAt = "bad"
	submissions["claim"] = broken
	reject("ordering", row)
	submissions["claim"] = submission
	for _, change := range []func(*store.OperatorAuditEvent){
		func(e *store.OperatorAuditEvent) { e.Action = protocol.OperatorActionWithdrawClaim },
		func(e *store.OperatorAuditEvent) { e.ClaimState = protocol.OperatorClaimStateWithdrawn },
	} {
		modified := action
		change(&modified)
		actions["claim"] = verifiedOperatorAction{event: modified}
		reject("metadata", row)
	}
	action.Action = protocol.OperatorActionRedeemClientToken
	actions["claim"] = verifiedOperatorAction{event: action}
	second := first
	second.ReviewIndex, second.ReviewID, second.PreviousReviewHash = 2, "opr_"+strings.Repeat("b", 32), row[13].(string)
	second.ReviewedAt = issuedAt
	reject("ordering", row, signed(second))
	second.ReviewedAt = expiresAt
	reject("multiple reviews", row, signed(second))
	history := verifiedOperatorHistory{ordered: []store.OperatorAuditEvent{{Action: protocol.OperatorActionIssueClientToken}}}
	if err := scriptedStore(t, readSQL(reviewSQL)).verifyOperatorClaimReviews(t.Context(), &history, pub, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
}

func TestOperatorSQLStatusReplay(t *testing.T) {
	const (
		approved   = protocol.OperatorClaimStateApproved
		rejected   = protocol.OperatorClaimStateRejected
		withdrawn  = protocol.OperatorClaimStateWithdrawn
		active     = protocol.OperatorEligibilityActive
		inactive   = protocol.OperatorEligibilityInactive
		suspended  = protocol.OperatorEligibilitySuspended
		withdraw   = protocol.OperatorActionWithdrawClaim
		deactivate = protocol.OperatorActionDeactivateDeployment
	)
	claim := store.OperatorAuditEvent{DeploymentID: "actor", Action: protocol.OperatorActionClaim, ActionID: "claim", AuditIndex: 1, AuditHash: "audit", GroupID: "group", AcceptedAt: issuedAt}
	submissions := map[string]store.OperatorClaimSubmission{"claim": {LegalName: "Company", PrivateRecordHash: "private"}}
	for _, tc := range []struct {
		name, state, eligibility, decision string
		actions                            []string
	}{
		{"pending", protocol.OperatorClaimStatePendingReview, inactive, "", nil},
		{"approved", approved, active, "", nil},
		{"rejected", rejected, inactive, "", nil},
		{"suspended", approved, suspended, protocol.OperatorClaimEligibilitySuspend, nil},
		{"reinstated", approved, active, protocol.OperatorClaimEligibilityReinstate, nil},
		{"withdrawn", withdrawn, inactive, "", []string{withdraw}},
		{"retired", withdrawn, inactive, "", []string{deactivate}},
		{"withdrawn then retired", withdrawn, inactive, protocol.OperatorClaimEligibilitySuspend, []string{withdraw, deactivate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := []store.OperatorAuditEvent{claim}
			for _, action := range tc.actions {
				events = append(events, store.OperatorAuditEvent{SubjectDeploymentID: "actor", Action: action, AcceptedAt: expiresAt})
			}
			review := store.OperatorClaimReview{ReviewID: "review", ReviewIndex: 1, ReviewHash: "hash", ReviewedAt: operatorAt, Decision: protocol.OperatorClaimReviewApproved}
			row := claimStatusRow(tc.state)
			v := row.rows[0]
			v[11], v[12], v[14], v[17] = operatorAt, operatorAt, tc.eligibility, protocol.OperatorClaimEligibilityZeroHash
			current := readSQL(eligibilityCurrent, "actor", "claim", "group", "Company", tc.eligibility, 1, "hash", "", 0, protocol.OperatorClaimEligibilityZeroHash, operatorAt, 1, "audit")
			c := current.rows[0]
			if tc.state == rejected {
				review.Decision = protocol.OperatorClaimReviewRejected
				v[11], c[5], c[6] = "", 0, protocol.OperatorClaimReviewZeroHash
			}
			if tc.state == withdrawn {
				v[12], c[10] = expiresAt, expiresAt
			}
			decisions := map[string]store.OperatorClaimEligibility{}
			if tc.decision != "" {
				decisions["claim"] = store.OperatorClaimEligibility{EligibilityID: "event", EligibilityIndex: 2, EligibilityHash: "digest", Decision: tc.decision, DecidedAt: expiresAt}
				v[15], v[16], v[17] = "event", 2, "digest"
				c[7], c[8], c[9], c[10] = "event", 2, "digest", expiresAt
			}
			reviews := map[string]store.OperatorClaimReview{"claim": review}
			if tc.state == protocol.OperatorClaimStatePendingReview {
				reviews = nil
				v[8], v[9], v[10], v[11], v[12] = "", 0, protocol.OperatorClaimReviewZeroHash, "", issuedAt
				c[5], c[6], c[10] = 0, protocol.OperatorClaimReviewZeroHash, issuedAt
			}
			verify := func(steps ...sqlStep) error {
				return scriptedStore(t, steps...).verifyOperatorClaimStatusRows(t.Context(), events, submissions, reviews, decisions)
			}
			if err := verify(row, readSQL(eligibilityCurrent)); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
			if err := verify(row, current); err != nil {
				t.Fatal(err)
			}
			c[4] = "stale"
			if err := verify(row, current); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
			c[0] = "unknown"
			if err := verify(row, current); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
			v[14] = "stale"
			if err := verify(row); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
			v[0] = "unknown"
			if err := verify(row); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
	for _, action := range []string{withdraw, deactivate} {
		events := []store.OperatorAuditEvent{{Action: action, SubjectDeploymentID: "legacy"}}
		if err := scriptedStore(t, readSQL(claimStatusSQL), readSQL(eligibilityCurrent)).verifyOperatorClaimStatusRows(t.Context(), events, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}
