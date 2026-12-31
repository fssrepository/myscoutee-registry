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

const frozenSettlementID = "stl_00000000000000000000000000000001"

// Capture bound INSERT arguments for later reads in the same column order.
// Child collections omit the parent ID in their SELECT lists.
func captureInsert(table string, skip int, read *sqlStep) sqlStep {
	step := writeSQL("INSERT INTO " + table + " (")
	step.check = func(t *testing.T, args []driver.NamedValue) {
		values := make([]driver.Value, len(args)-skip)
		for i, arg := range args[skip:] {
			values[i] = arg.Value
		}
		*read = readSQL("FROM "+table, values...)
	}
	return step
}

func checkExitMutation(t *testing.T, steps []sqlStep, call func(*testing.T, *Store) error) {
	t.Helper()
	if err := call(t, scriptedStore(t, steps...)); err != nil {
		t.Fatal(err)
	}
	// Freeze the successful write set while injecting failures.
	failures := slices.Clone(steps)
	for i := range failures {
		if failures[i].result != nil {
			failures[i].check = nil
		}
	}
	checkTransactionFailures(t, failures, call)
}

type frozenReviewSQL struct {
	input                                    store.ExitReviewFreezeInput
	current                                  store.ExitReview
	record, member, settlement, state, event sqlStep
	boundary                                 []sqlStep
	key                                      ed25519.PrivateKey
}

func (f frozenReviewSQL) reads() []sqlStep {
	return []sqlStep{f.record, f.member, f.settlement, f.state, f.event}
}

func (f frozenReviewSQL) sign(e store.ExitReviewEvent) ([]byte, error) {
	return ed25519.Sign(f.key, protocol.ExitReviewEventReceiptMessage(exitReviewProtocolEvent(e))), nil
}

func freezeReviewSQL(t *testing.T, sweep bool) frozenReviewSQL {
	t.Helper()
	const date = "2026-07-28"
	id := strings.Repeat("a", 32)
	in := store.ExitReviewFreezeInput{RecordDate: date, TargetDeploymentID: "dep_" + id, ClaimActionID: "opa_" + id, GroupID: "opg_" + id,
		ActorRole: protocol.ExitReviewActorBuyer, ActorID: "buyer/1", Reference: "case:exit", EvidenceHash: protocol.ZeroHash,
		IdempotencyKey: "freeze-1", CandidateReviewID: "exr_" + id, CandidateEventID: "exe_" + id,
		AcceptedAt: "2026-07-29T00:00:01Z", RegistryScope: "scope", RegistryKeyID: "kid"}
	f := frozenReviewSQL{input: in, key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}
	const digest = protocol.ZeroHash
	f.boundary = []sqlStep{readSQL(finalizedLookup, 1, 1, digest, digest),
		readSQL("FROM operator_audit_events", 1, digest), readSQL(reviewSQL, 1, digest), readSQL(eligibilitySQL),
		readSQL("FROM ownership_transfer_events"), readSQL(privateSubmissionSQL, "Company"),
		readSQL("FROM memberships m", in.TargetDeploymentID, in.ClaimActionID, protocol.OperatorClaimStateApproved, protocol.OperatorEligibilityActive, 1, 1, digest, 1, digest, 0, protocol.OperatorClaimEligibilityZeroHash),
		readSQL("FROM settlements", frozenSettlementID, "2026-07", "EUR", 1, 1, digest, digest, digest), readSQL("FROM ledger_entries", digest)}
	f.boundary[6].check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != int64(1) || args[2].Value != int64(1) || args[3].Value != int64(0) || args[5].Value != date || args[10].Value != in.GroupID {
			t.Fatal(args)
		}
	}
	steps := slices.Concat([]sqlStep{{match: "BEGIN"}, readSQL("FROM exit_review_events"), readSQL(identityLookup, issuedAt),
		readSQL("FROM exit_review_events"), readSQL("FROM exit_reviews")}, f.boundary, []sqlStep{
		captureInsert("exit_reviews", 0, &f.record), captureInsert("exit_review_deployments", 1, &f.member),
		captureInsert("exit_review_settlement_boundaries", 1, &f.settlement), captureInsert("exit_review_events", 0, &f.event),
		captureInsert("exit_review_state_rows", 0, &f.state), {match: "COMMIT"}})
	call := func(t *testing.T, s *Store) error {
		event, current, dup, err := s.FreezeExitReview(t.Context(), in, f.sign)
		if err != nil {
			return err
		}
		if dup || event.EventIndex != 1 || current.LatestEventHash != event.EventHash || current.Status != protocol.ExitReviewStatusPending ||
			current.Record.DeploymentCount != 1 || current.Record.SettlementBoundaryCount != 1 || current.Record.Deployments[0].ClaimActionID != in.ClaimActionID ||
			current.Record.Settlements[0].CurrencyCode != "EUR" {
			t.Fatal(event, current, dup)
		}
		f.current = current
		return nil
	}
	if sweep {
		checkExitMutation(t, steps, call)
	} else if err := call(t, scriptedStore(t, steps...)); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestExitSQLReviewTransactions(t *testing.T) {
	f := freezeReviewSQL(t, true)
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	pending := f.reads()
	input := exitVerification(f.input, f.current)
	var event, state sqlStep
	steps := slices.Concat([]sqlStep{begin, readSQL(f.event.match)}, pending, []sqlStep{readSQL(identityLookup, issuedAt), f.event,
		captureInsert("exit_review_events", 0, &event), captureInsert("exit_review_state_rows", 0, &state), commit})
	checkExitMutation(t, steps, func(t *testing.T, s *Store) error {
		got, review, dup, err := s.AppendExitReviewEvent(t.Context(), input, f.sign)
		if err == nil && (dup || got.EventIndex != 2 || got.PreviousReviewEventHash != f.current.LatestEventHash ||
			review.Status != protocol.ExitReviewStatusEligible || review.LatestEventHash != got.EventHash) {
			t.Fatal(got, review, dup)
		}
		return err
	})
	t.Run("event integrity", func(t *testing.T) {
		bad := input
		bad.PayloadHash = protocol.ZeroHash
		s := scriptedStore(t, append(slices.Clone(steps[:len(steps)-3]), rollback)...)
		if _, _, _, err := s.AppendExitReviewEvent(t.Context(), bad, f.sign); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		s = scriptedStore(t, begin, readSQL(f.event.match), readSQL(identityLookup, issuedAt), f.event.withColumn(14, expiresAtNextYear), rollback)
		if _, _, _, err := s.FreezeExitReview(t.Context(), f.input, f.sign); !errors.Is(err, store.ErrExitReviewClockBeforeHead) {
			t.Fatal(err)
		}
		s = scriptedStore(t, begin, readSQL(f.event.match), f.record, f.member, f.settlement, f.state.withColumn(11, "2027-01-01"), f.event, rollback)
		if _, _, _, err := s.AppendExitReviewEvent(t.Context(), input, f.sign); !errors.Is(err, store.ErrExitReviewTransition) {
			t.Fatal(err)
		}
		for _, failure := range []sqlStep{readSQL(f.event.match, nil), {match: f.event.match, iterationErr: sqlFailure}} {
			if _, err := scriptedStore(t, f.record, f.member, f.settlement, f.state, failure).ExitReview(t.Context(), input.ReviewID); err == nil {
				t.Fatal("failed event read accepted")
			}
		}
		if _, err := scriptedStore(t, f.record, f.member, f.settlement, readSQL(f.state.match)).ExitReview(t.Context(), input.ReviewID); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	})
	events := sqlStep{match: f.event.match, rows: [][]driver.Value{f.event.rows[0], event.rows[0]}}
	eligible := []sqlStep{f.record, f.member, f.settlement, state, events}
	for _, tc := range []struct {
		name  string
		prior sqlStep
		index int64
	}{{"freeze", f.event, 1}, {"verify", event, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			replay := slices.Concat([]sqlStep{begin, tc.prior}, eligible, []sqlStep{commit})
			checkExitMutation(t, replay, func(t *testing.T, s *Store) error {
				var got store.ExitReviewEvent
				var current store.ExitReview
				var dup bool
				var err error
				if tc.index == 1 {
					got, current, dup, err = s.FreezeExitReview(t.Context(), f.input, f.sign)
				} else {
					got, current, dup, err = s.AppendExitReviewEvent(t.Context(), input, f.sign)
				}
				if err == nil && (!dup || got.EventIndex != tc.index || current.LatestEventIndex != 2 || current.Status != protocol.ExitReviewStatusEligible || len(current.Events) != 2) {
					t.Fatal(got, current, dup)
				}
				return err
			})
		})
	}
	for _, i := range []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 12} {
		row := slices.Clone(event.rows[0])
		row[i] = "other"
		s := scriptedStore(t, slices.Concat([]sqlStep{begin, readSQL(event.match, row...)}, eligible, []sqlStep{rollback})...)
		if _, _, _, err := s.AppendExitReviewEvent(t.Context(), input, f.sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{2, 3, 4, 5} {
		script := slices.Concat([]sqlStep{begin, f.event}, eligible, []sqlStep{rollback})
		row := slices.Clone(f.record.rows[0])
		row[i] = "other"
		script[2] = readSQL(f.record.match, row...)
		if _, _, _, err := scriptedStore(t, script...).FreezeExitReview(t.Context(), f.input, f.sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{3, 6, 7, 8, 9} {
		row := slices.Clone(f.event.rows[0])
		row[i] = "other"
		s := scriptedStore(t, slices.Concat([]sqlStep{begin, readSQL(f.event.match, row...)}, eligible, []sqlStep{rollback})...)
		if _, _, _, err := s.FreezeExitReview(t.Context(), f.input, f.sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	t.Run("page", func(t *testing.T) {
		pageRows := sqlStep{match: "FROM exit_review_state_rows", rows: [][]driver.Value{state.rows[0], f.state.rows[0]}}
		pageRows.check = func(t *testing.T, args []driver.NamedValue) {
			if args[0].Value != protocol.ExitReviewStatusEligible || args[1].Value != int64(3) || args[2].Value != int64(2) {
				t.Fatal(args)
			}
		}
		query := store.ExitReviewQuery{Limit: 1, BeforeEventIndex: 3, Status: protocol.ExitReviewStatusEligible}
		page, err := scriptedStore(t, pageRows, f.record, f.member, f.settlement).ExitReviews(t.Context(), query)
		if err != nil || len(page.Items) != 1 || page.NextEventIndex != 2 || !reflect.DeepEqual(page.Items[0].Record, f.current.Record) {
			t.Fatal(page, err)
		}
		for _, bad := range []sqlStep{{match: pageRows.match, iterationErr: sqlFailure}, {match: pageRows.match, err: sqlFailure}, readSQL(pageRows.match, nil)} {
			if _, err := scriptedStore(t, bad).ExitReviews(t.Context(), query); err == nil {
				t.Fatal("failed page accepted")
			}
		}
		if _, err := scriptedStore(t, pageRows, readSQL(f.record.match)).ExitReviews(t.Context(), query); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	})
}

func TestExitSQLReviewAudit(t *testing.T) {
	f := freezeReviewSQL(t, false)
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	steps := slices.Concat([]sqlStep{readSQL(identityLookup, issuedAt), begin, f.record, f.member, f.settlement}, f.boundary, []sqlStep{commit, f.event, f.state})
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).VerifyExitReviews(t.Context(), f.key.Public().(ed25519.PublicKey), "kid", "scope")
	}
	if err := verify(steps...); err != nil {
		t.Fatal(err)
	}
	for i, step := range steps {
		t.Run(step.match, func(t *testing.T) {
			failures := []sqlStep{{match: step.match, err: sqlFailure}}
			want := store.ErrInconsistentState
			switch step.match {
			case "BEGIN", "COMMIT":
				want = sqlFailure
			case f.record.match, f.member.match, f.settlement.match, "FROM memberships m", "FROM settlements", f.event.match, f.state.match:
				failures = append(failures, readSQL(step.match, nil), sqlStep{match: step.match, iterationErr: sqlFailure})
			}
			for _, fail := range failures {
				script := append(slices.Clone(steps[:i]), fail)
				if i > 1 && i < len(steps)-3 {
					script = append(script, rollback)
				}
				if err := verify(script...); !errors.Is(err, want) {
					t.Fatal(i, err)
				}
			}
		})
	}
	last := len(steps) - 1
	for _, bad := range []sqlStep{readSQL(f.state.match), {match: f.state.match, rows: [][]driver.Value{f.state.rows[0], f.state.rows[0]}},
		{match: f.state.match, rows: f.state.rows, iterationErr: sqlFailure}} {
		if err := verify(append(slices.Clone(steps[:last]), bad)...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	if err := verify(readSQL(identityLookup, "bad")); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	if err := verify(readSQL(identityLookup, "2026-07-28T13:00:00+00:00")); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for col, value := range map[int]driver.Value{5: "2026-07-27", 14: "2026-07-29T00:00:01+00:00", 17: protocol.ZeroHash} {
		script := slices.Clone(steps)
		script[last-1] = f.event.withColumn(col, value)
		if err := verify(script...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(col, err)
		}
	}
	for _, idx := range []int{0, 1, 3, 4, 5, 7, 9, 11, 13, 15, 17, 20, 22, 23, 24, 25, 26} {
		row := slices.Clone(f.record.rows[0])
		row[idx] = "invalid"
		if err := verify(steps[0], begin, readSQL(f.record.match, row...), f.member, f.settlement, rollback); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(idx, err)
		}
	}
	for i, bad := range map[int]driver.Value{0: 2, 1: "bad", 2: "missing", 3: "invalid", 5: "invalid", 6: "other", 7: "", 8: "", 9: "bad", 11: "bad", 12: "invalid", 13: "other", 14: "invalid", 15: "other", 16: "other", 17: "invalid", 18: "other", 19: "other", 20: []byte("bad")} {
		script := slices.Clone(steps)
		row := slices.Clone(f.event.rows[0])
		row[i] = bad
		script[last-1] = readSQL(f.event.match, row...)
		if err := verify(script...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(i, err)
		}
	}
}

func TestExitSQLFreezeBoundary(t *testing.T) {
	f := freezeReviewSQL(t, false)
	reject := func(in store.ExitReviewFreezeInput, want error, steps ...sqlStep) {
		t.Helper()
		if _, err := freezeExitReviewRecordTx(t.Context(), scriptedTx(t, steps...), in); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	reject(f.input, store.ErrNotFound, readSQL(finalizedLookup))
	reject(f.input, store.ErrInconsistentState, readSQL(finalizedLookup, 1, 0, "head", "checkpoint"))
	in := f.input
	in.RecordDate = "2026-02-31"
	reject(in, store.ErrInconsistentState, f.boundary[0])
	reject(f.input, store.ErrExitReviewClaimBoundary, append(slices.Clone(f.boundary[:5]), readSQL(privateSubmissionSQL))...)
	for i, bad := range map[int]driver.Value{0: "other", 1: "other", 4: false} {
		row := slices.Clone(f.boundary[6].rows[0])
		row[i] = bad
		reject(f.input, store.ErrExitReviewClaimBoundary, append(slices.Clone(f.boundary[:6]), readSQL(f.boundary[6].match, row...))...)
	}
}

const expiresAtNextYear = "2027-01-01T00:00:00Z"

func TestExitSQLReviewBoundaries(t *testing.T) {
	ctx := t.Context()
	tx := scriptedTx(t, readSQL("FROM operator_claim_reviews"), readSQL("FROM operator_claim_eligibility_events", 3, "head"), sqlStep{match: "FROM operator_claim_eligibility_events", err: sqlFailure})
	if i, h, err := exitReviewClaimReviewBoundaryTx(ctx, tx, operatorAt); err != nil || i != 0 || h != protocol.OperatorClaimReviewZeroHash {
		t.Fatal(i, h, err)
	}
	if i, h, err := exitReviewEligibilityBoundaryTx(ctx, tx, operatorAt); err != nil || i != 3 || h != "head" {
		t.Fatal(i, h, err)
	}
	if _, _, err := exitReviewEligibilityBoundaryTx(ctx, tx, operatorAt); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
}
