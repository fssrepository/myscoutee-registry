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

func eligibleReviewSQL(t *testing.T) frozenReviewSQL {
	t.Helper()
	f := freezeReviewSQL(t, false)
	in := exitVerification(f.input, f.current)
	prior := f.event
	steps := slices.Concat([]sqlStep{{match: "BEGIN"}, readSQL(prior.match)}, f.reads(), []sqlStep{readSQL(identityLookup, issuedAt), prior,
		captureInsert("exit_review_events", 0, &f.event), captureInsert("exit_review_state_rows", 0, &f.state), {match: "COMMIT"}})
	_, current, dup, err := scriptedStore(t, steps...).AppendExitReviewEvent(t.Context(), in, f.sign)
	if err != nil || dup || current.Status != protocol.ExitReviewStatusEligible {
		t.Fatal(current, dup, err)
	}
	f.current = current
	f.event.rows = append(prior.rows, f.event.rows...)
	return f
}

func TestExitSQLVerifiedReview(t *testing.T) {
	f := eligibleReviewSQL(t)
	hash := f.current.LatestEventHash
	steps := f.reads()
	reject := func(steps []sqlStep) {
		t.Helper()
		tx := scriptedTx(t, steps...)
		_, _, err := exactExitAllocationReviewTx(t.Context(), tx, f.input.CandidateReviewID, hash)
		if !errors.Is(err, store.ErrExitAllocationExitBoundary) {
			t.Fatal(err)
		}
	}
	reject([]sqlStep{readSQL(f.record.match)})
	reject(append(slices.Clone(steps[:4]), readSQL(f.event.match)))
	for i, bad := range map[int]driver.Value{0: 5, 1: "other", 3: "other", 10: "other"} {
		script := slices.Clone(steps)
		row := slices.Clone(f.state.rows[0])
		row[i] = bad
		script[3] = readSQL(f.state.match, row...)
		reject(script)
	}
	for i, bad := range map[int]driver.Value{0: 5, 2: "other", 3: "other", 4: "other", 13: "other", 17: "other"} {
		row := slices.Clone(f.event.rows[1])
		row[i] = bad
		reject(append(slices.Clone(steps[:4]), readSQL(f.event.match, row...)))
	}
	for i := range 3 {
		vals := []string{f.input.TargetDeploymentID, f.input.ClaimActionID, f.input.GroupID}
		vals[i] = "other"
		_, _, err := exactVerifiedExitReviewTx(t.Context(), scriptedTx(t, steps...), f.input.CandidateReviewID, vals[0], vals[1], vals[2], hash)
		if !errors.Is(err, store.ErrOwnershipTransferExitBoundary) {
			t.Fatal(err)
		}
	}
}

func TestExitSQLTransferTransactions(t *testing.T) {
	f := eligibleReviewSQL(t)
	in := store.OwnershipTransferPrepareInput{
		ExitReviewID: f.current.Record.ReviewID, TargetDeploymentID: f.input.TargetDeploymentID, ClaimActionID: f.input.ClaimActionID,
		SourceGroupID: f.input.GroupID, TargetGroupID: "opg_" + strings.Repeat("b", 32), ExitVerificationEventHash: f.current.LatestEventHash,
		ActorID: "requester/1", Reference: "case:transfer", EvidenceHash: protocol.ZeroHash, IdempotencyKey: "prepare-1",
		CandidateTransferID: "otf_" + strings.Repeat("a", 32), CandidateEventID: "ote_" + strings.Repeat("a", 32),
		AcceptedAt: "2026-07-29T00:00:03Z", RegistryScope: "scope", RegistryKeyID: "kid"}
	sign := func(event store.OwnershipTransferEvent) ([]byte, error) {
		return ed25519.Sign(f.key, protocol.OwnershipTransferEventReceiptMessage(ownershipTransferProtocolEvent(event))), nil
	}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	const events = "FROM ownership_transfer_events"
	const states = "FROM ownership_transfer_state_rows"
	const membership = "FROM ownership_transfer_memberships"
	identity := readSQL(identityLookup, issuedAt)
	claim := slices.Concat([]sqlStep{readSQL(claimStatusSQL, "Company"), readSQL("FROM current_operator", in.SourceGroupID)}, f.reads(), []sqlStep{readSQL("WITH operator_ranked", 1)})
	prefix := []sqlStep{begin, readSQL(events), identity, readSQL(events), readSQL(states, 0), readSQL("FROM exit_allocations")}
	var record, prepared, first, approved, second, completed, third, member sqlStep
	var initial, done store.OwnershipTransfer
	prepare := slices.Concat(prefix, claim, []sqlStep{
		captureInsert("ownership_transfers", 0, &record), captureInsert("ownership_transfer_events", 0, &first), captureInsert("ownership_transfer_state_rows", 0, &prepared), commit})
	checkExitMutation(t, prepare, func(t *testing.T, s *Store) error {
		event, current, dup, err := s.PrepareOwnershipTransfer(t.Context(), in, sign)
		if err == nil {
			if dup || event.EventIndex != 1 || current.Status != "prepared" || len(current.Events) != 1 || current.Membership != nil {
				t.Fatal(event, current, dup)
			}
			initial = current
		}
		return err
	})
	approve := transferStep(initial.Record, "approve", "approved", "", 4)
	complete := transferStep(initial.Record, "complete", "completed", "", 5)
	approval := []sqlStep{begin, readSQL(events), identity, first, record, prepared, first, readSQL(membership),
		captureInsert("ownership_transfer_events", 0, &second), captureInsert("ownership_transfer_state_rows", 0, &approved), commit}
	checkExitMutation(t, approval, func(t *testing.T, s *Store) error {
		event, current, dup, err := s.AppendOwnershipTransferEvent(t.Context(), approve, sign)
		if err == nil && (dup || event.EventIndex != 2 || current.Status != "approved" || len(current.Events) != 2 || current.Membership != nil) {
			t.Fatal(event, current, dup)
		}
		return err
	})
	bad := approve
	bad.PayloadHash = protocol.ZeroHash
	if _, _, _, err := scriptedStore(t, append(slices.Clone(approval[:8]), rollback)...).AppendOwnershipTransferEvent(t.Context(), bad, sign); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	history := sqlStep{match: events, rows: [][]driver.Value{first.rows[0], second.rows[0]}}
	head := operatorReceiptRead("FROM operator_audit_events")
	head.rows[0][25] = protocol.ZeroHash
	completion := slices.Concat([]sqlStep{begin, readSQL(events), identity, second, record, approved, history, readSQL(membership)}, claim,
		[]sqlStep{readSQL("FROM ledger_entries", issuedAt), head, captureInsert("ownership_transfer_events", 0, &third),
			captureInsert("ownership_transfer_state_rows", 0, &completed), captureInsert("ownership_transfer_memberships", 0, &member), commit})
	checkExitMutation(t, completion, func(t *testing.T, s *Store) error {
		event, current, dup, err := s.AppendOwnershipTransferEvent(t.Context(), complete, sign)
		if err == nil {
			if dup || event.EventIndex != 3 || current.Status != "completed" || len(current.Events) != 3 || current.Membership == nil ||
				current.Membership.ThroughAuditIndex != 1 || current.Membership.AuditHeadHash != protocol.ZeroHash || current.Membership.CompletionEventHash != event.EventHash {
				t.Fatal(event, current, dup)
			}
			done = current
		}
		return err
	})
	history.rows = append(history.rows, third.rows[0])
	reads := []sqlStep{record, completed, history, member}
	t.Run("allocation pins the completed transfer", func(t *testing.T) {
		const mode = protocol.ExitAllocationDecisionCompletedTransfer
		conflict := readSQL("FROM ownership_transfer_state_rows state", 0)
		resolve := func(id, hash, beneficiary string, steps ...sqlStep) error {
			kind, target, index, pinned, err := resolveExitAllocationDecisionTx(t.Context(), scriptedTx(t, steps...), f.current, mode, id, hash, beneficiary)
			if err == nil && (kind != protocol.ExitAllocationBeneficiaryOperatorGroup || target != in.TargetGroupID || index != done.LatestEventIndex || pinned != done.LatestEventHash) {
				t.Fatalf("wrong transfer pin: %s %s %d %s", kind, target, index, pinned)
			}
			return err
		}
		id, hash := done.Record.TransferID, done.LatestEventHash
		for _, fields := range [][3]string{{id, "bad", ""}, {id, hash, "unexpected"}} {
			if err := resolve(fields[0], fields[1], fields[2]); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
				t.Fatal(err)
			}
		}
		if err := resolve(id, hash, "", append(slices.Clone(reads), conflict)...); err != nil {
			t.Fatal(err)
		}
		for i, changes := range map[int]map[int]driver.Value{
			0: {2: "review", 3: "target", 4: "claim", 5: "source"},
			1: {1: "hash", 3: "prepared", 15: "approve"},
			3: {1: int64(1), 2: "bad"},
		} {
			for col, value := range changes {
				changed := slices.Clone(reads)
				row := slices.Clone(changed[i].rows[0])
				row[col] = value
				changed[i] = readSQL(changed[i].match, row...)
				if err := resolve(id, hash, "", changed...); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
					t.Fatal(i, col, err)
				}
			}
		}
		if err := resolve(id, hash, "", readSQL(record.match)); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
			t.Fatal(err)
		}
		if err := resolve(id, hash, "", record, completed, history, readSQL(membership)); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
			t.Fatal(err)
		}
		if err := resolve(id, hash, "", record, completed, history, member, readSQL(conflict.match, 1)); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
			t.Fatal(err)
		}
		if err := resolve(id, hash, "", record, completed, history, member, sqlStep{match: conflict.match, err: sqlFailure}); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	})
	t.Run("allocate to the completed transfer beneficiary", func(t *testing.T) {
		const allocations = "FROM exit_allocation_events"
		q := newContractAllocation(f.current)
		q.DecisionMode = protocol.ExitAllocationDecisionCompletedTransfer
		q.BeneficiaryID = ""
		q.OwnershipTransferID, q.OwnershipTransferCompletionEventHash = done.Record.TransferID, done.LatestEventHash
		conflict := readSQL("FROM ownership_transfer_state_rows state", 0)
		signAllocation := func(e store.ExitAllocationEvent) ([]byte, error) {
			return ed25519.Sign(f.key, protocol.ExitAllocationEventReceiptMessage(exitAllocationProtocolEvent(e))), nil
		}
		open := slices.Concat([]sqlStep{begin, readSQL(allocations), identity, readSQL(allocations), readSQL("FROM exit_allocations")}, f.reads(), []sqlStep{third}, reads, []sqlStep{conflict, frozenAmounts()})
		if _, _, _, err := scriptedStore(t, append(slices.Clone(open), rollback)...).CreateExitAllocation(t.Context(), q, signAllocation); !errors.Is(err, store.ErrExitAllocationClockBeforeHead) {
			t.Fatal(err)
		}
		q.AcceptedAt = done.LatestAcceptedAt
		var allocation, source, currency, event, state sqlStep
		create := append(open, captureInsert("exit_allocations", 0, &allocation), captureInsert("exit_allocation_settlement_sources", 1, &source), captureInsert("exit_allocation_currency_allocations", 1, &currency), captureInsert("exit_allocation_events", 0, &event), captureInsert("exit_allocation_state_rows", 0, &state), commit)
		_, result, dup, err := scriptedStore(t, create...).CreateExitAllocation(t.Context(), q, signAllocation)
		if err != nil || dup || result.Record.BeneficiaryID != in.TargetGroupID || result.Record.OwnershipTransferCompletionEventIndex != done.LatestEventIndex {
			t.Fatal(err, result)
		}
		_, _, dup, err = scriptedStore(t, begin, event, allocation, source, currency, state, event, commit).CreateExitAllocation(t.Context(), q, signAllocation)
		if err != nil || !dup {
			t.Fatal(dup, err)
		}
		verify := allocationVerification(result.Record)
		verify.AcceptedAt = q.AcceptedAt
		wrongTarget := allocation.withColumn(17, in.SourceGroupID)
		steps := slices.Concat([]sqlStep{begin, readSQL(allocations), identity, event, wrongTarget, source, currency, state, event}, f.reads(), reads, []sqlStep{conflict, rollback})
		if _, _, _, err := scriptedStore(t, steps...).VerifyExitAllocation(t.Context(), verify, signAllocation); !errors.Is(err, store.ErrExitAllocationTransferBoundary) {
			t.Fatal(err)
		}
	})
	t.Run("allocation audit rejects stale transfer evidence", func(t *testing.T) {
		allocation := store.ExitAllocationRecord{
			OwnershipTransferID:                   done.Record.TransferID,
			OwnershipTransferCompletionEventIndex: done.LatestEventIndex,
			OwnershipTransferCompletionEventHash:  done.LatestEventHash,
			ThroughOwnershipTransferEventIndex:    done.LatestEventIndex,
			OwnershipTransferHeadHash:             done.LatestEventHash,
			DecisionMode:                          protocol.ExitAllocationDecisionCompletedTransfer,
			CreatedAt:                             done.LatestAcceptedAt,
			ExitReviewID:                          in.ExitReviewID, TargetDeploymentID: in.TargetDeploymentID,
			ClaimActionID: in.ClaimActionID, SourceGroupID: in.SourceGroupID, BeneficiaryID: in.TargetGroupID,
		}
		check := func(r store.ExitAllocationRecord, steps ...sqlStep) error {
			return verifyExitAllocationDecisionBoundary(t.Context(), scriptedTx(t, steps...), r)
		}
		script := []sqlStep{third, readSQL("FROM ranked state", 0), readSQL("FROM ownership_transfers transfer", 0), record, member, third}
		if err := check(allocation, script...); err != nil {
			t.Fatal(err)
		}
		invalid := allocation
		invalid.ThroughOwnershipTransferEventIndex = 0
		if err := check(invalid); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		for _, index := range []int{0, 3, 4, 5} {
			for _, step := range []sqlStep{readSQL(script[index].match), {match: script[index].match, err: sqlFailure}} {
				if err := check(allocation, append(slices.Clone(script[:index]), step)...); !errors.Is(err, store.ErrInconsistentState) {
					t.Fatal(index, err)
				}
			}
		}
		for i, changes := range map[int]map[int]driver.Value{
			0: {14: "2099-01-01T00:00:00Z"},
			3: {2: "review", 3: "deployment", 4: "claim", 5: "source", 6: "target"},
			4: {1: int64(1), 2: "bad"},
			5: {0: 4, 2: "other", 3: "approve", 4: "approved", 14: "2099-01-01T00:00:00Z"},
		} {
			for col, value := range changes {
				changed := slices.Clone(script)
				row := slices.Clone(changed[i].rows[0])
				row[col] = value
				changed[i] = readSQL(changed[i].match, row...)
				if i == 0 {
					changed = changed[:1]
				}
				if err := check(allocation, changed...); !errors.Is(err, store.ErrInconsistentState) {
					t.Fatal(i, col, err)
				}
			}
		}
	})
	for _, prior := range []sqlStep{first, second} {
		replay := slices.Concat([]sqlStep{begin, prior}, reads, []sqlStep{commit})
		checkExitMutation(t, replay, func(t *testing.T, s *Store) error {
			var current store.OwnershipTransfer
			var dup bool
			var err error
			if prior.rows[0][3] == "prepare" {
				_, current, dup, err = s.PrepareOwnershipTransfer(t.Context(), in, sign)
			} else {
				_, current, dup, err = s.AppendOwnershipTransferEvent(t.Context(), approve, sign)
			}
			if err == nil && (!dup || !reflect.DeepEqual(current, done)) {
				t.Fatal(current, dup)
			}
			return err
		})
	}
	for _, i := range []int{2, 3, 4, 5, 7, 8, 9, 10, 12} {
		row := slices.Clone(second.rows[0])
		row[i] = "other"
		s := scriptedStore(t, slices.Concat([]sqlStep{begin, readSQL(events, row...)}, reads, []sqlStep{rollback})...)
		if _, _, _, err := s.AppendOwnershipTransferEvent(t.Context(), approve, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{2, 3, 4, 5, 6, 10} {
		row := slices.Clone(record.rows[0])
		row[i] = "other"
		s := scriptedStore(t, begin, first, readSQL(record.match, row...), completed, history, member, rollback)
		if _, _, _, err := s.PrepareOwnershipTransfer(t.Context(), in, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{3, 7, 8, 9} {
		row := slices.Clone(first.rows[0])
		row[i] = "other"
		s := scriptedStore(t, begin, readSQL(events, row...), record, completed, history, member, rollback)
		if _, _, _, err := s.PrepareOwnershipTransfer(t.Context(), in, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	pageRows := sqlStep{match: states, rows: [][]driver.Value{completed.rows[0], approved.rows[0]}}
	query := store.OwnershipTransferQuery{Limit: 1, Status: "completed", BeforeEventIndex: 4}
	page, err := scriptedStore(t, pageRows, record, member).OwnershipTransfers(t.Context(), query)
	if err != nil || page.NextEventIndex != 3 || len(page.Items) != 1 || !reflect.DeepEqual(page.Items[0].Membership, done.Membership) {
		t.Fatal(page, err)
	}
	for _, script := range [][]sqlStep{{{match: states, err: sqlFailure}}, {{match: states, iterationErr: sqlFailure}}, {readSQL(states, nil)},
		{pageRows, readSQL(record.match)}, {pageRows, record, {match: membership, err: sqlFailure}}} {
		if _, err := scriptedStore(t, script...).OwnershipTransfers(t.Context(), query); err == nil {
			t.Fatal("failed transfer page accepted")
		}
	}
	t.Run("audit", func(t *testing.T) {
		check := func(steps ...sqlStep) error {
			return scriptedStore(t, steps...).VerifyOwnershipTransfers(t.Context(), f.key.Public().(ed25519.PublicKey), "kid", "scope")
		}
		projected := sqlStep{match: states, rows: [][]driver.Value{prepared.rows[0], approved.rows[0], completed.rows[0]}}
		review := readSQL("FROM exit_reviews review", in.TargetDeploymentID, in.ClaimActionID, in.SourceGroupID, f.current.Record.RecordHash,
			in.ExitReviewID, protocol.ExitReviewActionVerify, protocol.ExitReviewStatusEligible, protocol.ZeroHash,
			f.current.Record.RecordHash, f.current.LatestAcceptedAt, "Company")
		steps := []sqlStep{record, review, readSQL("SELECT MAX(audit_index)", 1, 1, 0, 0), readSQL("FROM memberships membership", 1),
			history, projected, member, readSQL("FROM operator_audit_events", 1, protocol.ZeroHash)}
		if err := check(steps...); err != nil {
			t.Fatal(err)
		}
		dup := sqlStep{match: record.match, rows: [][]driver.Value{record.rows[0], record.rows[0]}}
		if err := check(slices.Concat([]sqlStep{dup}, steps[1:4], steps[1:4])...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "duplicated") {
			t.Fatal(err)
		}
		reject := func(i int, step sqlStep) {
			t.Helper()
			if err := check(append(slices.Clone(steps[:i]), step)...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(i, err)
			}
		}
		for i, step := range steps {
			reject(i, sqlStep{match: step.match, err: sqlFailure})
			if i == 0 || i == 4 || i == 5 || i == 6 {
				reject(i, sqlStep{match: step.match, iterationErr: sqlFailure})
				reject(i, readSQL(step.match, nil))
			}
		}
		for i := range review.rows[0] {
			row := slices.Clone(review.rows[0])
			row[i] = "other"
			reject(1, readSQL(review.match, row...))
		}
		reject(3, readSQL(steps[3].match))
		reject(6, readSQL(membership))
		reject(7, readSQL(steps[7].match, 2, protocol.ZeroHash))
		reject(7, readSQL(steps[7].match, 1, "other"))
		reject(7, readSQL(steps[7].match))
		dupe := sqlStep{match: member.match, rows: [][]driver.Value{member.rows[0], member.rows[0]}}
		if err := check(append(slices.Clone(steps[:6]), dupe, steps[7])...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		for index, changes := range []map[int]driver.Value{
			{17: protocol.ZeroHash, 20: []byte("bad")},
			{3: protocol.OwnershipTransferActionPrepare},
		} {
			for col, value := range changes {
				altered := slices.Clone(history.rows)
				altered[index] = slices.Clone(altered[index])
				altered[index][col] = value
				reject(4, sqlStep{match: events, rows: altered})
			}
		}
		records := map[string]store.OwnershipTransferRecord{done.Record.TransferID: done.Record}
		last := done.Events[len(done.Events)-1]
		openHead := last
		openHead.ResultingStatus = protocol.OwnershipTransferStatusApproved
		if err := scriptedStore(t, member, steps[7]).verifyOwnershipTransferMemberships(t.Context(), records, map[int64]store.OwnershipTransferEvent{last.EventIndex: last}, map[string]store.OwnershipTransferEvent{last.TransferID: openHead}); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		future := done.Events[1]
		future.EffectiveDate = "2026-07-30"
		future.PayloadHash = protocol.Digest(protocol.OwnershipTransferEventPayloadMessage(ownershipTransferProtocolEvent(future)))
		future.EventHash = protocol.Digest(protocol.OwnershipTransferEventHashMessage(ownershipTransferProtocolEvent(future)))
		sig, err := sign(future)
		if err != nil {
			t.Fatal(err)
		}
		next := second.withColumn(5, future.EffectiveDate).withColumn(12, future.PayloadHash).withColumn(17, future.EventHash).withColumn(20, sig)
		backdated := third.withColumn(15, future.EventHash).withColumn(16, future.EventHash)
		reject(4, sqlStep{match: events, rows: [][]driver.Value{first.rows[0], next.rows[0], backdated.rows[0]}})
		for _, change := range []func(*store.OwnershipTransferEvent){
			func(e *store.OwnershipTransferEvent) { e.TransferID = "other" },
			func(e *store.OwnershipTransferEvent) { e.Action = "approve" },
			func(e *store.OwnershipTransferEvent) { e.ResultingStatus = "approved" },
		} {
			changed := last
			change(&changed)
			err := scriptedStore(t, member).verifyOwnershipTransferMemberships(t.Context(), records, map[int64]store.OwnershipTransferEvent{last.EventIndex: changed}, map[string]store.OwnershipTransferEvent{last.TransferID: last})
			if !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
		for _, head := range []store.OwnershipTransferEvent{{TransferID: "other"}, {TransferID: last.TransferID, EventIndex: 1}} {
			err := scriptedStore(t, member).verifyOwnershipTransferMemberships(t.Context(), records, map[int64]store.OwnershipTransferEvent{last.EventIndex: last}, map[string]store.OwnershipTransferEvent{head.TransferID: head})
			if !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
	})
	t.Run("invalid history and clocks", func(t *testing.T) {
		s := scriptedStore(t, begin, readSQL(events), identity, first.withColumn(14, expiresAtNextYear), rollback)
		if _, _, _, err := s.PrepareOwnershipTransfer(t.Context(), in, sign); !errors.Is(err, store.ErrOwnershipTransferClockBeforeHead) {
			t.Fatal(err)
		}
		s = scriptedStore(t, begin, readSQL(events), identity, first.withColumn(14, expiresAtNextYear), rollback)
		if _, _, _, err := s.AppendOwnershipTransferEvent(t.Context(), approve, sign); !errors.Is(err, store.ErrOwnershipTransferClockBeforeHead) {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			step    int
			changed sqlStep
			want    error
		}{
			{4, record.withColumn(12, "bad"), store.ErrInconsistentState},
			{5, prepared.withColumn(16, "2027-01-01"), store.ErrOwnershipTransferTransition},
		} {
			path := slices.Clone(approval[:8])
			path[tc.step] = tc.changed
			if _, _, _, err := scriptedStore(t, append(path, rollback)...).AppendOwnershipTransferEvent(t.Context(), approve, sign); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		}
		early := approve
		early.EffectiveDate = "2026-07-28"
		if _, _, _, err := scriptedStore(t, append(slices.Clone(approval[:8]), rollback)...).AppendOwnershipTransferEvent(t.Context(), early, sign); !errors.Is(err, store.ErrOwnershipTransferTransition) {
			t.Fatal(err)
		}
		later := complete
		later.EffectiveDate = "2026-07-30"
		if _, _, _, err := scriptedStore(t, append(slices.Clone(completion[:8]), rollback)...).AppendOwnershipTransferEvent(t.Context(), later, sign); !errors.Is(err, store.ErrOwnershipTransferTransition) {
			t.Fatal(err)
		}
		for _, failure := range []sqlStep{readSQL(events, nil), {match: events, iterationErr: sqlFailure}} {
			if _, err := scriptedStore(t, record, completed, failure).OwnershipTransfer(t.Context(), done.Record.TransferID); err == nil {
				t.Fatal("failed event read accepted")
			}
		}
		if _, err := scriptedStore(t, record, readSQL(states)).OwnershipTransfer(t.Context(), done.Record.TransferID); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		tx := scriptedTx(t, readSQL(membership, operatorAt), readSQL(membership, operatorAt))
		if err := ensureOperatorActionAfterOwnershipTransfer(t.Context(), tx, operatorAt); !errors.Is(err, store.ErrAcceptedAtBeforeHead) {
			t.Fatal(err)
		}
		if err := ensureOperatorActionAfterOwnershipTransfer(t.Context(), tx, expiresAt); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("completion clocks", func(t *testing.T) {
		n := 8 + len(claim)
		emptyHead := slices.Clone(completion[:n+2])
		emptyHead[n+1] = readSQL(head.match)
		if _, _, _, err := scriptedStore(t, append(emptyHead, sqlStep{match: "INSERT INTO ownership_transfer_events", err: sqlFailure}, rollback)...).AppendOwnershipTransferEvent(t.Context(), complete, sign); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
		late := operatorReceiptRead(head.match)
		late.rows[0][23] = complete.AcceptedAt
		for _, suffix := range [][]sqlStep{{readSQL("FROM ledger_entries", complete.AcceptedAt)}, {readSQL("FROM ledger_entries"), late}} {
			s := scriptedStore(t, slices.Concat(completion[:n], suffix, []sqlStep{rollback})...)
			if _, _, _, err := s.AppendOwnershipTransferEvent(t.Context(), complete, sign); !errors.Is(err, store.ErrOwnershipTransferClockBeforeHead) {
				t.Fatal(err)
			}
		}
	})
	t.Run("current claim", func(t *testing.T) {
		for _, suffix := range [][]sqlStep{{readSQL(claimStatusSQL)}, {claim[0], readSQL(claim[1].match)}, {claim[0], readSQL(claim[1].match, "other")}} {
			s := scriptedStore(t, slices.Concat(prefix, suffix, []sqlStep{rollback})...)
			if _, _, _, err := s.PrepareOwnershipTransfer(t.Context(), in, sign); !errors.Is(err, store.ErrOwnershipTransferClaimBoundary) {
				t.Fatal(err)
			}
		}
	})
}
