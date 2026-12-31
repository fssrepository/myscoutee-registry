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

func frozenAmounts() sqlStep {
	const h = protocol.ZeroHash
	return readSQL("FROM exit_review_settlement_boundaries b", 0, frozenSettlementID, "EUR", 2, "2026-07", 1, 1, h, h, h, operatorAt, 125)
}

func TestExitSQLAllocationTransactions(t *testing.T) {
	f := eligibleReviewSQL(t)
	in := newContractAllocation(f.current)
	sign := func(event store.ExitAllocationEvent) ([]byte, error) {
		return ed25519.Sign(f.key, protocol.ExitAllocationEventReceiptMessage(exitAllocationProtocolEvent(event))), nil
	}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	const events = "FROM exit_allocation_events"
	const states = "FROM exit_allocation_state_rows"
	identity := readSQL(identityLookup, issuedAt)
	conflicts := readSQL("FROM ownership_transfer_state_rows state", 0)
	var record, source, currency, created, first, verified, second sqlStep
	var allocated, final store.ExitAllocation
	create := slices.Concat([]sqlStep{begin, readSQL(events), identity, readSQL(events), readSQL("FROM exit_allocations")}, f.reads(),
		[]sqlStep{readSQL("FROM ownership_transfer_events"), conflicts, frozenAmounts(),
			captureInsert("exit_allocations", 0, &record), captureInsert("exit_allocation_settlement_sources", 1, &source),
			captureInsert("exit_allocation_currency_allocations", 1, &currency), captureInsert("exit_allocation_events", 0, &first),
			captureInsert("exit_allocation_state_rows", 0, &created), commit})
	checkExitMutation(t, create, func(t *testing.T, s *Store) error {
		event, current, dup, err := s.CreateExitAllocation(t.Context(), in, sign)
		if err == nil {
			if dup || event.EventIndex != 1 || current.Status != protocol.ExitAllocationStatusRecorded || len(current.Events) != 1 ||
				len(current.Record.SettlementSources) != 1 || len(current.Record.CurrencyAllocations) != 1 {
				t.Fatal(event, current, dup)
			}
			got := current.Record.CurrencyAllocations[0]
			if got.AllocatedMinor != 125 || got.CurrencyCode != "EUR" || got.BeneficiaryID != in.BeneficiaryID {
				t.Fatal(got)
			}
			allocated = current
		}
		return err
	})
	approve := allocationVerification(allocated.Record)
	approval := slices.Concat([]sqlStep{begin, readSQL(events), identity, first, record, source, currency, created, first}, f.reads(),
		[]sqlStep{conflicts, frozenAmounts(), captureInsert("exit_allocation_events", 0, &second),
			captureInsert("exit_allocation_state_rows", 0, &verified), commit})
	checkExitMutation(t, approval, func(t *testing.T, s *Store) error {
		event, current, dup, err := s.VerifyExitAllocation(t.Context(), approve, sign)
		if err == nil {
			if dup || event.EventIndex != 2 || current.Status != protocol.ExitAllocationStatusVerifiedFinal || len(current.Events) != 2 || !reflect.DeepEqual(current.Record, allocated.Record) {
				t.Fatal(event, current, dup)
			}
			final = current
		}
		return err
	})
	bad := approve
	bad.PayloadHash = protocol.ZeroHash
	s := scriptedStore(t, append(slices.Clone(approval[:len(approval)-3]), rollback)...)
	if _, _, _, err := s.VerifyExitAllocation(t.Context(), bad, sign); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	history := sqlStep{match: events, rows: [][]driver.Value{first.rows[0], second.rows[0]}}
	reads := []sqlStep{record, source, currency, verified, history}
	for _, prior := range []sqlStep{first, second} {
		replay := slices.Concat([]sqlStep{begin, prior}, reads, []sqlStep{commit})
		checkExitMutation(t, replay, func(t *testing.T, s *Store) error {
			var current store.ExitAllocation
			var dup bool
			var err error
			if prior.rows[0][3] == protocol.ExitAllocationActionCreate {
				_, current, dup, err = s.CreateExitAllocation(t.Context(), in, sign)
			} else {
				_, current, dup, err = s.VerifyExitAllocation(t.Context(), approve, sign)
			}
			if err == nil && (!dup || !reflect.DeepEqual(current, final)) {
				t.Fatal(current, dup)
			}
			return err
		})
	}
	for _, i := range []int{2, 3, 6, 7, 8, 10} {
		row := slices.Clone(second.rows[0])
		row[i] = "other"
		s := scriptedStore(t, slices.Concat([]sqlStep{begin, readSQL(events, row...)}, reads, []sqlStep{rollback})...)
		if _, _, _, err := s.VerifyExitAllocation(t.Context(), approve, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{2, 8, 10, 11, 13, 17, 18, 19, 20} {
		row := slices.Clone(record.rows[0])
		row[i] = "other"
		s := scriptedStore(t, begin, first, readSQL(record.match, row...), source, currency, verified, history, rollback)
		if _, _, _, err := s.CreateExitAllocation(t.Context(), in, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	for _, i := range []int{3, 6} {
		row := slices.Clone(first.rows[0])
		row[i] = "other"
		s := scriptedStore(t, slices.Concat([]sqlStep{begin, readSQL(events, row...)}, reads, []sqlStep{rollback})...)
		if _, _, _, err := s.CreateExitAllocation(t.Context(), in, sign); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatal(i, err)
		}
	}
	pageRows := sqlStep{match: states, rows: [][]driver.Value{verified.rows[0], created.rows[0]}}
	query := store.ExitAllocationQuery{Limit: 1, Status: final.Status, BeforeEventIndex: 3, DecisionMode: in.DecisionMode}
	page, err := scriptedStore(t, pageRows, record, source, currency).ExitAllocations(t.Context(), query)
	if err != nil || page.NextEventIndex != 2 || len(page.Items) != 1 || !reflect.DeepEqual(page.Items[0].Record, final.Record) {
		t.Fatal(page, err)
	}
	for _, script := range [][]sqlStep{{{match: states, err: sqlFailure}}, {{match: states, iterationErr: sqlFailure}}, {readSQL(states, nil)}, {pageRows, readSQL(record.match)}} {
		if _, err := scriptedStore(t, script...).ExitAllocations(t.Context(), query); err == nil {
			t.Fatal("failed allocation page accepted")
		}
	}
	t.Run("allocation history and clocks", func(t *testing.T) {
		late := first.withColumn(12, expiresAtNextYear)
		s := scriptedStore(t, begin, readSQL(events), identity, late, rollback)
		if _, _, _, err := s.CreateExitAllocation(t.Context(), in, sign); !errors.Is(err, store.ErrExitAllocationClockBeforeHead) {
			t.Fatal(err)
		}
		s = scriptedStore(t, begin, readSQL(events), identity, late, rollback)
		if _, _, _, err := s.VerifyExitAllocation(t.Context(), approve, sign); !errors.Is(err, store.ErrExitAllocationClockBeforeHead) {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			step    int
			changed sqlStep
			cut     int
			want    error
		}{
			{7, created.withColumn(17, "verify"), 9, store.ErrExitAllocationTransition},
			{4, record.withColumn(16, "other"), len(approval) - 4, store.ErrExitAllocationTransferBoundary},
			{4, record.withColumn(12, 15), len(approval) - 4, store.ErrExitAllocationTransferBoundary},
			{5, source.withColumn(10, 126), len(approval) - 3, store.ErrExitAllocationConservation},
			{6, currency.withColumn(4, 126), len(approval) - 3, store.ErrExitAllocationConservation},
		} {
			path := slices.Clone(approval[:tc.cut])
			path[tc.step] = tc.changed
			if _, _, _, err := scriptedStore(t, append(path, rollback)...).VerifyExitAllocation(t.Context(), approve, sign); !errors.Is(err, tc.want) {
				t.Fatal(tc.step, err)
			}
		}
		for _, failure := range []sqlStep{readSQL(events, nil), {match: events, iterationErr: sqlFailure}} {
			if _, err := scriptedStore(t, record, source, currency, created, failure).ExitAllocation(t.Context(), in.CandidateAllocationID); err == nil {
				t.Fatal("failed event read accepted")
			}
		}
		if _, err := scriptedStore(t, record, source, currency, readSQL(states)).ExitAllocation(t.Context(), in.CandidateAllocationID); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	})
	t.Run("audit", func(t *testing.T) {
		check := func(steps ...sqlStep) error {
			return scriptedStore(t, steps...).VerifyExitAllocations(t.Context(), f.key.Public().(ed25519.PublicKey), "kid", "scope")
		}
		projected := sqlStep{match: states, rows: [][]driver.Value{created.rows[0], verified.rows[0]}}
		script := []sqlStep{begin, record, source, currency, f.record, f.member, f.settlement, readSQL(f.event.match, f.event.rows[1]...),
			frozenAmounts(), readSQL("FROM ranked state", 0), readSQL("FROM ownership_transfers transfer", 0), history, projected, rollback}
		if err := check(script...); err != nil {
			t.Fatal(err)
		}
		dup := sqlStep{match: record.match, rows: [][]driver.Value{record.rows[0], record.rows[0]}}
		if err := check(slices.Concat([]sqlStep{begin, dup}, script[2:11], script[2:11], []sqlStep{rollback})...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "duplicated") {
			t.Fatal(err)
		}
		altered := allocated.Record
		altered.CurrencyAllocations = slices.Clone(altered.CurrencyAllocations)
		altered.CurrencyAllocations[0].AllocatedMinor++
		altered.CurrencyAllocationHash = protocol.ExitAllocationCurrencyHash(exitAllocationProtocolCurrencies(altered.CurrencyAllocations))
		altered.RecordHash = protocol.Digest(protocol.ExitAllocationRecordHashMessage(exitAllocationProtocolRecord(altered)))
		wrong := slices.Clone(script[:9])
		wrong[1] = record.withColumn(24, altered.CurrencyAllocationHash).withColumn(26, altered.RecordHash)
		wrong[3] = currency.withColumn(4, 126)
		if err := check(append(wrong, rollback)...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "reproduce") {
			t.Fatal(err)
		}
		reject := func(index int, replacement sqlStep) {
			t.Helper()
			steps := append(slices.Clone(script[:index]), replacement)
			// Base metadata is checked after loading the two sets of child rows.
			if index == 1 {
				steps = append(steps, script[index+1:4]...)
			}
			if index == 4 {
				steps = append(steps, script[5:7]...)
			}
			if err := check(append(steps, rollback)...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatalf("step %d: %v", index, err)
			}
		}
		for _, i := range []int{2, 3, 11} {
			reject(i, readSQL(script[i].match, nil))
			reject(i, sqlStep{match: script[i].match, iterationErr: sqlFailure})
		}
		for i, changes := range map[int]map[int]driver.Value{
			1:  {1: "bad", 21: 2, 22: protocol.ZeroHash, 23: 2, 24: protocol.ZeroHash, 26: protocol.ZeroHash},
			4:  {3: "other", 4: "other", 5: "other", 24: "other"},
			7:  {3: "other", 4: "other", 13: "other", 9: "other", 14: "2099-01-01T00:00:00Z"},
			8:  {11: 126},
			9:  {0: 1},
			10: {0: 1},
		} {
			for col, value := range changes {
				row := slices.Clone(script[i].rows[0])
				row[col] = value
				reject(i, readSQL(script[i].match, row...))
			}
		}
		for index, changes := range []map[int]driver.Value{
			{3: "unknown", 4: "bad", 5: "bad", 6: "", 7: "other", 8: protocol.Digest([]byte("other")), 9: "", 10: protocol.ZeroHash, 12: "2099-01-01T00:00:00Z", 14: protocol.Digest([]byte("previous")), 15: protocol.ZeroHash, 18: []byte("invalid")},
			{3: protocol.ExitAllocationActionCreate, 4: "bad", 5: "bad", 9: first.rows[0][9], 12: issuedAt, 14: protocol.ZeroHash},
		} {
			for col, value := range changes {
				rows := slices.Clone(history.rows)
				rows[index] = slices.Clone(rows[index])
				rows[index][col] = value
				reject(11, sqlStep{match: events, rows: rows})
			}
		}
		third := slices.Clone(second.rows[0])
		third[0], third[9], third[13] = 3, "another-key", second.rows[0][15]
		reject(11, sqlStep{match: events, rows: [][]driver.Value{first.rows[0], second.rows[0], third}})
		for i, step := range script[:len(script)-1] {
			failed := append(slices.Clone(script[:i]), sqlStep{match: step.match, err: sqlFailure})
			if i > 0 {
				failed = append(failed, rollback)
			}
			if err := check(failed...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(i, err)
			}
		}
		for _, bad := range []sqlStep{readSQL(states), readSQL(states, nil), {match: states, iterationErr: sqlFailure}, pageRows,
			{match: states, rows: [][]driver.Value{created.rows[0], created.rows[0]}}, {match: states, rows: append(projected.rows, created.rows[0])}} {
			replay := slices.Clone(script)
			replay[len(script)-2] = bad
			if err := check(replay...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(bad, err)
			}
		}
	})
}

func TestExitSQLAllocationSources(t *testing.T) {
	f := eligibleReviewSQL(t)
	const at = "2026-07-29T00:00:03Z"
	valid := frozenAmounts()
	reject := func(review store.ExitReview, step sqlStep, want error) {
		t.Helper()
		_, _, err := deriveExitAllocationRowsTx(t.Context(), scriptedTx(t, step), review, at, "contract", "recipient")
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	reject(f.current, readSQL(valid.match, nil), nil)
	reject(f.current, sqlStep{match: valid.match, iterationErr: sqlFailure}, sqlFailure)
	reject(f.current, readSQL(valid.match), store.ErrExitAllocationConservation)
	reject(f.current, sqlStep{match: valid.match, rows: [][]driver.Value{valid.rows[0], valid.rows[0]}}, store.ErrExitAllocationConservation)
	for i, v := range map[int]driver.Value{0: 2, 1: "other", 2: "USD", 3: 10, 4: "other", 5: 9, 6: 9, 7: "bad", 8: "bad", 9: "bad", 11: -1} {
		bad := frozenAmounts()
		bad.rows[0][i] = v
		reject(f.current, bad, store.ErrExitAllocationConservation)
	}
	future := frozenAmounts()
	future.rows[0][10] = "2026-08-01T00:00:00Z"
	reject(f.current, future, store.ErrExitAllocationClockBeforeHead)
	other := f.current.Record.Settlements[0]
	other.SettlementID = "stl_" + strings.Repeat("b", 32)
	other.BoundaryOrder = 1
	f.current.Record.Settlements = append(f.current.Record.Settlements, other)
	for i, v := range map[int]driver.Value{3: 3, 11: protocol.SettlementMaximumSafeMinor} {
		row := slices.Clone(valid.rows[0])
		row[0], row[1], row[i] = 1, other.SettlementID, v
		reject(f.current, sqlStep{match: valid.match, rows: [][]driver.Value{valid.rows[0], row}}, store.ErrExitAllocationConservation)
	}
}
