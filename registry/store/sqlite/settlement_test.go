package sqlite

import (
	"crypto/ed25519"
	"database/sql/driver"
	"errors"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestSettlementTTMPoolRoundsOnceAfterAggregate(t *testing.T) {
	periodStart, err := time.Parse("2006-01", "2026-06")
	if err != nil {
		t.Fatalf("parse settlement period: %v", err)
	}
	record := store.SettlementRecord{
		Period:                             "2026-06",
		BaseValuationMultiplierBasisPoints: protocol.SettlementDefaultValuationMultiplierBasisPoints,
	}
	for offset := -11; offset <= 0; offset++ {
		record.RevenueSources = append(
			record.RevenueSources,
			store.SettlementRevenueSource{
				RevenuePeriod: periodStart.
					AddDate(0, offset, 0).
					Format("2006-01-02"),
				CommissionBasisMinor: 19,
			},
		)
	}
	recomputed, err := recomputeSettlementDerived(record, 0)
	if err != nil {
		t.Fatalf("recompute TTM settlement: %v", err)
	}
	if recomputed.TTMCommissionBasisMinor != 228 ||
		recomputed.TTMNetworkCommissionPoolMinor != 11 {
		t.Fatalf(
			"TTM basis/pool = %d/%d, want 228/11",
			recomputed.TTMCommissionBasisMinor,
			recomputed.TTMNetworkCommissionPoolMinor,
		)
	}
	var monthlyPoolSum int64
	for _, month := range recomputed.TTMMonths {
		monthlyPoolSum += month.NetworkCommissionPoolMinor
	}
	if monthlyPoolSum != 0 {
		t.Fatalf(
			"per-month audit pools unexpectedly sum to %d, want 0",
			monthlyPoolSum,
		)
	}
}

func TestSettlementValuationUsesThreeConsecutiveWindowsAndAcceleration(t *testing.T) {
	months := make([]store.SettlementTTMMonth, 12)
	for index := range months {
		months[index].Period = "test"
	}
	for index := 3; index <= 5; index++ {
		months[index].CommissionBasisMinor = 100
	}
	for index := 6; index <= 8; index++ {
		months[index].CommissionBasisMinor = 120
	}
	for index := 9; index <= 11; index++ {
		months[index].CommissionBasisMinor = 180
	}

	earlier, prior, recent := settlementThreeMonthAverages(months)
	if earlier != 100 || prior != 120 || recent != 180 {
		t.Fatalf(
			"three-month averages = (%d, %d, %d), want (100, 120, 180)",
			earlier,
			prior,
			recent,
		)
	}
	priorGrowth := settlementGrowthBasisPoints(earlier, prior)
	recentGrowth := settlementGrowthBasisPoints(prior, recent)
	acceleration := clampInt64(
		recentGrowth-priorGrowth,
		protocol.SettlementMinimumAccelerationBasisPoints,
		protocol.SettlementMaximumAccelerationBasisPoints,
	)
	adjustment := clampInt64(
		recentGrowth/protocol.SettlementAccelerationAdjustmentDivisor+
			acceleration/protocol.SettlementAccelerationAdjustmentDivisor,
		protocol.SettlementMinimumValuationAdjustmentBasisPoints,
		protocol.SettlementMaximumValuationAdjustmentBasisPoints,
	)
	effective, ok := multiplyBasisPoints(
		protocol.SettlementDefaultValuationMultiplierBasisPoints,
		10_000+adjustment,
	)
	if !ok {
		t.Fatal("bounded effective valuation multiplier overflowed")
	}
	if priorGrowth != 2_000 ||
		recentGrowth != 5_000 ||
		acceleration != 3_000 ||
		adjustment != 2_000 ||
		effective != 36_000 {
		t.Fatalf(
			"valuation motion = prior %d, recent %d, acceleration %d, adjustment %d, effective %d",
			priorGrowth,
			recentGrowth,
			acceleration,
			adjustment,
			effective,
		)
	}
}

func TestSettlementGrowthZeroWindowsAndSingleSpikeAreBounded(t *testing.T) {
	tests := []struct {
		name     string
		previous int64
		current  int64
		want     int64
	}{
		{"both zero", 0, 0, 0},
		{"zero to positive", 0, 1, protocol.SettlementMaximumGrowthBasisPoints},
		{"positive to zero", 1, 0, protocol.SettlementMinimumGrowthBasisPoints},
		{"large positive spike", 1, 1_000_000, protocol.SettlementMaximumGrowthBasisPoints},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if got := settlementGrowthBasisPoints(
				testCase.previous,
				testCase.current,
			); got != testCase.want {
				t.Fatalf("growth = %d, want %d", got, testCase.want)
			}
		})
	}

	adjustment := clampInt64(
		protocol.SettlementMaximumGrowthBasisPoints/
			protocol.SettlementAccelerationAdjustmentDivisor+
			protocol.SettlementMaximumAccelerationBasisPoints/
				protocol.SettlementAccelerationAdjustmentDivisor,
		protocol.SettlementMinimumValuationAdjustmentBasisPoints,
		protocol.SettlementMaximumValuationAdjustmentBasisPoints,
	)
	effective, ok := multiplyBasisPoints(
		protocol.SettlementDefaultValuationMultiplierBasisPoints,
		10_000+adjustment,
	)
	if !ok ||
		adjustment != protocol.SettlementMaximumValuationAdjustmentBasisPoints ||
		effective != 37_500 {
		t.Fatalf(
			"single-spike bound = adjustment %d, effective %d, ok %t",
			adjustment,
			effective,
			ok,
		)
	}
}

func TestSettlementLargestRemainderConservesAndUsesStableIDTieBreak(t *testing.T) {
	ratios := []settlementRatio{
		{
			beneficiaryType: protocol.SettlementBeneficiaryOperator,
			beneficiaryID:   "operator-b",
			ratio:           big.NewRat(1, 2),
		},
		{
			beneficiaryType: protocol.SettlementBeneficiaryOperator,
			beneficiaryID:   "operator-a",
			ratio:           big.NewRat(1, 2),
		},
	}
	values, err := largestRemainder(ratios, 1)
	if err != nil {
		t.Fatalf("allocate tied remainder: %v", err)
	}
	if !reflect.DeepEqual(values, []int64{0, 1}) {
		t.Fatalf("tied remainder allocation = %v, want [0 1]", values)
	}

	weighted, err := settlementRatios(
		[]store.SettlementWeightSource{
			{BeneficiaryID: "operator-a", Label: "A", Weight: 1},
			{BeneficiaryID: "operator-b", Label: "B", Weight: 1},
		},
		protocol.FounderContributionUnits*settlementWeightMonths,
	)
	if err != nil {
		t.Fatalf("derive settlement ratios: %v", err)
	}
	allocations, err := allocateSettlementAmounts(weighted, 5, 101)
	if err != nil {
		t.Fatalf("allocate settlement totals: %v", err)
	}
	var poolTotal, valueTotal int64
	for _, allocation := range allocations {
		poolTotal += allocation.NetworkPoolAllocationMinor
		valueTotal += allocation.IndicativeValueAllocationMinor
	}
	if poolTotal != 5 || valueTotal != 101 {
		t.Fatalf(
			"allocation conservation = pool %d/5, value %d/101",
			poolTotal,
			valueTotal,
		)
	}
}

func TestSettlementUsesExplicitReserveWithoutEligibleOperators(t *testing.T) {
	ratios, err := settlementRatios(
		nil,
		protocol.FounderContributionUnits*settlementWeightMonths,
	)
	if err != nil {
		t.Fatalf("derive reserve ratios: %v", err)
	}
	if len(ratios) != 2 ||
		ratios[0].beneficiaryType != protocol.SettlementBeneficiaryFounder ||
		ratios[0].ratio.Cmp(big.NewRat(1, 2)) != 0 ||
		ratios[1].beneficiaryType != protocol.SettlementBeneficiaryReserve ||
		ratios[1].ratio.Cmp(big.NewRat(1, 2)) != 0 {
		t.Fatalf("reserve ratios = %+v", ratios)
	}
}

func TestSettlementCalculationRollbackAndReplay(t *testing.T) {
	ctx := t.Context()
	input := settlementInput()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sign := settlementSigner(key)
	reads := settlementReads()
	rollback := sqlStep{match: "ROLLBACK"}
	bad := input
	bad.Period = "2026-13"
	if _, _, err := scriptedStore(t, append(slices.Clone(reads[:settlementRevenueRows]), rollback)...).CalculateSettlement(ctx, bad, sign); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	bad = input
	bad.BaseValuationMultiplierBasisPoints = 0
	if _, _, err := scriptedStore(t, append(slices.Clone(reads[:settlementWeightRows]), rollback)...).CalculateSettlement(ctx, bad, sign); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
		t.Fatal(err)
	}
	unavailable := errors.New("signer unavailable")
	offline := func(store.SettlementRecord) ([]byte, error) { return nil, unavailable }
	if _, _, err := scriptedStore(t, append(slices.Clone(reads), rollback)...).CalculateSettlement(ctx, input, offline); !errors.Is(err, unavailable) {
		t.Fatal(err)
	}
	steps := slices.Concat(reads, settlementWrites())
	checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
		r, dup, err := s.CalculateSettlement(t.Context(), input, sign)
		if dup || r.SettlementID != "" {
			t.Fatal("failed settlement returned a receipt")
		}
		return err
	})
	if _, err := scriptedStore(t, readSQL(settlementByID)).Settlement(ctx, input.CandidateSettlementID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	first, dup, err := scriptedStore(t, steps...).CalculateSettlement(ctx, input, sign)
	if err != nil || dup || first.Revision != 1 || first.NetworkCommissionPoolMinor != 500 || len(first.Allocations) != 2 ||
		first.LedgerEntry.LedgerIndex != 2 || first.TTMCommissionBasisMinor != 10000 || len(first.TTMMonths) != 12 {
		t.Fatal(first, dup, err)
	}
	input.CandidateSettlementID = "stl_" + strings.Repeat("b", 32)
	reads[settlementRevision] = readSQL(settlementLatest, first.SettlementID)
	reads[settlementHead] = readSQL(ledgerLookup, first.LedgerEntry.LedgerIndex, first.LedgerEntry.EntryHash, first.AcceptedAt)
	stored := settlementStored(first)
	replay := slices.Concat(reads, stored, []sqlStep{{match: "COMMIT"}})
	retry, dup, err := scriptedStore(t, replay...).CalculateSettlement(ctx, input, offline)
	if err != nil || !dup || !reflect.DeepEqual(retry, first) {
		t.Fatal(err, dup, retry)
	}
	checkTransactionFailures(t, replay, func(t *testing.T, s *Store) error {
		_, _, err := s.CalculateSettlement(t.Context(), input, offline)
		return err
	})
	// Changing a source parameter creates a new revision. Ledger entry 3
	// starts a subtree and needs no internal Merkle node yet.
	revised := input
	revised.BaseValuationMultiplierBasisPoints++
	writes := settlementWrites()
	next, dup, err := scriptedStore(t, slices.Concat(reads, stored, writes[:1], writes[3:])...).CalculateSettlement(ctx, revised, sign)
	if err != nil || dup || next.Revision != 2 || next.SupersedesSettlementID != first.SettlementID {
		t.Fatal(next.Revision, dup, err)
	}
	// The audit replays the original revenue and membership inputs at their pinned boundary.
	audit := slices.Concat([]sqlStep{{match: "BEGIN"}, readSQL("FROM settlements ORDER BY ledger_index", first.SettlementID)}, stored,
		settlementAuditReads(), []sqlStep{readSQL("SELECT COUNT(*) FROM ledger_entries", 1), {match: "COMMIT"}})
	if err := scriptedStore(t, audit...).VerifySettlements(ctx, key.Public().(ed25519.PublicKey), input.RegistryKeyID, input.RegistryScope); err != nil {
		t.Fatal(err)
	}
	replayChain := func(valid bool, records ...store.SettlementRecord) error {
		ids := readSQL("FROM settlements ORDER BY ledger_index")
		for _, r := range records {
			ids.rows = append(ids.rows, []driver.Value{r.SettlementID})
		}
		script := []sqlStep{{match: "BEGIN"}, ids}
		for _, r := range records {
			script = slices.Concat(script, settlementStored(signedSettlementFixture(t, key, r)), settlementAuditReads())
		}
		if valid {
			script = append(script, readSQL("SELECT COUNT(*) FROM ledger_entries", len(records)), sqlStep{match: "COMMIT"})
		} else {
			script = append(script, rollback)
		}
		return scriptedStore(t, script...).VerifySettlements(ctx, key.Public().(ed25519.PublicKey), input.RegistryKeyID, input.RegistryScope)
	}
	if err := replayChain(false, next); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	if err := replayChain(true, first, next); err != nil {
		t.Fatal(err)
	}
	next.SupersedesSettlementID = "stl_" + strings.Repeat("c", 32)
	if err := replayChain(false, first, next); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	first.SupersedesSettlementID = next.SettlementID
	if err := replayChain(false, first); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	broken := append(slices.Clone(audit[:2]), stored...)
	broken[2] = broken[2].withColumn(35, "other")
	if err := scriptedStore(t, append(broken, rollback)...).VerifySettlements(ctx, key.Public().(ed25519.PublicKey), input.RegistryKeyID, input.RegistryScope); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}

}

func TestSettlementHistoryCursorAndFilters(t *testing.T) {
	const history = "FROM settlements settlement"
	query := store.SettlementHistoryQuery{FromPeriod: "2026-06", ThroughPeriod: "2026-06", Limit: 1}
	record := store.SettlementRecord{Period: "2026-06", CurrencyCode: "EUR", SettlementID: "first", Revision: 1,
		Allocations: []protocol.SettlementAllocation{{BeneficiaryID: "founder"}, {BeneficiaryID: "group", NetworkPoolAllocationMinor: 75}}}
	ids := sqlStep{match: history, rows: [][]driver.Value{{"first"}, {"second"}}}
	t.Run("more than one settlement per page", func(t *testing.T) {
		q := query
		q.Limit = 2
		multiple := sqlStep{match: history, rows: [][]driver.Value{{"first"}, {"second"}, {"third"}}}
		second := record
		second.SettlementID = "second"
		page, err := scriptedStore(t, slices.Concat([]sqlStep{multiple}, settlementStored(record), settlementStored(second))...).SettlementHistory(t.Context(), q)
		if err != nil || len(page.Items) != 4 || page.NextAfterSettlementID != "second" {
			t.Fatal(page, err)
		}
	})
	for i, code := range []string{"EUR", "JPY"} {
		if i == 1 {
			ids = readSQL(history, "second")
			ids.check = func(t *testing.T, args []driver.NamedValue) {
				if len(args) != 6 || args[2].Value != "2026-06" || args[3].Value != "2026-06" || args[4].Value != "first" || args[5].Value != int64(2) {
					t.Fatal(args)
				}
			}
			record.CurrencyCode = code
			record.SettlementID = "second"
		}
		s := scriptedStore(t, append([]sqlStep{ids}, settlementStored(record)...)...)
		page, err := s.SettlementHistory(t.Context(), query)
		if err != nil || len(page.Items) != 2 || page.Items[0].CurrencyCode != code || (page.NextAfterPeriod != "") != (i == 0) {
			t.Fatal(page, err)
		}
		query.AfterPeriod, query.AfterSettlementID = page.NextAfterPeriod, page.NextAfterSettlementID
	}
	query = store.SettlementHistoryQuery{Period: "2026-06", CurrencyCode: "JPY", IncludeSuperseded: true, Limit: 2}
	for _, actor := range []string{"", "actor", "unrelated"} {
		query.DeploymentID = actor
		ids = readSQL(history, "second")
		ids.check = func(t *testing.T, args []driver.NamedValue) {
			if args[0].Value != query.Period || args[1].Value != query.CurrencyCode || actor != "" && args[2].Value != actor {
				t.Fatal(args)
			}
		}
		page, err := scriptedStore(t, append([]sqlStep{ids}, settlementStored(record)...)...).SettlementHistory(t.Context(), query)
		if err != nil || len(page.Items) != map[string]int{"": 2, "actor": 1, "unrelated": 0}[actor] {
			t.Fatal(page, err)
		}
		if actor == "actor" && (page.Items[0].BeneficiaryID != "group" || page.Items[0].NetworkPoolAllocationMinor != 75) {
			t.Fatal(page)
		}
	}
}

func TestSettlementBounds(t *testing.T) {
	if got := settlementGrowthBasisPoints(1, math.MinInt64); got != protocol.SettlementMinimumGrowthBasisPoints {
		t.Fatal(got)
	}
	if got := clampInt64(-12, -10, 10); got != -10 {
		t.Fatal(got)
	}
	reads := settlementReads()[:settlementRevision]
	reads[settlementRevenueRows] = reads[settlementRevenueRows].withColumn(5, protocol.SettlementMaximumSafeMinor+1)
	if _, _, err := scriptedStore(t, append(reads, sqlStep{match: "ROLLBACK"})...).CalculateSettlement(t.Context(), settlementInput(), nil); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
		t.Fatal(err)
	}

	for _, weight := range []int64{-1, math.MaxInt64} {
		if _, err := settlementRatios(nil, weight); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
			t.Fatal(weight, err)
		}
	}
	if _, err := settlementRatios([]store.SettlementWeightSource{{Weight: math.MaxInt64}, {Weight: 1}}, 1); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
		t.Fatal(err)
	}
	ratios, err := settlementRatios([]store.SettlementWeightSource{{BeneficiaryID: "b", Weight: 1}, {BeneficiaryID: "a", Weight: 2}}, math.MaxInt64/2)
	if err != nil || len(ratios) != 3 || ratios[0].ratio.Cmp(big.NewRat(1, 10)) != 0 || ratios[1].beneficiaryID != "a" {
		t.Fatal(ratios, err)
	}
	for _, v := range [][2]int64{{-1, 1}, {1, -1}} {
		if _, ok := multiplyBasisPoints(v[0], v[1]); ok {
			t.Fatal(v)
		}
		if _, err := allocateSettlementAmounts(ratios, v[0], v[1]); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(v, err)
		}
	}
	if _, ok := multiplyBasisPoints(math.MaxInt64, 10001); ok {
		t.Fatal("overflow accepted")
	}
	if _, err := largestRemainder([]settlementRatio{{ratio: big.NewRat(2, 1)}}, math.MaxInt64); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
		t.Fatal(err)
	}
	for _, share := range []*big.Rat{big.NewRat(2, 1), big.NewRat(1, 3)} {
		if _, err := largestRemainder([]settlementRatio{{ratio: share}}, 100); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(share, err)
		}
	}
	if a, b, c := settlementThreeMonthAverages(nil); a != 0 || b != 0 || c != 0 {
		t.Fatal(a, b, c)
	}
	if got := settlementGrowthBasisPoints(1, math.MaxInt64); got != protocol.SettlementMaximumGrowthBasisPoints {
		t.Fatal(got)
	}
}
