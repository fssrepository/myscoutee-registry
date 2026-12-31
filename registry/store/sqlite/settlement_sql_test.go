package sqlite

import (
	"crypto/ed25519"
	"database/sql/driver"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	settlementRevenue     = "FROM revenue_query_rows row"
	settlementMeasured    = "SUM(measured_weight)"
	settlementGroups      = "GROUP BY membership.group_id, profile.operator_name"
	settlementDeployments = "SELECT membership.group_id, membership.deployment_id"
	settlementLatest      = "SELECT settlement_id FROM settlements"
	settlementByID        = "FROM settlements s"
)

const (
	settlementHead         = 3
	settlementBoundary     = 4
	settlementTransferHead = 8
	settlementRevenueRows  = 9
	settlementWeightRows   = 10
	settlementRevision     = 13
)

func settlementAuditReads() []sqlStep {
	reads := settlementReads()
	return append([]sqlStep{reads[settlementBoundary], reads[settlementRevenueRows], reads[settlementTransferHead]},
		reads[settlementWeightRows:settlementRevision]...)
}

func settlementSigner(key ed25519.PrivateKey) store.SettlementSigner {
	return func(r store.SettlementRecord) ([]byte, error) {
		return ed25519.Sign(key, protocol.SettlementReceiptMessage(settlementReceipt(r, r.LedgerEntry.RegistryScope))), nil
	}
}

func settlementReads() []sqlStep {
	previous := protocol.Digest([]byte("previous"))
	return []sqlStep{
		{match: "BEGIN"}, readSQL(identityLookup, issuedAt), readSQL(finalizedLookup, "2026-07-26"),
		readSQL(ledgerLookup, 1, previous, issuedAt), readSQL("WHERE entry_type <>", 1, previous),
		readSQL("ORDER BY audit_index DESC"), readSQL("ORDER BY review_index DESC"),
		readSQL("ORDER BY eligibility_index DESC"), readSQL("ORDER BY event_index DESC"),
		readSQL(settlementRevenue, "2026-06-15", "actor", "batch", 1, previous, 10000),
		readSQL(settlementMeasured, 100), readSQL(settlementGroups, "group", "Group", 100),
		readSQL(settlementDeployments, "group", "actor"), readSQL(settlementLatest),
	}
}

func settlementInput() store.SettlementCalculationInput {
	return store.SettlementCalculationInput{RegistryScope: "scope", RegistryKeyID: "kid", Period: "2026-06", CurrencyCode: "EUR",
		FractionDigits: 2, BaseValuationMultiplierBasisPoints: 10000, CandidateSettlementID: "stl_" + strings.Repeat("a", 32), AcceptedAt: operatorAt}
}

func TestSettlementSQLInvalidRevenueDate(t *testing.T) {
	for _, period := range []string{"2026-1", "2026-02-30"} {
		t.Run(period, func(t *testing.T) {
			source := store.SettlementRevenueSource{RevenuePeriod: period, CommissionBasisMinor: 100}
			record := store.SettlementRecord{Period: "2026-06", RevenueSources: []store.SettlementRevenueSource{source}}
			if _, err := recomputeSettlementDerived(record, 0); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
			steps := settlementReads()[:settlementWeightRows]
			steps[settlementRevenueRows].rows[0][0] = period
			s := scriptedStore(t, append(steps, sqlStep{match: "ROLLBACK"})...)
			if _, _, err := s.CalculateSettlement(t.Context(), settlementInput(), nil); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
}

func settlementWrites() []sqlStep {
	steps := []sqlStep{writeSQL("INSERT INTO ledger_entries"), readSQL("WHERE ledger_index = ?", protocol.Digest([]byte("previous"))),
		writeSQL("INSERT INTO ledger_merkle_nodes"), writeSQL("INSERT INTO settlements"), writeSQL("INSERT INTO settlement_revenue_sources")}
	for range 12 {
		steps = append(steps, writeSQL("INSERT INTO settlement_ttm_months"))
	}
	return append(steps, writeSQL("INSERT INTO settlement_weight_sources"), writeSQL("INSERT INTO settlement_beneficiary_deployments"),
		writeSQL("INSERT INTO settlement_allocations"), writeSQL("INSERT INTO settlement_allocations"), sqlStep{match: "COMMIT"})
}

func settlementStored(r store.SettlementRecord) []sqlStep {
	e := r.LedgerEntry
	header := readSQL(settlementByID, r.SettlementID, r.Period, r.CurrencyCode, r.FractionDigits, r.Revision, r.SupersedesSettlementID,
		r.RulesetVersion, r.ValuationRulesetVersion, r.CommissionRateBasisPoints, r.BaseValuationMultiplierBasisPoints,
		r.RecentThreeMonthAverageMinor, r.PriorThreeMonthAverageMinor, r.EarlierThreeMonthAverageMinor, r.RecentGrowthBasisPoints,
		r.PriorGrowthBasisPoints, r.AccelerationBasisPoints, r.ValuationAdjustmentBasisPoints, r.EffectiveValuationMultiplierBasisPoints,
		r.CommissionBasisMinor, r.NetworkCommissionPoolMinor, r.TTMCommissionBasisMinor, r.TTMNetworkCommissionPoolMinor,
		r.IndicativeNetworkValueMinor, r.ThroughLedgerIndex, r.ThroughAuditIndex, r.ThroughReviewIndex, r.ThroughEligibilityIndex,
		r.LedgerHeadHash, r.AuditHeadHash, r.ReviewHeadHash, r.EligibilityHeadHash, r.SourceFingerprint, r.AllocationHash,
		r.SettlementHash, r.AcceptedAt, r.RegistryKeyID, r.ReceiptSignature,
		e.ProtocolVersion, e.RegistryScope, e.LedgerIndex, e.EntryType, e.DeploymentID, e.BatchID, e.Kind, e.Period, e.RulesetVersion,
		e.QualifiedMAUCount, e.BatchHash, e.PreviousEntryHash, e.EntryHash, e.AcceptedAt)
	allocations := readSQL("FROM settlement_allocations")
	for _, a := range r.Allocations {
		allocations.rows = append(allocations.rows, []driver.Value{a.BeneficiaryType, a.BeneficiaryID,
			a.Label, a.ShareNumerator, a.ShareDenominator, a.NetworkPoolAllocationMinor, a.IndicativeValueAllocationMinor})
	}
	months := readSQL("FROM settlement_ttm_months")
	for _, m := range r.TTMMonths {
		months.rows = append(months.rows, []driver.Value{m.Period, m.CommissionBasisMinor, m.NetworkCommissionPoolMinor})
	}
	return []sqlStep{header, allocations, readSQL("FROM settlement_revenue_sources", 0, "2026-06-15", "actor", "batch", 1,
		protocol.Digest([]byte("previous")), 10000), months, readSQL("FROM settlement_weight_sources", "group", "Group", 100),
		readSQL("FROM settlement_beneficiary_deployments", "group", "actor")}
}

func TestSettlementSQLSourceFailures(t *testing.T) {
	for _, tc := range []struct {
		name, match string
		replace     sqlStep
		want        error
	}{
		{"created later", identityLookup, readSQL(identityLookup, expiresAt), store.ErrAcceptedAtBeforeIdentity},
		{"finalized", finalizedLookup, readSQL(finalizedLookup, "2026-07-28"), store.ErrAcceptedAtFinalized},
		{"future head", ledgerLookup, readSQL(ledgerLookup, 1, "hash", expiresAt), store.ErrAcceptedAtBeforeHead},
		{"negative weight", settlementMeasured, readSQL(settlementMeasured, -1), store.ErrRevenueAggregateOverflow},
		{"malformed revenue", settlementRevenue, readSQL(settlementRevenue, nil), nil},
		{"malformed weight", settlementGroups, readSQL(settlementGroups, nil), nil},
		{"malformed member", settlementDeployments, readSQL(settlementDeployments, nil), nil},
		{"interrupted revenue", settlementRevenue, sqlStep{match: settlementRevenue, iterationErr: sqlFailure}, sqlFailure},
		{"interrupted weights", settlementGroups, sqlStep{match: settlementGroups, iterationErr: sqlFailure}, sqlFailure},
		{"interrupted members", settlementDeployments, sqlStep{match: settlementDeployments, iterationErr: sqlFailure}, sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := settlementReads()
			i := slices.IndexFunc(steps, func(s sqlStep) bool { return s.match == tc.match })
			steps[i] = tc.replace
			if tc.match == settlementMeasured {
				i = slices.IndexFunc(steps, func(s sqlStep) bool { return s.match == settlementDeployments })
			}
			steps = append(steps[:i+1], sqlStep{match: "ROLLBACK"})
			_, _, err := scriptedStore(t, steps...).CalculateSettlement(t.Context(), settlementInput(), nil)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || tc.want == nil && !strings.Contains(err.Error(), "scan") {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		name, month        string
		amount, multiplier int64
	}{
		{"monthly overflow", "2026-06-01", math.MaxInt64, 10000},
		{"annual overflow", "2026-05-01", math.MaxInt64, 10000},
		{"valuation overflow", "2026-05-01", math.MaxInt64 / 2, 30000},
		{"multiplier overflow", "2026-06-01", 1, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := settlementInput()
			input.BaseValuationMultiplierBasisPoints = tc.multiplier
			reads := settlementReads()
			revenue := reads[settlementRevenueRows]
			revenue.rows = append(revenue.rows, []driver.Value{tc.month, "other", "another", 1, "hash", tc.amount})
			s := scriptedStore(t, append(reads[:settlementRevenueRows], revenue, sqlStep{match: "ROLLBACK"})...)
			if _, _, err := s.CalculateSettlement(t.Context(), input, nil); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
				t.Fatal(err)
			}
			r := store.SettlementRecord{Period: input.Period, BaseValuationMultiplierBasisPoints: tc.multiplier,
				RevenueSources: []store.SettlementRevenueSource{{RevenuePeriod: "2026-06-15", CommissionBasisMinor: 10000},
					{RevenuePeriod: tc.month, CommissionBasisMinor: tc.amount}}}
			if _, err := recomputeSettlementDerived(r, 100); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
				t.Fatal(err)
			}
		})
	}
}

func TestSettlementSQLVerificationFailures(t *testing.T) {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	begin, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "ROLLBACK"}
	const ids = "FROM settlements ORDER BY ledger_index"
	const count = "SELECT COUNT(*) FROM ledger_entries"
	for name, steps := range map[string][]sqlStep{
		"begin":         {{match: "BEGIN", err: sqlFailure}},
		"list":          {begin, {match: ids, err: sqlFailure}, rollback},
		"invalid ID":    {begin, readSQL(ids, nil), rollback},
		"iteration":     {begin, {match: ids, iterationErr: sqlFailure}, rollback},
		"missing":       {begin, readSQL(ids, "id"), readSQL(settlementByID), rollback},
		"count":         {begin, readSQL(ids), {match: count, err: sqlFailure}, rollback},
		"orphan ledger": {begin, readSQL(ids), readSQL(count, 1), rollback},
		"commit":        {begin, readSQL(ids), readSQL(count, 0), {match: "COMMIT", err: sqlFailure}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := scriptedStore(t, steps...).VerifySettlements(t.Context(), key, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
}

func TestSettlementSQLReadFailures(t *testing.T) {
	stored := settlementStored(store.SettlementRecord{SettlementID: "first"})
	for _, step := range stored[1:] {
		t.Run(step.match, func(t *testing.T) {
			i := slices.IndexFunc(stored, func(s sqlStep) bool { return s.match == step.match })
			for _, fault := range []sqlStep{readSQL(step.match, nil), {match: step.match, iterationErr: sqlFailure}} {
				s := scriptedStore(t, append(slices.Clone(stored[:i]), fault)...)
				if _, err := s.Settlement(t.Context(), "first"); err == nil || fault.iterationErr != nil && !errors.Is(err, sqlFailure) ||
					fault.iterationErr == nil && !strings.Contains(err.Error(), "scan") {
					t.Fatal(err)
				}
			}
		})
	}
	const history = "FROM settlements settlement"
	query := store.SettlementHistoryQuery{Limit: 2}
	for _, steps := range [][]sqlStep{
		{{match: history, err: sqlFailure}}, {readSQL(history, nil)}, {{match: history, iterationErr: sqlFailure}},
		{readSQL(history, "missing"), readSQL(settlementByID)},
	} {
		if _, err := scriptedStore(t, steps...).SettlementHistory(t.Context(), query); err == nil {
			t.Fatal("partial history returned")
		}
	}
}

func TestSettlementSQLChainBoundary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int64
		hash  string
		steps []sqlStep
		valid bool
	}{
		{"empty", 0, protocol.ZeroHash, nil, true},
		{"nonzero", 0, "other", nil, false},
		{"missing", 1, "hash", []sqlStep{readSQL("FROM operator_audit_events")}, false},
		{"changed", 1, "hash", []sqlStep{readSQL("FROM operator_audit_events", "changed")}, false},
		{"matches", 1, "hash", []sqlStep{readSQL("FROM operator_audit_events", "hash")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifySettlementChainHash(t.Context(), scriptedTx(t, tc.steps...), "operator_audit_events", "audit_index", "audit_hash",
				tc.index, tc.hash, protocol.ZeroHash)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		})
	}
}
