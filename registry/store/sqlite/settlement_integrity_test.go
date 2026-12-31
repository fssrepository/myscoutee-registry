package sqlite

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestSettlementVerificationRejectsInconsistentRecord(t *testing.T) {
	ctx := t.Context()
	input := settlementInput()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s := scriptedStore(t, slices.Concat(settlementReads(), settlementWrites())...)
	valid, _, err := s.CalculateSettlement(ctx, input, settlementSigner(key))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(record store.SettlementRecord, steps ...sqlStep) error {
		return s.verifySettlementRecordTx(ctx, scriptedTx(t, steps...), record, key.Public().(ed25519.PublicKey), input.RegistryKeyID, input.RegistryScope)
	}
	sources := settlementAuditReads()
	if err := verify(valid, sources...); err != nil {
		t.Fatal(err)
	}
	for i, step := range sources {
		script := append(slices.Clone(sources[:i]), sqlStep{match: step.match, err: sqlFailure})
		if err := verify(valid, script...); err == nil || !strings.Contains(err.Error(), sqlFailure.Error()) {
			t.Fatal(step.match, err)
		}
	}
	for i := range sources {
		if sources[i].match == "ORDER BY event_index DESC" {
			continue
		}
		script := slices.Clone(sources)
		if i == 0 {
			script = []sqlStep{readSQL(sources[i].match)}
		} else if sources[i].match == settlementMeasured {
			script[i] = readSQL(settlementMeasured, 0)
		} else {
			script[i] = readSQL(sources[i].match)
		}
		if err := verify(valid, script...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(sources[i].match, err)
		}
	}
	for name, change := range map[string]func(*store.SettlementRecord){
		"SettlementID":                                  func(r *store.SettlementRecord) { r.SettlementID = "" },
		"Period":                                        func(r *store.SettlementRecord) { r.Period = "" },
		"CurrencyCode":                                  func(r *store.SettlementRecord) { r.CurrencyCode = "" },
		"RulesetVersion":                                func(r *store.SettlementRecord) { r.RulesetVersion = "" },
		"ValuationRulesetVersion":                       func(r *store.SettlementRecord) { r.ValuationRulesetVersion = "" },
		"RegistryKeyID":                                 func(r *store.SettlementRecord) { r.RegistryKeyID = "" },
		"AcceptedAt":                                    func(r *store.SettlementRecord) { r.AcceptedAt = "" },
		"LedgerEntry.ProtocolVersion":                   func(r *store.SettlementRecord) { r.LedgerEntry.ProtocolVersion = "" },
		"LedgerEntry.RegistryScope":                     func(r *store.SettlementRecord) { r.LedgerEntry.RegistryScope = "" },
		"LedgerEntry.EntryType":                         func(r *store.SettlementRecord) { r.LedgerEntry.EntryType = "" },
		"LedgerEntry.BatchID":                           func(r *store.SettlementRecord) { r.LedgerEntry.BatchID = "" },
		"LedgerEntry.Kind":                              func(r *store.SettlementRecord) { r.LedgerEntry.Kind = "" },
		"LedgerEntry.Period":                            func(r *store.SettlementRecord) { r.LedgerEntry.Period = "" },
		"LedgerEntry.RulesetVersion":                    func(r *store.SettlementRecord) { r.LedgerEntry.RulesetVersion = "" },
		"LedgerEntry.BatchHash":                         func(r *store.SettlementRecord) { r.LedgerEntry.BatchHash = "" },
		"LedgerEntry.AcceptedAt":                        func(r *store.SettlementRecord) { r.LedgerEntry.AcceptedAt = "" },
		"AllocationHash":                                func(r *store.SettlementRecord) { r.AllocationHash = "" },
		"SourceFingerprint":                             func(r *store.SettlementRecord) { r.SourceFingerprint = "" },
		"LedgerEntry.DeploymentID":                      func(r *store.SettlementRecord) { r.LedgerEntry.DeploymentID = "unexpected" },
		"FractionDigits":                                func(r *store.SettlementRecord) { r.FractionDigits++ },
		"CommissionRateBasisPoints":                     func(r *store.SettlementRecord) { r.CommissionRateBasisPoints++ },
		"LedgerEntry.QualifiedMAUCount":                 func(r *store.SettlementRecord) { r.LedgerEntry.QualifiedMAUCount++ },
		"NetworkCommissionPoolMinor":                    func(r *store.SettlementRecord) { r.NetworkCommissionPoolMinor++ },
		"IndicativeNetworkValueMinor":                   func(r *store.SettlementRecord) { r.IndicativeNetworkValueMinor++ },
		"CommissionBasisMinor":                          func(r *store.SettlementRecord) { r.CommissionBasisMinor = -1 },
		"Allocations[0].NetworkPoolAllocationMinor":     func(r *store.SettlementRecord) { r.Allocations[0].NetworkPoolAllocationMinor = -1 },
		"Allocations[0].IndicativeValueAllocationMinor": func(r *store.SettlementRecord) { r.Allocations[0].IndicativeValueAllocationMinor = -1 },
		"BaseValuationMultiplierBasisPoints":            func(r *store.SettlementRecord) { r.BaseValuationMultiplierBasisPoints = 0 },
		"ReceiptSignature":                              func(r *store.SettlementRecord) { r.ReceiptSignature = nil },

		"high multiplier": func(r *store.SettlementRecord) {
			r.BaseValuationMultiplierBasisPoints = protocol.SettlementMaximumBaseValuationMultiplierBasisPoints + 1
		},
		"mismatched receipt": func(r *store.SettlementRecord) {
			r.SettlementHash = protocol.ZeroHash
			r.LedgerEntry.BatchHash = r.SettlementHash
		},
	} {
		record := valid
		record.Allocations = slices.Clone(valid.Allocations)
		change(&record)
		if err := verify(record); !errors.Is(err, store.ErrInconsistentState) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExitAllocationRecordBoundaries(t *testing.T) {
	f, freeze := newExitFixture(t)
	f.finalizeExitDate(t, "EUR", "JPY")
	review := f.verifiedExit(t, freeze)
	_, allocation, _, err := f.store.CreateExitAllocation(t.Context(), newContractAllocation(review), f.signAllocation)
	if err != nil {
		t.Fatal(err)
	}
	valid := allocation.Record
	metadata := func(r store.ExitAllocationRecord) bool {
		return validExitAllocationRecordMetadata(r, f.registryKeyID, registryCaseRegressionScope)
	}
	if !metadata(valid) || !validExitAllocationConservation(valid) {
		t.Fatal("valid allocation rejected")
	}
	for name, change := range map[string]func(*store.ExitAllocationRecord){
		"AllocationID":                          func(r *store.ExitAllocationRecord) { r.AllocationID = "" },
		"RulesetVersion":                        func(r *store.ExitAllocationRecord) { r.RulesetVersion = "" },
		"ExitReviewID":                          func(r *store.ExitAllocationRecord) { r.ExitReviewID = "" },
		"TargetDeploymentID":                    func(r *store.ExitAllocationRecord) { r.TargetDeploymentID = "" },
		"ClaimActionID":                         func(r *store.ExitAllocationRecord) { r.ClaimActionID = "" },
		"SourceGroupID":                         func(r *store.ExitAllocationRecord) { r.SourceGroupID = "" },
		"ExitRecordHash":                        func(r *store.ExitAllocationRecord) { r.ExitRecordHash = "" },
		"ExitVerificationEventHash":             func(r *store.ExitAllocationRecord) { r.ExitVerificationEventHash = "" },
		"ExitEvidenceHash":                      func(r *store.ExitAllocationRecord) { r.ExitEvidenceHash = "" },
		"OwnershipTransferCompletionEventHash":  func(r *store.ExitAllocationRecord) { r.OwnershipTransferCompletionEventHash = "" },
		"OwnershipTransferHeadHash":             func(r *store.ExitAllocationRecord) { r.OwnershipTransferHeadHash = "" },
		"ContractTermsHash":                     func(r *store.ExitAllocationRecord) { r.ContractTermsHash = "" },
		"EvidenceHash":                          func(r *store.ExitAllocationRecord) { r.EvidenceHash = "" },
		"SettlementSourceHash":                  func(r *store.ExitAllocationRecord) { r.SettlementSourceHash = "" },
		"CurrencyAllocationHash":                func(r *store.ExitAllocationRecord) { r.CurrencyAllocationHash = "" },
		"RecordHash":                            func(r *store.ExitAllocationRecord) { r.RecordHash = "" },
		"RegistryKeyID":                         func(r *store.ExitAllocationRecord) { r.RegistryKeyID = "" },
		"RegistryScope":                         func(r *store.ExitAllocationRecord) { r.RegistryScope = "" },
		"CreatedAt":                             func(r *store.ExitAllocationRecord) { r.CreatedAt = "" },
		"ContractReference":                     func(r *store.ExitAllocationRecord) { r.ContractReference = "" },
		"BeneficiaryID":                         func(r *store.ExitAllocationRecord) { r.BeneficiaryID = "" },
		"DecisionMode":                          func(r *store.ExitAllocationRecord) { r.DecisionMode = "" },
		"BeneficiaryType":                       func(r *store.ExitAllocationRecord) { r.BeneficiaryType = "" },
		"ThroughOwnershipTransferEventIndex":    func(r *store.ExitAllocationRecord) { r.ThroughOwnershipTransferEventIndex = -1 },
		"SettlementSourceCount":                 func(r *store.ExitAllocationRecord) { r.SettlementSourceCount = -1 },
		"CurrencyAllocationCount":               func(r *store.ExitAllocationRecord) { r.CurrencyAllocationCount = -1 },
		"ExitVerificationEventIndex":            func(r *store.ExitAllocationRecord) { r.ExitVerificationEventIndex = 0 },
		"OwnershipTransferCompletionEventIndex": func(r *store.ExitAllocationRecord) { r.OwnershipTransferCompletionEventIndex = 1 },
		"OwnershipTransferID":                   func(r *store.ExitAllocationRecord) { r.OwnershipTransferID = "other" },

		"transfer hash on contract": func(r *store.ExitAllocationRecord) {
			r.OwnershipTransferCompletionEventHash = protocol.Digest([]byte("transfer"))
		},
	} {
		row := valid
		change(&row)
		if metadata(row) {
			t.Errorf("accepted invalid %s", name)
		}
	}
	for name, change := range map[string]func(*store.ExitAllocationRecord){
		"SettlementSources[0].SettlementID":             func(r *store.ExitAllocationRecord) { r.SettlementSources[0].SettlementID = "" },
		"SettlementSources[0].CurrencyCode":             func(r *store.ExitAllocationRecord) { r.SettlementSources[0].CurrencyCode = "" },
		"SettlementSources[0].SettlementHash":           func(r *store.ExitAllocationRecord) { r.SettlementSources[0].SettlementHash = "" },
		"SettlementSources[0].SourceFingerprint":        func(r *store.ExitAllocationRecord) { r.SettlementSources[0].SourceFingerprint = "" },
		"SettlementSources[0].SettlementAllocationHash": func(r *store.ExitAllocationRecord) { r.SettlementSources[0].SettlementAllocationHash = "" },
		"CurrencyAllocations[0].CurrencyCode":           func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].CurrencyCode = "" },
		"CurrencyAllocations[0].BeneficiaryType":        func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].BeneficiaryType = "" },
		"CurrencyAllocations[0].BeneficiaryID":          func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].BeneficiaryID = "" },
		"SettlementSources[0].BoundaryOrder":            func(r *store.ExitAllocationRecord) { r.SettlementSources[0].BoundaryOrder++ },
		"CurrencyAllocations[0].AllocationOrder":        func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].AllocationOrder++ },
		"CurrencyAllocations[0].FractionDigits":         func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].FractionDigits++ },
		"CurrencyAllocations[0].DistributableMinor":     func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].DistributableMinor++ },
		"CurrencyAllocations[0].AllocatedMinor":         func(r *store.ExitAllocationRecord) { r.CurrencyAllocations[0].AllocatedMinor++ },
		"SettlementSources[0].Revision":                 func(r *store.ExitAllocationRecord) { r.SettlementSources[0].Revision = 0 },
		"SettlementSources[0].LedgerIndex":              func(r *store.ExitAllocationRecord) { r.SettlementSources[0].LedgerIndex = 0 },
		"SettlementSources[0].FractionDigits":           func(r *store.ExitAllocationRecord) { r.SettlementSources[0].FractionDigits = -1 },
		"SettlementSources[0].DistributableMinor":       func(r *store.ExitAllocationRecord) { r.SettlementSources[0].DistributableMinor = -1 },
		"CurrencyAllocations":                           func(r *store.ExitAllocationRecord) { r.CurrencyAllocations = nil },

		"invalid currency":       func(r *store.ExitAllocationRecord) { r.SettlementSources[0].CurrencyCode = "eur" },
		"precision out of range": func(r *store.ExitAllocationRecord) { r.SettlementSources[0].FractionDigits = 10 },
		"inconsistent precision": func(r *store.ExitAllocationRecord) { r.SettlementSources[1].CurrencyCode = "EUR" },
		"duplicate allocation": func(r *store.ExitAllocationRecord) {
			r.CurrencyAllocations[1] = r.CurrencyAllocations[0]
			r.CurrencyAllocations[1].AllocationOrder = 1
		},
		"aggregate overflow": func(r *store.ExitAllocationRecord) {
			r.SettlementSources[1] = r.SettlementSources[0]
			r.SettlementSources[1].BoundaryOrder = 1
			r.SettlementSources[0].DistributableMinor = protocol.SettlementMaximumSafeMinor
			r.SettlementSources[1].DistributableMinor = 1
		},
	} {
		row := valid
		row.SettlementSources = slices.Clone(valid.SettlementSources)
		row.CurrencyAllocations = slices.Clone(valid.CurrencyAllocations)
		change(&row)
		if validExitAllocationConservation(row) {
			t.Errorf("accepted invalid %s", name)
		}
	}
}

// A valid signature alone cannot establish that the amounts match the source rows.
func signedSettlementFixture(t *testing.T, key ed25519.PrivateKey, r store.SettlementRecord) store.SettlementRecord {
	t.Helper()
	r.AllocationHash = protocol.SettlementAllocationHash(r.Allocations)
	r.SourceFingerprint = settlementSourceFingerprint(r)
	r.SettlementHash = protocol.Digest(protocol.SettlementHashMessage(settlementReceipt(r, r.LedgerEntry.RegistryScope)))
	r.LedgerEntry.BatchHash = r.SettlementHash
	r.LedgerEntry.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(r.LedgerEntry))
	var err error
	r.ReceiptSignature, err = settlementSigner(key)(r)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSettlementSignedValuesRequireRecomputation(t *testing.T) {
	ctx := t.Context()
	input := settlementInput()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	s := scriptedStore(t, slices.Concat(settlementReads(), settlementWrites())...)
	valid, _, err := s.CalculateSettlement(ctx, input, settlementSigner(key))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(r store.SettlementRecord, steps ...sqlStep) error {
		return s.verifySettlementRecordTx(ctx, scriptedTx(t, steps...), signedSettlementFixture(t, key, r), pub, input.RegistryKeyID, input.RegistryScope)
	}
	for name, change := range map[string]func(*store.SettlementRecord){
		"months": func(r *store.SettlementRecord) { r.TTMMonths = r.TTMMonths[1:] },
		"basis":  func(r *store.SettlementRecord) { r.CommissionBasisMinor++ },
		"pool": func(r *store.SettlementRecord) {
			r.NetworkCommissionPoolMinor++
			r.Allocations[0].NetworkPoolAllocationMinor++
		},
		"annual basis":  func(r *store.SettlementRecord) { r.TTMCommissionBasisMinor++ },
		"annual pool":   func(r *store.SettlementRecord) { r.TTMNetworkCommissionPoolMinor++ },
		"recent":        func(r *store.SettlementRecord) { r.RecentThreeMonthAverageMinor++ },
		"prior":         func(r *store.SettlementRecord) { r.PriorThreeMonthAverageMinor++ },
		"earlier":       func(r *store.SettlementRecord) { r.EarlierThreeMonthAverageMinor++ },
		"recent growth": func(r *store.SettlementRecord) { r.RecentGrowthBasisPoints++ },
		"prior growth":  func(r *store.SettlementRecord) { r.PriorGrowthBasisPoints++ },
		"acceleration":  func(r *store.SettlementRecord) { r.AccelerationBasisPoints++ },
		"adjustment":    func(r *store.SettlementRecord) { r.ValuationAdjustmentBasisPoints++ },
		"multiplier":    func(r *store.SettlementRecord) { r.EffectiveValuationMultiplierBasisPoints++ },
		"value": func(r *store.SettlementRecord) {
			r.IndicativeNetworkValueMinor++
			r.Allocations[0].IndicativeValueAllocationMinor++
		},
		"beneficiary": func(r *store.SettlementRecord) { r.Allocations[0].BeneficiaryID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			r.Allocations = slices.Clone(valid.Allocations)
			change(&r)
			if err := verify(r, settlementAuditReads()...); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "derived values") {
				t.Fatal(err)
			}
		})
	}
	for _, change := range []func(*store.SettlementRecord){
		func(r *store.SettlementRecord) { r.LedgerHeadHash = protocol.ZeroHash },
		func(r *store.SettlementRecord) { r.AuditHeadHash = "bad" },
		func(r *store.SettlementRecord) { r.ReviewHeadHash = "bad" },
		func(r *store.SettlementRecord) { r.EligibilityHeadHash = "bad" },
	} {
		r := valid
		change(&r)
		if err := verify(r, settlementAuditReads()[0]); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	for _, pool := range []bool{false, true} {
		r := valid
		r.Allocations = make([]protocol.SettlementAllocation, 1025)
		for i := range r.Allocations {
			if pool {
				r.Allocations[i].NetworkPoolAllocationMinor = protocol.SettlementMaximumSafeMinor
			} else {
				r.Allocations[i].IndicativeValueAllocationMinor = protocol.SettlementMaximumSafeMinor
			}
		}
		if err := verify(r); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "overflows") {
			t.Fatal(err)
		}
	}
	reads := settlementAuditReads()
	reads[3] = readSQL(settlementMeasured, -1)
	if err := verify(valid, reads...); !errors.Is(err, store.ErrRevenueAggregateOverflow) {
		t.Fatal(err)
	}
}

func TestOperationalSettlementHead(t *testing.T) {
	input := settlementInput()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s := scriptedStore(t, slices.Concat(settlementReads(), settlementWrites())...)
	valid, _, err := s.CalculateSettlement(t.Context(), input, settlementSigner(key))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).verifyLedgerSourceBoundary(t.Context(), valid.LedgerEntry, key.Public().(ed25519.PublicKey), input.RegistryKeyID)
	}
	if err := verify(settlementStored(valid)...); err != nil {
		t.Fatal(err)
	}
	if err := verify(readSQL(settlementByID)); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	for i, value := range map[int]any{31: "bad", 32: "bad", 33: "bad", 35: "bad", 36: []byte("bad"), 39: 100} {
		steps := settlementStored(valid)
		steps[0] = steps[0].withColumn(i, value)
		if err := verify(steps...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(i, err)
		}
	}
}
