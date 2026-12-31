package sqlite

import (
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
	"strings"
	"testing"
)

func exitAllocationFixture() store.ExitAllocationRecord {
	suffix := strings.Repeat("a", 32)
	digest := protocol.Digest([]byte("exit-test"))
	r := store.ExitAllocationRecord{
		AllocationID: "xal_" + suffix, RulesetVersion: protocol.ExitAllocationRulesetVersion, ExitReviewID: "exr_" + suffix, TargetDeploymentID: "dep_" + suffix, ClaimActionID: "opa_" + suffix, SourceGroupID: "opg_" + suffix,
		ExitRecordHash: digest, ExitVerificationEventIndex: 1, ExitVerificationEventHash: digest, ExitEvidenceHash: digest,
		DecisionMode: protocol.ExitAllocationDecisionNoTransfer, OwnershipTransferCompletionEventHash: protocol.ExitAllocationZeroHash,
		OwnershipTransferHeadHash: protocol.OwnershipTransferZeroHash, BeneficiaryType: protocol.ExitAllocationBeneficiaryContract, BeneficiaryID: "contract:2026/01",
		ContractReference: "Reference 123", ContractTermsHash: digest, EvidenceHash: digest,
		SettlementSourceCount: 3, SettlementSourceHash: digest, CurrencyAllocationCount: 2, CurrencyAllocationHash: digest,
		CreatedAt: "2026-03-01T10:00:00Z", RecordHash: digest, RegistryScope: "test", RegistryKeyID: "key",
	}
	source := func(index int64, id, code string, digits, amount int64) store.ExitAllocationSettlementSource {
		return store.ExitAllocationSettlementSource{
			BoundaryOrder: index, SettlementID: "stl_" + strings.Repeat(id, 32), Period: "2026-02", CurrencyCode: code, FractionDigits: digits,
			Revision: 1, LedgerIndex: index + 1, SettlementHash: digest, SourceFingerprint: digest, SettlementAllocationHash: digest, DistributableMinor: amount,
		}
	}
	allocation := func(index int64, code string, digits, amount int64) store.ExitAllocationCurrency {
		return store.ExitAllocationCurrency{AllocationOrder: index, CurrencyCode: code, FractionDigits: digits, DistributableMinor: amount, AllocatedMinor: amount, BeneficiaryType: r.BeneficiaryType, BeneficiaryID: r.BeneficiaryID}
	}
	r.SettlementSources = []store.ExitAllocationSettlementSource{source(0, "a", "EUR", 2, 151), source(1, "b", "JPY", 0, 250), source(2, "c", "EUR", 2, 99)}
	r.CurrencyAllocations = []store.ExitAllocationCurrency{allocation(0, "EUR", 2, 250), allocation(1, "JPY", 0, 250)}
	return r
}

func TestExitAllocationContractOrCompletedTransfer(t *testing.T) {
	valid := func(record store.ExitAllocationRecord) bool {
		return validExitAllocationRecordMetadata(record, "key", "test")
	}
	contract := exitAllocationFixture()
	transfer := contract
	transfer.DecisionMode = protocol.ExitAllocationDecisionCompletedTransfer
	transfer.OwnershipTransferID = "otf_" + strings.Repeat("1", 32)
	transfer.OwnershipTransferCompletionEventIndex = 1
	transfer.ThroughOwnershipTransferEventIndex = 1
	transfer.OwnershipTransferCompletionEventHash = protocol.Digest([]byte("transfer"))
	transfer.BeneficiaryType = protocol.ExitAllocationBeneficiaryOperatorGroup
	transfer.BeneficiaryID = "opg_" + strings.Repeat("2", 32)
	if !valid(contract) || !valid(transfer) {
		t.Fatal("valid allocation metadata rejected")
	}
	for _, tc := range []struct {
		name   string
		record store.ExitAllocationRecord
		change func(*store.ExitAllocationRecord)
	}{
		{"unverified", contract, func(r *store.ExitAllocationRecord) { r.ExitVerificationEventIndex = 0 }},
		{"negative head", contract, func(r *store.ExitAllocationRecord) { r.ThroughOwnershipTransferEventIndex = -1 }},
		{"source count", contract, func(r *store.ExitAllocationRecord) { r.SettlementSourceCount = -1 }},
		{"currency count", contract, func(r *store.ExitAllocationRecord) { r.CurrencyAllocationCount = -1 }},
		{"invalid time", contract, func(r *store.ExitAllocationRecord) { r.CreatedAt = "2026-02-29T00:00:00Z" }},
		{"overlong reference", contract, func(r *store.ExitAllocationRecord) { r.ContractReference = strings.Repeat("a", 241) }},
		{"multiple lines", contract, func(r *store.ExitAllocationRecord) { r.ContractReference = "two\nlines" }},
		{"reference padding", contract, func(r *store.ExitAllocationRecord) { r.ContractReference = " padded" }},
		{"party punctuation", contract, func(r *store.ExitAllocationRecord) { r.BeneficiaryID = "-party" }},
		{"unknown decision", contract, func(r *store.ExitAllocationRecord) { r.DecisionMode = "other" }},
		{"unexpected transfer", contract, func(r *store.ExitAllocationRecord) { r.OwnershipTransferID = transfer.OwnershipTransferID }},
		{"unexpected completion", contract, func(r *store.ExitAllocationRecord) { r.OwnershipTransferCompletionEventIndex = 1 }},
		{"unexpected event", contract, func(r *store.ExitAllocationRecord) {
			r.OwnershipTransferCompletionEventHash = transfer.OwnershipTransferCompletionEventHash
		}},
		{"operator without transfer", contract, func(r *store.ExitAllocationRecord) { r.BeneficiaryType = transfer.BeneficiaryType }},
		{"missing transfer", transfer, func(r *store.ExitAllocationRecord) { r.OwnershipTransferID = "" }},
		{"incomplete", transfer, func(r *store.ExitAllocationRecord) { r.OwnershipTransferCompletionEventIndex = 0 }},
		{"contract after transfer", transfer, func(r *store.ExitAllocationRecord) { r.BeneficiaryType = contract.BeneficiaryType }},
		{"non-group", transfer, func(r *store.ExitAllocationRecord) { r.BeneficiaryID = contract.BeneficiaryID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.record
			tc.change(&r)
			if valid(r) {
				t.Fatal("invalid stored allocation metadata accepted")
			}
		})
	}
	r := contract
	for name, field := range map[string]*string{
		"allocation": &r.AllocationID, "ruleset": &r.RulesetVersion, "review": &r.ExitReviewID, "deployment": &r.TargetDeploymentID,
		"claim": &r.ClaimActionID, "group": &r.SourceGroupID, "exit record": &r.ExitRecordHash, "verification": &r.ExitVerificationEventHash,
		"exit evidence": &r.ExitEvidenceHash, "transfer event": &r.OwnershipTransferCompletionEventHash, "transfer head": &r.OwnershipTransferHeadHash,
		"terms": &r.ContractTermsHash, "evidence": &r.EvidenceHash, "source": &r.SettlementSourceHash, "currency": &r.CurrencyAllocationHash,
		"record": &r.RecordHash, "scope": &r.RegistryScope, "key": &r.RegistryKeyID, "reference": &r.ContractReference, "party": &r.BeneficiaryID,
	} {
		r = contract
		*field = ""
		if valid(r) {
			t.Errorf("accepted missing %s", name)
		}
	}
}

func TestExitAllocationKeepsEachCurrencySeparate(t *testing.T) {
	r := exitAllocationFixture()
	if !validExitAllocationConservation(r) {
		t.Fatal("did not sum EUR separately from JPY")
	}
	r.SettlementSources[0].DistributableMinor = protocol.SettlementMaximumSafeMinor - 99
	r.CurrencyAllocations[0].DistributableMinor = protocol.SettlementMaximumSafeMinor
	r.CurrencyAllocations[0].AllocatedMinor = protocol.SettlementMaximumSafeMinor
	if !validExitAllocationConservation(r) {
		t.Fatal("maximum safe total rejected")
	}
	r.SettlementSources[0].DistributableMinor++
	if validExitAllocationConservation(r) {
		t.Fatal("addition exceeded maximum safe total")
	}

	for _, tc := range []struct {
		name   string
		change func(*store.ExitAllocationSettlementSource)
	}{
		{"source order", func(s *store.ExitAllocationSettlementSource) { s.BoundaryOrder = 3 }},
		{"settlement id", func(s *store.ExitAllocationSettlementSource) { s.SettlementID = "unknown" }},
		{"lowercase currency", func(s *store.ExitAllocationSettlementSource) { s.CurrencyCode = "eUr" }},
		{"short currency", func(s *store.ExitAllocationSettlementSource) { s.CurrencyCode = "EU" }},
		{"numeric currency", func(s *store.ExitAllocationSettlementSource) { s.CurrencyCode = "EU1" }},
		{"negative precision", func(s *store.ExitAllocationSettlementSource) { s.FractionDigits = -1 }},
		{"excess precision", func(s *store.ExitAllocationSettlementSource) { s.FractionDigits = 10 }},
		{"mixed precision", func(s *store.ExitAllocationSettlementSource) { s.FractionDigits = 1 }},
		{"missing revision", func(s *store.ExitAllocationSettlementSource) { s.Revision = 0 }},
		{"missing ledger", func(s *store.ExitAllocationSettlementSource) { s.LedgerIndex = 0 }},
		{"missing settlement", func(s *store.ExitAllocationSettlementSource) { s.SettlementHash = "" }},
		{"missing fingerprint", func(s *store.ExitAllocationSettlementSource) { s.SourceFingerprint = "" }},
		{"missing source allocation", func(s *store.ExitAllocationSettlementSource) { s.SettlementAllocationHash = "" }},
		{"negative amount", func(s *store.ExitAllocationSettlementSource) { s.DistributableMinor = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := exitAllocationFixture()
			tc.change(&r.SettlementSources[0])
			if validExitAllocationConservation(r) {
				t.Fatal("invalid source accepted")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*store.ExitAllocationCurrency)
	}{
		{"currency order", func(a *store.ExitAllocationCurrency) { a.AllocationOrder = 1 }},
		{"unexpected currency", func(a *store.ExitAllocationCurrency) { a.CurrencyCode = "USD" }},
		{"wrong precision", func(a *store.ExitAllocationCurrency) { a.FractionDigits = 0 }},
		{"wrong subtotal", func(a *store.ExitAllocationCurrency) { a.DistributableMinor-- }},
		{"wrong allocation", func(a *store.ExitAllocationCurrency) { a.AllocatedMinor++ }},
		{"wrong type", func(a *store.ExitAllocationCurrency) {
			a.BeneficiaryType = protocol.ExitAllocationBeneficiaryOperatorGroup
		}},
		{"wrong party", func(a *store.ExitAllocationCurrency) { a.BeneficiaryID = "someone-else" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := exitAllocationFixture()
			tc.change(&r.CurrencyAllocations[0])
			if validExitAllocationConservation(r) {
				t.Fatal("incorrect allocation accepted")
			}
		})
	}
	duplicate := exitAllocationFixture()
	duplicate.CurrencyAllocations[1] = duplicate.CurrencyAllocations[0]
	duplicate.CurrencyAllocations[1].AllocationOrder = 1
	if validExitAllocationConservation(duplicate) {
		t.Fatal("duplicated EUR substituted for JPY")
	}
	duplicate.CurrencyAllocations = duplicate.CurrencyAllocations[:1]
	if validExitAllocationConservation(duplicate) {
		t.Fatal("missing currency")
	}
}

func TestAllocationReplaysRequireTheSameOrderedSourcesAndAmounts(t *testing.T) {
	a, b := exitAllocationFixture(), exitAllocationFixture()
	if !equalExitAllocationSources(a.SettlementSources, b.SettlementSources) || !equalExitAllocationCurrencies(a.CurrencyAllocations, b.CurrencyAllocations) {
		t.Fatal("identical replay rejected")
	}
	if equalExitAllocationSources(a.SettlementSources, b.SettlementSources[:2]) || equalExitAllocationCurrencies(a.CurrencyAllocations, b.CurrencyAllocations[:1]) {
		t.Fatal("truncated replay accepted")
	}
	b.SettlementSources[1].Revision++
	b.CurrencyAllocations[1].AllocatedMinor++
	if equalExitAllocationSources(a.SettlementSources, b.SettlementSources) || equalExitAllocationCurrencies(a.CurrencyAllocations, b.CurrencyAllocations) {
		t.Fatal("modified replay accepted")
	}
	req := store.ExitAllocationCreateInput{DecisionMode: protocol.ExitAllocationDecisionCompletedTransfer, OwnershipTransferCompletionEventHash: protocol.Digest([]byte("event"))}
	if normalizedExitAllocationTransferHash(req) != req.OwnershipTransferCompletionEventHash {
		t.Fatal("lost completion")
	}
	req.DecisionMode = protocol.ExitAllocationDecisionNoTransfer
	if normalizedExitAllocationTransferHash(req) != protocol.ExitAllocationZeroHash {
		t.Fatal("unexpected completion")
	}
}

func validExitAllocationConservation(record store.ExitAllocationRecord) bool {
	currencies, err := deriveExitAllocationCurrencies(record.SettlementSources, record.BeneficiaryType, record.BeneficiaryID)
	return err == nil && equalExitAllocationCurrencies(record.CurrencyAllocations, currencies)
}
