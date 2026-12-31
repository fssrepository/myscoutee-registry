package service

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestRevenueCalendarAndRevision(t *testing.T) {
	base := protocol.RevenueBatchRequest{Kind: protocol.RevenueKind, Period: "2028-02-29", Revision: 1, RulesetVersion: protocol.RevenueRulesetVersion, CommissionRateBasisPoints: 500, Currencies: []protocol.RevenueCurrency{}}
	if err := validateRevenueRequest(base); err != nil {
		t.Fatal("explicit zero revenue", err)
	}
	for name, change := range map[string]func(*protocol.RevenueBatchRequest){
		"kind":                   func(r *protocol.RevenueBatchRequest) { r.Kind = "monthly" },
		"period":                 func(r *protocol.RevenueBatchRequest) { r.Period = "2027-02-29" },
		"revision":               func(r *protocol.RevenueBatchRequest) { r.Revision = 0 },
		"first with predecessor": func(r *protocol.RevenueBatchRequest) { r.SupersedesBatchID = "revbatch_" + strings.Repeat("a", 32) },
		"missing predecessor":    func(r *protocol.RevenueBatchRequest) { r.Revision = 2 },
		"ruleset":                func(r *protocol.RevenueBatchRequest) { r.RulesetVersion = "unknown" },
		"rate":                   func(r *protocol.RevenueBatchRequest) { r.CommissionRateBasisPoints++ },
		"missing currencies":     func(r *protocol.RevenueBatchRequest) { r.Currencies = nil },
		"too many currencies": func(r *protocol.RevenueBatchRequest) {
			r.Currencies = make([]protocol.RevenueCurrency, protocol.MaximumRevenueCurrencyRows+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			change(&r)
			if e, ok := IsRequestError(validateRevenueRequest(r)); !ok || e.Code != "invalid_revenue_batch" {
				t.Fatal(e)
			}
		})
	}
	base.Revision = 2
	base.SupersedesBatchID = "revbatch_" + strings.Repeat("a", 32)
	row := protocol.RevenueCurrency{CurrencyCode: "EUR", FractionDigits: 2, CapturedMinor: 110, RefundedMinor: 11, NetMinor: 99, CommissionBasisMinor: 99, EstimatedCommissionMinor: 4, PaymentCount: 1}
	base.Currencies = []protocol.RevenueCurrency{row}
	if err := validateRevenueRequest(base); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.RevenueCurrency){
		"case":             func(c *protocol.RevenueCurrency) { c.CurrencyCode = "eur" },
		"unsupported":      func(c *protocol.RevenueCurrency) { c.CurrencyCode = "ZZZ" },
		"exponent":         func(c *protocol.RevenueCurrency) { c.FractionDigits = 0 },
		"negative capture": func(c *protocol.RevenueCurrency) { c.CapturedMinor = -1 },
		"capture limit":    func(c *protocol.RevenueCurrency) { c.CapturedMinor = protocol.MaximumRevenueMinor + 1 },
		"negative refund":  func(c *protocol.RevenueCurrency) { c.RefundedMinor = -1 },
		"refund limit":     func(c *protocol.RevenueCurrency) { c.RefundedMinor = protocol.MaximumRevenueMinor + 1 },
		"over-refund":      func(c *protocol.RevenueCurrency) { c.RefundedMinor = 111 },
		"net":              func(c *protocol.RevenueCurrency) { c.NetMinor++ },
		"basis":            func(c *protocol.RevenueCurrency) { c.CommissionBasisMinor++ },
		"rounding":         func(c *protocol.RevenueCurrency) { c.EstimatedCommissionMinor++ },
		"negative count":   func(c *protocol.RevenueCurrency) { c.PaymentCount = -1 },
		"count limit":      func(c *protocol.RevenueCurrency) { c.PaymentCount = protocol.MaximumRevenuePaymentCount + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := row
			change(&bad)
			r := base
			r.Currencies = []protocol.RevenueCurrency{bad}
			if e, ok := IsRequestError(validateRevenueRequest(r)); !ok || e.Code != "invalid_revenue_batch" {
				t.Fatal(e)
			}
		})
	}
	base.Currencies = append(base.Currencies, row)
	if err := validateRevenueRequest(base); err == nil {
		t.Fatal("duplicate currency")
	}
}

func TestRevenueFiltersBeforeIntegrityCheck(t *testing.T) {
	s, _ := auditedRegistry()
	deployment, group := "dep_"+strings.Repeat("a", 32), "opg_"+strings.Repeat("a", 32)
	for _, tc := range []struct{ currency, deployment, group, code string }{
		{"eur", "", "", "invalid_request"}, {"ZZZ", "", "", "invalid_request"}, {"EUR", "bad", "", "invalid_request"}, {"EUR", "", "bad", "invalid_request"},
		{"EUR", deployment, group, "invalid_request"}, {"EUR", deployment, "", "registry_integrity_unavailable"}, {"EUR", "", group, "registry_integrity_unavailable"},
	} {
		_, err := s.RevenueSummary(t.Context(), "2028-02-29", tc.currency, tc.deployment, tc.group)
		if e, ok := IsRequestError(err); !ok || e.Code != tc.code {
			t.Fatal(tc, err)
		}
	}
}

func TestRegistryTimeWindowAndStoreFailures(t *testing.T) {
	now := time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC)
	s := New(nil, nil, Options{Now: func() time.Time { return now }, TimestampSkew: time.Minute})
	for _, d := range []time.Duration{-time.Minute - time.Nanosecond, -time.Minute, time.Minute, time.Minute + time.Nanosecond} {
		at := now.Add(d)
		got, err := s.validateTimestamp(at.Format(time.RFC3339Nano))
		if d.Abs() <= time.Minute {
			if err != nil || !got.Equal(at) {
				t.Fatal(d, got, err)
			}
		} else if e, ok := IsRequestError(err); !ok || e.Code != "timestamp_out_of_range" {
			t.Fatal(d, err)
		}
	}
	for _, raw := range []string{"2028-02-29T23:59:59+00:00", "badZ", "\nZ"} {
		if _, err := s.validateTimestamp(raw); err == nil {
			t.Error(raw)
		}
	}
	for cause, code := range map[error]string{
		store.ErrRevenueRevisionConflict: "revenue_revision_conflict", store.ErrRevenueAggregateOverflow: "revenue_aggregate_overflow",
		store.ErrDeploymentInactive: "deployment_inactive", store.ErrGlobalIdentityRateLimited: "global_identity_rate_limited",
		store.ErrGlobalIdentityKeyMismatch: "global_identity_key_unavailable", store.ErrGlobalIdentityLinkConflict: "global_identity_link_conflict",
		store.ErrGlobalIdentityPresenceConflict: "global_identity_presence_conflict", store.ErrQualifiedMAURevisionConflict: "qmau_revision_conflict",
		store.ErrAcceptedAtBeforeIdentity: "registry_clock_before_identity", store.ErrAcceptedAtBeforeHead: "registry_clock_before_ledger_head", store.ErrAcceptedAtFinalized: "registry_clock_before_checkpoint",
	} {
		if e, ok := IsRequestError(mapRevenueStoreError(fmt.Errorf("transaction: %w", cause))); !ok || e.Code != code {
			t.Error(code, e)
		}
	}
	unavailable := errors.New("unavailable")
	if !errors.Is(mapRevenueStoreError(unavailable), unavailable) {
		t.Error("unexpected error classification")
	}
}
