package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestSettlementHistoryValidation(t *testing.T) {
	s, _ := auditedRegistry()
	id := "stl_" + strings.Repeat("a", 32)
	for _, q := range []store.SettlementHistoryQuery{
		{DeploymentID: "bad"}, {Period: "2028-13"}, {FromPeriod: "2028-1"}, {ThroughPeriod: "2028"}, {AfterPeriod: "2028-00", AfterSettlementID: id},
		{CurrencyCode: "eur"}, {CurrencyCode: "ZZZ"}, {FromPeriod: "2028-02", ThroughPeriod: "2028-01"},
		{Limit: -1}, {Limit: 101}, {AfterPeriod: "2028-01"}, {AfterSettlementID: id}, {AfterPeriod: "2028-01", AfterSettlementID: "bad"},
	} {
		_, err := s.SettlementHistoryForAdmin(t.Context(), q)
		if e, ok := IsRequestError(err); !ok || e.Code != "invalid_request" {
			t.Errorf("query %+v: %v", q, err)
		}
	}
	q := store.SettlementHistoryQuery{CurrencyCode: "EUR", AfterPeriod: "2028-01", AfterSettlementID: id}
	if err := s.validateSettlementHistoryQuery(&q); err != nil || q.Limit != 20 {
		t.Fatal(q, err)
	}
	q.FromPeriod = "2028-01"
	if err := s.validateSettlementHistoryQuery(&q); err != nil {
		t.Fatal(err)
	}
	q.ThroughPeriod = "2028-02"
	q.DeploymentID = "dep_" + strings.Repeat("a", 32)
	q.Limit = 100
	if _, err := s.SettlementHistoryForAdmin(t.Context(), q); err != nil {
		if e, ok := IsRequestError(err); !ok || e.Code != "registry_integrity_unavailable" {
			t.Fatal(err)
		}
	} else {
		t.Fatal("unverified settlement history")
	}

	// The fixture clock reads March 1 locally, but it is still February in UTC.
	for _, tc := range []struct{ month, currency, code string }{
		{"2028-01", "EUR", "registry_integrity_unavailable"},
		{"2028-02", "EUR", "invalid_request"},
		{"2028-1", "EUR", "invalid_request"},
		{"2028-01", "ZZZ", "invalid_request"},
	} {
		_, err := s.CalculateSettlement(t.Context(), tc.month, tc.currency)
		if e, ok := IsRequestError(err); !ok || e.Code != tc.code {
			t.Error(tc, err)
		}
	}
}

type settlementFailureStore struct {
	ledgerReadStore
	historyErr error
}

func (s *settlementFailureStore) SettlementHistory(context.Context, store.SettlementHistoryQuery) (store.SettlementHistoryPage, error) {
	return store.SettlementHistoryPage{}, s.historyErr
}
func (s *settlementFailureStore) CalculateSettlement(context.Context, store.SettlementCalculationInput, store.SettlementSigner) (store.SettlementRecord, bool, error) {
	return store.SettlementRecord{}, false, s.err
}

func TestSettlementReadAndWriteFailures(t *testing.T) {
	ctx := t.Context()
	db := &settlementFailureStore{}
	s := signedService(t, db)
	offline := errors.New("settlements unavailable")
	db.err = offline
	if _, err := s.CalculateSettlement(ctx, "2026-06", "EUR"); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	db.err = store.ErrRevenueAggregateOverflow
	if _, err := s.CalculateSettlement(ctx, "2026-06", "EUR"); err == nil {
		t.Fatal("overflow accepted")
	} else if req, ok := IsRequestError(err); !ok || req.Code != "settlement_aggregate_overflow" {
		t.Fatal(err)
	}

	q := protocol.SettlementQueryRequest{ProtocolVersion: protocol.Version, RegistryScope: s.RegistryScope(),
		DeploymentID: "dep_" + strings.Repeat("a", 32), Timestamp: s.canonicalNow().Format(time.RFC3339),
		Nonce: "nonce-001", QueryID: "request-1", CurrencyCode: "EUR", Limit: 5}
	q.PayloadHash = protocol.Digest(protocol.SettlementQueryPayload(q))
	q.Signature = protocol.EncodeSignature(s.signingKey.Sign(protocol.CanonicalRequest("POST", protocol.SettlementQueryPath,
		q.ProtocolVersion, q.RegistryScope, q.DeploymentID, q.Timestamp, q.Nonce, q.QueryID, q.PayloadHash)))
	db.err = offline
	bad := q
	bad.AfterPeriod = "2026-06"
	if _, err := s.SettlementHistoryForDeployment(ctx, bad); err == nil || !strings.Contains(err.Error(), "after_period") {
		t.Fatal(err)
	}
	if _, err := s.SettlementHistoryForDeployment(ctx, q); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	db.err = nil
	if _, err := s.SettlementHistoryForDeployment(ctx, q); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	db.publicKey = s.signingKey.PublicKeyDER()
	db.historyErr = offline
	if _, err := s.SettlementHistoryForDeployment(ctx, q); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	s.integrityFailure = offline
	_, err := s.SettlementHistoryForDeployment(ctx, q)
	if req, ok := IsRequestError(err); !ok || req.Code != "registry_integrity_unavailable" {
		t.Fatal(err)
	}
}
