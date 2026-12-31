package sqlite

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestRevenueWriteRollbackAndRetry(t *testing.T) {
	ctx := t.Context()
	s := newLedgerIntegrityStoreWithBatch(t)
	before, err := s.LedgerHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := revenueInput()
	// The second ledger entry also writes an index node. A failure at any
	// stage must leave the first entry intact and the retry key available.
	checkInsertRollback(t, s, func() (bool, error) {
		_, duplicate, err := s.AcceptRevenueBatch(ctx, input, revenueReceipt)
		return duplicate, err
	}, "ledger_entries", "ledger_merkle_nodes", "revenue_batches", "revenue_query_rows", "used_nonces", "idempotency_records")
	if got, err := s.LedgerHead(ctx); err != nil || got != before {
		t.Fatal(got, err)
	}
	if err := s.VerifyMerkleTree(ctx); err != nil {
		t.Fatal(err)
	}
	accepted, dup, err := s.AcceptRevenueBatch(ctx, input, revenueReceipt)
	if err != nil || dup || accepted.LedgerEntry.LedgerIndex != before.LedgerIndex+1 {
		t.Fatal(accepted, dup, err)
	}
	retry := input
	retry.Nonce = "nonce_retry_revenue"
	retry.RequestHash = protocol.Digest([]byte("retry"))
	for range 2 {
		record, dup, err := s.AcceptRevenueBatch(ctx, retry, nil)
		if err != nil || !dup || record.BatchID != accepted.BatchID || record.LedgerEntry != accepted.LedgerEntry {
			t.Fatal(record, dup, err)
		}
	}
	retry.RequestHash = protocol.ZeroHash
	if _, _, err := s.AcceptRevenueBatch(ctx, retry, nil); !errors.Is(err, store.ErrReplayConflict) {
		t.Fatal(err)
	}
	retry.Nonce = "nonce_revenue_conflict"
	retry.PayloadHash = protocol.ZeroHash
	if _, _, err := s.AcceptRevenueBatch(ctx, retry, nil); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatal(err)
	}
	if head, err := s.LedgerHead(ctx); err != nil || head.EntryCount != before.EntryCount+1 {
		t.Fatal(head, err)
	}
}

func revenueInput() store.RevenueBatchInput {
	base := ledgerIntegrityBatchInput("revenue")
	return store.RevenueBatchInput{
		RegistryScope: base.RegistryScope, Signer: base.Signer, DeploymentID: base.DeploymentID,
		RequestTimestamp: base.RequestTimestamp, DeploymentSignature: base.DeploymentSignature,
		Nonce: base.Nonce, IdempotencyKey: base.IdempotencyKey,
		PayloadHash: protocol.Digest([]byte("revenue")), RequestHash: protocol.Digest([]byte("revenue request")),
		CandidateBatchID: "revbatch_" + strings.Repeat("a", 32), Kind: protocol.RevenueKind,
		Period: "2026-07-27", Revision: 1, RulesetVersion: protocol.RevenueRulesetVersion,
		CommissionRateBasisPoints: 500, AcceptedAt: base.AcceptedAt, CheckpointDate: base.CheckpointDate,
		Currencies: []protocol.RevenueCurrency{{CurrencyCode: "EUR", FractionDigits: 2, CapturedMinor: 100, NetMinor: 100, CommissionBasisMinor: 100, EstimatedCommissionMinor: 5, PaymentCount: 1}},
	}
}
func revenueReceipt(protocol.LedgerEntry, store.RevenueBatchInput, int64, string) ([]byte, error) {
	return make([]byte, ed25519.SignatureSize), nil
}
