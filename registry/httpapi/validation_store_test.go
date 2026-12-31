package httpapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/globalidentity"
	"github.com/fssrepository/myscoutee-registry/registry/httpapi"
	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type validationFixture struct {
	db          *validationStore
	svc         *service.Service
	key         *identity.SigningKey
	now         time.Time
	d           operatorDeployment
	handler     http.Handler
	post        func(*testing.T, string, any) (int, []byte)
	assertEmpty func(*testing.T)
}

func newValidationFixture(t *testing.T) validationFixture {
	t.Helper()
	return newValidationWithKeys(t, nil)
}
func newValidationWithKeys(t *testing.T, keys *globalidentity.KeyRing) validationFixture {
	t.Helper()
	return newValidationAt(t, keys, &mutableClock{value: time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)})
}
func newValidationAt(t *testing.T, keys *globalidentity.KeyRing, clock *mutableClock) validationFixture {
	t.Helper()
	now := clock.Now()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := identity.LoadOrGenerate(filepath.Join(t.TempDir(), "key.pem"), true)
	if err != nil {
		t.Fatal(err)
	}
	id := "dep_" + strings.Repeat("b", 32)
	db := &validationStore{deployment: store.Deployment{DeploymentID: id, PublicKeyDER: der}}
	db.claims = make(map[string]store.OperatorClaimStatus)
	db.private = make(map[string]store.OperatorClaimSubmission)
	db.replies = make(map[string]store.OperatorAuditEvent)
	db.head.AuditHash = protocol.ZeroHash
	db.review.ReviewHash = protocol.ZeroHash
	svc := service.New(db, key, service.Options{GlobalIdentityKeys: keys, Now: clock.Now, NewID: (&sequentialIDs{}).New, TimestampSkew: 5 * time.Minute, RegistryScope: testRegistryScope})
	h := httpapi.New(svc, httpapi.Options{})
	return validationFixture{
		db: db, svc: svc, key: key, now: now, d: operatorDeployment{id: id, privateKey: priv}, handler: h,
		post: func(t *testing.T, path string, q any) (int, []byte) {
			t.Helper()
			body, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			before := db.writes
			h.ServeHTTP(w, r)
			if w.Code >= 400 && db.writes != before {
				t.Fatalf("invalid request reached persistence: %s", path)
			}
			return w.Code, w.Body.Bytes()
		},
		assertEmpty: func(t *testing.T) {
			t.Helper()
			if db.writes != 0 {
				t.Fatalf("rejected batch wrote %d records", db.writes)
			}
		},
	}
}

// Keep persistence behind the store boundary. Unexpected calls fail on the
// embedded nil interface instead of silently accepting extra work.
type validationStore struct {
	identityReplies
	ledgerReplies
	operatorReplies
	store.Store
	deployment store.Deployment
	other      store.Deployment
	writes     int
}

func (s *validationStore) Deployment(_ context.Context, id string) (store.Deployment, error) {
	if d, ok := s.registered[id]; ok {
		return d, nil
	}
	if id != "" && id == s.other.DeploymentID {
		return s.other, nil
	}
	if id != s.deployment.DeploymentID {
		return store.Deployment{}, store.ErrNotFound
	}
	return s.deployment, nil
}
func (*validationStore) OperationalRevision(context.Context) (store.OperationalRevision, error) {
	return 1, nil
}
func (*validationStore) VerifyOperationalBoundary(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*validationStore) VerifyRegistryCases(context.Context, []byte, string, string) error {
	return nil
}
func (*validationStore) VerifyExitReviews(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*validationStore) VerifyOwnershipTransfers(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (*validationStore) VerifyExitAllocations(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}
func (s *validationStore) GlobalIdentityDedupSnapshot(_ context.Context, period string) (protocol.GlobalIdentityDedupSnapshot, error) {
	if s.snapshot.Period == period {
		return s.snapshot, nil
	}
	return protocol.GlobalIdentityDedupSnapshot{}, store.ErrNotFound
}

func (s *validationStore) VerifyLedger(context.Context) error { return s.auditErr }

func (*validationStore) VerifyLedgerWeightRows(context.Context) error { return nil }

func (*validationStore) VerifyRecords(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}

func (*validationStore) VerifySettlements(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}

func (*validationStore) VerifyCheckpoints(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}

func (s *validationStore) VerifyOperatorNetwork(context.Context, []byte, string, string) error {
	return s.operatorErr
}

func (*validationStore) VerifyAnnouncements(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}

func (*validationStore) VerifyGlobalIdentities(context.Context, ed25519.PublicKey, string, string) error {
	return nil
}

func (*validationStore) VerifyMerkleTree(context.Context) error { return nil }

func (f validationFixture) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w.Code, w.Body.Bytes()
}

// Ledger replies are scoped to one handler. Conflict and clock failures are
// supplied by the test so the mock need not implement database policy.
type ledgerReplies struct {
	registered                      map[string]store.Deployment
	lastRegistration                store.Deployment
	repeatRegistration, repeatBatch bool
	nextErr, auditErr               error
	entries                         []protocol.LedgerEntry
	lastBatch                       store.BatchRecord
	revenue                         map[string]store.RevenueBatchRecord
	summaries                       map[store.RevenueQuery]protocol.RevenueSummary
	checkpoint                      store.CheckpointRecord
	rows                            []store.LeaderboardRecord
}

func (s *ledgerReplies) failure() error {
	err := s.nextErr
	s.nextErr = nil
	return err
}
func (*validationStore) Ping(context.Context) error { return nil }
func (s *validationStore) RegisterDeployment(_ context.Context, in store.RegistrationInput) (store.Deployment, bool, error) {
	if err := s.failure(); err != nil {
		return store.Deployment{}, false, err
	}
	if s.repeatRegistration {
		s.repeatRegistration = false
		return s.lastRegistration, true, nil
	}
	s.writes++
	d := store.Deployment{DeploymentID: in.CandidateDeploymentID, RegisteredAt: in.CandidateRegisteredAt, PublicKeyFingerprint: in.SignerFingerprint, PublicKeyDER: in.PublicKeyDER, ReceiptSignature: in.CandidateReceiptSignature}
	if s.registered == nil {
		s.registered = make(map[string]store.Deployment)
	}
	s.registered[d.DeploymentID] = d
	s.lastRegistration = d
	return d, false, nil
}
func (s *validationStore) LedgerHead(context.Context) (store.LedgerHead, error) {
	if len(s.entries) == 0 {
		return store.LedgerHead{EntryHash: protocol.ZeroHash}, nil
	}
	e := s.entries[len(s.entries)-1]
	return store.LedgerHead{LedgerIndex: e.LedgerIndex, EntryCount: e.LedgerIndex, EntryHash: e.EntryHash, AcceptedAt: e.AcceptedAt}, nil
}
func (s *validationStore) entry(e protocol.LedgerEntry) protocol.LedgerEntry {
	s.writes++
	e.ProtocolVersion = protocol.Version
	e.RegistryScope = testRegistryScope
	e.LedgerIndex = int64(len(s.entries)) + 1
	e.PreviousEntryHash = protocol.ZeroHash
	if n := len(s.entries); n > 0 {
		e.PreviousEntryHash = s.entries[n-1].EntryHash
	}
	e.EntryHash = protocol.Digest(protocol.LedgerEntryMessage(e))
	s.entries = append(s.entries, e)
	return e
}
func (s *validationStore) AcceptInstallationBatch(_ context.Context, in store.BatchInput, sign store.BatchReceiptSigner) (store.BatchRecord, bool, error) {
	if err := s.failure(); err != nil {
		return store.BatchRecord{}, false, err
	}
	if s.repeatBatch {
		s.repeatBatch = false
		return s.lastBatch, true, nil
	}
	kind := protocol.InstallationEntryType
	if in.Kind == protocol.QualifiedMAUKind {
		kind = protocol.QualifiedMAUEntryType
	}
	e := s.entry(protocol.LedgerEntry{
		EntryType: kind, BatchID: in.CandidateBatchID, DeploymentID: in.DeploymentID, AcceptedAt: in.AcceptedAt,
		Kind: in.Kind, Period: in.Period, RulesetVersion: in.RulesetVersion, QualifiedMAUCount: in.QualifiedMAUCount, BatchHash: in.PayloadHash,
	})
	signature, err := sign(e, in.CheckpointDate)
	s.lastBatch = store.BatchRecord{
		BatchID: e.BatchID, DeploymentID: e.DeploymentID, IdempotencyKey: in.IdempotencyKey, AcceptedAt: e.AcceptedAt,
		LedgerEntry: e, ReceiptSignature: signature, Kind: e.Kind, Period: e.Period, RulesetVersion: e.RulesetVersion,
		QualifiedMAUCount: e.QualifiedMAUCount, CommitmentHash: in.CommitmentHash, Revision: in.Revision, SupersedesBatchID: in.SupersedesBatchID,
	}
	return s.lastBatch, false, err
}
func (s *validationStore) BatchReceipt(_ context.Context, id string) (store.BatchRecord, error) {
	if s.lastBatch.BatchID != id {
		return store.BatchRecord{}, store.ErrNotFound
	}
	return s.lastBatch, nil
}
func (s *validationStore) AcceptRevenueBatch(_ context.Context, in store.RevenueBatchInput, sign store.RevenueReceiptSigner) (store.RevenueBatchRecord, bool, error) {
	if err := s.failure(); err != nil {
		return store.RevenueBatchRecord{}, false, err
	}
	for _, r := range s.revenue {
		if r.DeploymentID == in.DeploymentID && r.IdempotencyKey == in.IdempotencyKey {
			return r, true, nil
		}
	}
	e := s.entry(protocol.LedgerEntry{EntryType: protocol.RevenueEntryType, BatchID: in.CandidateBatchID, DeploymentID: in.DeploymentID, AcceptedAt: in.AcceptedAt,
		Kind: in.Kind, Period: in.Period, RulesetVersion: in.RulesetVersion, BatchHash: in.PayloadHash})
	n := int64(len(in.Currencies))
	sig, err := sign(e, in, n, in.CheckpointDate)
	r := store.RevenueBatchRecord{
		BatchID: e.BatchID, DeploymentID: e.DeploymentID, IdempotencyKey: in.IdempotencyKey, AcceptedAt: e.AcceptedAt, LedgerEntry: e,
		ReceiptSignature: sig, Kind: e.Kind, Period: e.Period, RulesetVersion: e.RulesetVersion, Revision: in.Revision, SupersedesBatchID: in.SupersedesBatchID,
		CommissionRateBasisPoints: in.CommissionRateBasisPoints, CurrencyCount: n, Currencies: in.Currencies, PayloadHash: in.PayloadHash,
	}
	if s.revenue == nil {
		s.revenue = make(map[string]store.RevenueBatchRecord)
	}
	s.revenue[r.BatchID] = r
	return r, false, err
}
func (s *validationStore) RevenueBatchReceipt(_ context.Context, id string) (store.RevenueBatchRecord, error) {
	if r, ok := s.revenue[id]; ok {
		return r, nil
	}
	return store.RevenueBatchRecord{}, store.ErrNotFound
}
func (s *validationStore) RevenueSummary(_ context.Context, q store.RevenueQuery) (protocol.RevenueSummary, error) {
	if r, ok := s.summaries[q]; ok {
		return r, nil
	}
	return protocol.RevenueSummary{}, store.ErrNotFound
}
func (s *validationStore) FinalizeCompletedCheckpoints(ctx context.Context, now time.Time, scope, key string, sign store.CheckpointSigner) ([]store.CheckpointRecord, error) {
	if len(s.entries) == 0 {
		return nil, nil
	}
	head, _ := s.LedgerHead(ctx)
	c := protocol.Checkpoint{RegistryScope: scope, RegistryKeyID: key, ThroughLedgerIndex: head.LedgerIndex, EntryCount: head.EntryCount,
		LedgerHeadHash: head.EntryHash, PreviousCheckpointHash: protocol.ZeroHash, GeneratedAt: now.Format(time.RFC3339), CheckpointDate: head.AcceptedAt[:10]}
	c.CheckpointHash = protocol.Digest(protocol.CheckpointMessage(c))
	sig, err := sign(c)
	s.checkpoint = store.CheckpointRecord{Checkpoint: c, Signature: sig}
	return []store.CheckpointRecord{s.checkpoint}, err
}
func (s *validationStore) Checkpoint(_ context.Context, date string) (store.CheckpointRecord, error) {
	if s.checkpoint.Checkpoint.CheckpointDate != date {
		return store.CheckpointRecord{}, store.ErrNotFound
	}
	return s.checkpoint, nil
}
func (s *validationStore) MerkleInclusionProof(_ context.Context, index, size int64) (store.MerkleInclusionRecord, error) {
	if len(s.entries) != 2 || index != 1 || size != 0 {
		return store.MerkleInclusionRecord{}, store.ErrNotFound
	}
	a, _ := protocol.MerkleLeafHash(s.entries[0].EntryHash)
	b, _ := protocol.MerkleLeafHash(s.entries[1].EntryHash)
	root, err := protocol.MerkleNodeHash(a, b)
	return store.MerkleInclusionRecord{LedgerIndex: 1, TreeSize: 2, LedgerEntryHash: s.entries[0].EntryHash, LeafHash: a, RootHash: root, AuditPath: []string{b}}, err
}
func (s *validationStore) MerkleConsistencyProof(ctx context.Context, from, to int64) (store.MerkleConsistencyRecord, error) {
	if from != 1 || (to != 0 && to != 2) {
		return store.MerkleConsistencyRecord{}, store.ErrNotFound
	}
	p, err := s.MerkleInclusionProof(ctx, 1, 0)
	return store.MerkleConsistencyRecord{OldTreeSize: 1, NewTreeSize: 2, OldRootHash: p.LeafHash, NewRootHash: p.RootHash, AuditPath: p.AuditPath}, err
}
func (s *validationStore) LeaderboardBoundary(ctx context.Context) (store.LeaderboardBoundary, error) {
	h, _ := s.LedgerHead(ctx)
	return store.LeaderboardBoundary{LedgerIndex: h.LedgerIndex, LedgerHash: h.EntryHash, AuditIndex: s.head.AuditIndex, AuditHash: s.head.AuditHash, ReviewIndex: s.review.ReviewIndex, ReviewHash: s.review.ReviewHash, EligibilityHash: protocol.ZeroHash, TransferEventHash: protocol.ZeroHash}, nil
}
func (s *validationStore) LeaderboardTotalsAtOwnershipTransfer(context.Context, string, string, int64, int64, int64, int64, int64, string) (store.LeaderboardTotals, error) {
	var totals store.LeaderboardTotals
	for _, r := range s.rows {
		totals.MeasuredWeight += r.Weight
	}
	return totals, nil
}
