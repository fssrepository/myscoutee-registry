package sqlite

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Supply signed input to the SQLite adapter directly, without a running API
// or a service bootstrap. Each mutation below is confined to a temporary table.
type recordFixture struct {
	*registryCaseRegressionFixture
	deploymentKey ed25519.PrivateKey
}

func newRecordFixture(t *testing.T) *recordFixture {
	t.Helper()
	f := newAuditFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, der, err := protocol.EncodePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	q := store.RegistrationInput{
		SignerFingerprint: protocol.PublicKeyFingerprint(der), Nonce: "nonce_registration", IdempotencyKey: "key_registration",
		RequestTimestamp: "2026-07-28T00:00:00Z", PublicKeyDER: der, KeyAlgorithm: protocol.KeyAlgorithmEd25519, SoftwareVersion: "test",
		CandidateDeploymentID: registryCaseRegressionDeployment, CandidateRegisteredAt: "2026-07-28T00:00:01Z",
	}
	q.PayloadHash = protocol.Digest(protocol.RegistrationPayload(q.KeyAlgorithm, encoded, q.SoftwareVersion))
	request := protocol.CanonicalRequest("POST", protocol.RegistrationPath, protocol.Version, registryCaseRegressionScope, q.SignerFingerprint, q.RequestTimestamp, q.Nonce, q.IdempotencyKey, q.PayloadHash)
	q.RequestHash = protocol.Digest(request)
	q.RequestSignature = ed25519.Sign(priv, request)
	q.CandidateReceiptSignature = ed25519.Sign(f.privateKey, protocol.RegistrationReceipt(protocol.Version, registryCaseRegressionScope, q.CandidateDeploymentID, q.SignerFingerprint, q.CandidateRegisteredAt, f.registryKeyID))
	if _, dup, err := f.store.RegisterDeployment(t.Context(), q); err != nil || dup {
		t.Fatal(err, dup)
	}
	return &recordFixture{f, priv}
}

func (f *recordFixture) request(path, stamp, nonce, key, hash string) (string, []byte) {
	raw := protocol.CanonicalRequest("POST", path, protocol.Version, registryCaseRegressionScope, registryCaseRegressionDeployment, stamp, nonce, key, hash)
	return protocol.Digest(raw), ed25519.Sign(f.deploymentKey, raw)
}

func (f *recordFixture) snapshot(t *testing.T, revision int64, prior string) string {
	t.Helper()
	q := ledgerIntegrityBatchInput(fmt.Sprintf("snapshot_%d", revision))
	q.RegistryScope, q.Signer, q.DeploymentID = registryCaseRegressionScope, registryCaseRegressionDeployment, registryCaseRegressionDeployment
	q.CandidateBatchID = fmt.Sprintf("batch_%032x", revision)
	q.Kind, q.RulesetVersion, q.Period = protocol.QualifiedMAUKind, protocol.QualifiedMAURuleset, "2026-06"
	q.QualifiedMAUCount, q.Revision, q.SupersedesBatchID = revision+2, revision, prior
	q.PayloadHash = protocol.Digest(protocol.QualifiedMAUPayload(q.Period, q.RulesetVersion, q.QualifiedMAUCount, q.CommitmentHash, q.Revision, q.SupersedesBatchID))
	q.RequestHash, q.DeploymentSignature = f.request(protocol.BatchPath, q.RequestTimestamp, q.Nonce, q.IdempotencyKey, q.PayloadHash)
	record, dup, err := f.store.AcceptInstallationBatch(t.Context(), q, func(e protocol.LedgerEntry, day string) ([]byte, error) {
		receipt := protocol.QualifiedMAUReceiptMessage(protocol.Version, q.RegistryScope, e.BatchID, e.DeploymentID, e.LedgerIndex, e.EntryHash, e.PreviousEntryHash, e.BatchHash, e.Period, e.RulesetVersion, e.QualifiedMAUCount, q.CommitmentHash, revision, prior, e.AcceptedAt, day, f.registryKeyID)
		return ed25519.Sign(f.privateKey, receipt), nil
	})
	if err != nil || dup {
		t.Fatal(err, dup)
	}
	return record.BatchID
}

func (f *recordFixture) revenue(t *testing.T) {
	t.Helper()
	q := revenueInput()
	q.RegistryScope, q.Signer, q.DeploymentID = registryCaseRegressionScope, registryCaseRegressionDeployment, registryCaseRegressionDeployment
	q.PayloadHash = protocol.Digest(protocol.RevenuePayload(q.Kind, q.Period, q.Revision, q.SupersedesBatchID, q.RulesetVersion, q.CommissionRateBasisPoints, q.Currencies))
	q.RequestHash, q.DeploymentSignature = f.request(protocol.RevenueBatchPath, q.RequestTimestamp, q.Nonce, q.IdempotencyKey, q.PayloadHash)
	_, dup, err := f.store.AcceptRevenueBatch(t.Context(), q, func(e protocol.LedgerEntry, in store.RevenueBatchInput, count int64, day string) ([]byte, error) {
		receipt := protocol.RevenueReceiptMessage(protocol.Version, q.RegistryScope, e.BatchID, e.DeploymentID, e.LedgerIndex, e.EntryHash, e.PreviousEntryHash, e.BatchHash, in.Kind, in.Period, in.Revision, in.SupersedesBatchID, in.RulesetVersion, in.CommissionRateBasisPoints, count, e.AcceptedAt, day, f.registryKeyID)
		return ed25519.Sign(f.privateKey, receipt), nil
	})
	if err != nil || dup {
		t.Fatal(err, dup)
	}
}

func TestComponentSignedRevenueAndSupersedingSnapshots(t *testing.T) {
	f := newRecordFixture(t)
	f.snapshot(t, 2, f.snapshot(t, 1, ""))
	f.revenue(t)
	if err := f.store.VerifyRecords(t.Context(), f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
	if err := f.store.VerifyOperationalBoundary(t.Context(), f.publicKey, f.registryKeyID, registryCaseRegressionScope); err != nil {
		t.Fatal(err)
	}
}

func TestComponentRecordAuditLinksBatchesAndNonces(t *testing.T) {
	f := newRecordFixture(t)
	f.snapshot(t, 1, "")
	f.checkAuditRows(t, f.store.VerifyRecords, "deployments", map[string][]string{
		"malformed ID":                                  {"deployment_id='bad'"},
		"invalid public key":                            {"public_key_der=zeroblob(44)"},
		"invalid public-key fingerprint":                {"public_key_fingerprint='other'"},
		"registration payload hash verification failed": {"software_version='new'"},
		"invalid timestamp":                             {"registration_timestamp='bad'", "registered_at='bad'"},
		"registration proof verification failed":        {"registration_nonce='different'"},
		"central receipt verification failed":           {"registration_receipt_signature=zeroblob(64)"},
	})
	f.checkAuditRows(t, f.store.VerifyRecords, "mau_batches", map[string][]string{
		"ledger/batch cardinality mismatch":    {"DELETE"},
		"references an unknown deployment":     {"deployment_id='bad'"},
		"does not match its ledger entry":      {"period='other'", "accepted_at='different'", "qualified_mau_count=5", "payload_hash='" + protocol.ZeroHash + "'"},
		"payload hash verification failed":     {"commitment_hash='other'"},
		"invalid timestamp":                    {"request_timestamp='unknown'"},
		"deployment proof verification failed": {"request_nonce='changed'"},
		"central receipt verification failed":  {"receipt_signature=zeroblob(64)"},
	})
	f.checkAuditRows(t, f.store.VerifyRecords, "idempotency_records", map[string][]string{
		"invalid payload hash":                   {"payload_hash='bad'"},
		"invalid deployment result":              {"signer='bad' WHERE result_type='deployment'", "result_id='other' WHERE result_type='deployment'"},
		"invalid payload":                        {"payload_hash='" + protocol.ZeroHash + "' WHERE result_type='deployment'"},
		"invalid batch result":                   {"signer='other' WHERE result_type='batch'", "idempotency_key='other' WHERE result_type='batch'", "result_id='other' WHERE result_type='batch'"},
		"missing its idempotency record":         {"DELETE WHERE result_type='batch'"},
		"missing its initial idempotency record": {"DELETE WHERE result_type='deployment'"},
	})
	f.checkAuditRows(t, f.store.VerifyRecords, "used_nonces", map[string][]string{
		"invalid persisted metadata":               {"request_hash='bad'", "payload_hash='bad'", "request_timestamp='bad'", "accepted_at='bad'"},
		"invalid idempotency link":                 {"idempotency_key='other'", "result_id='other'", "payload_hash='" + protocol.ZeroHash + "'"},
		"signed request proof verification failed": {"nonce='other'"},
		"has no accepted nonce proof":              {"DELETE"},
	})
}

func TestComponentRevenueRecordAudit(t *testing.T) {
	f := newRecordFixture(t)
	f.revenue(t)
	f.checkAuditRows(t, f.store.VerifyRecords, "revenue_batches", map[string][]string{
		"ledger/batch cardinality mismatch":    {"DELETE"},
		"invalid protocol metadata":            {"commission_rate_basis_points=0", "currency_count=-1"},
		"non-monotonic revision":               {"revision=2"},
		"supersedes another batch":             {"supersedes_batch_id='bad'"},
		"invalid timestamp":                    {"request_timestamp='bad'"},
		"deployment proof verification failed": {"request_nonce='changed'"},
		"central receipt verification failed":  {"receipt_signature=zeroblob(64)"},
	})
	f.checkAuditRows(t, f.store.VerifyRecords, "revenue_query_rows", map[string][]string{
		"mismatched direct query row": {"ledger_index=77", "revision=2", "deployment_id='other'", "source_entry_hash='bad'", "period='bad'"},
		"invalid currency query row":  {"currency_code='ZZZ'", "captured_minor=-1", "fraction_digits=10", "payment_count=-1"},
	})
}
