package service

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// Only implement the reads used to establish a trusted revision. A second
// connection can commit between either pair of revision reads.
type auditStore struct {
	store.Store
	fail              string
	failure           error
	reads, boundaries int
	revision          store.OperationalRevision
	concurrent        bool
}

func (s *auditStore) check(name string) error {
	if s.fail == name {
		return s.failure
	}
	return nil
}
func (s *auditStore) OperationalRevision(context.Context) (store.OperationalRevision, error) {
	s.reads++
	if s.reads == 1 {
		return s.revision, s.check("before")
	}
	if s.concurrent {
		s.revision++
	}
	return s.revision, s.check("after")
}
func (s *auditStore) VerifyOperationalBoundary(context.Context, ed25519.PublicKey, string, string) error {
	s.boundaries++
	return s.check("boundary")
}
func (s *auditStore) VerifyLedger(context.Context) error           { return s.check("ledger") }
func (s *auditStore) VerifyLedgerWeightRows(context.Context) error { return s.check("weights") }
func (s *auditStore) VerifyRecords(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("records")
}
func (s *auditStore) VerifySettlements(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("settlements")
}
func (s *auditStore) VerifyCheckpoints(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("checkpoints")
}
func (s *auditStore) VerifyOperatorNetwork(context.Context, []byte, string, string) error {
	return s.check("operators")
}
func (s *auditStore) VerifyAnnouncements(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("announcements")
}
func (s *auditStore) VerifyRegistryCases(context.Context, []byte, string, string) error {
	return s.check("cases")
}
func (s *auditStore) VerifyExitReviews(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("reviews")
}
func (s *auditStore) VerifyOwnershipTransfers(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("transfers")
}
func (s *auditStore) VerifyExitAllocations(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("allocations")
}
func (s *auditStore) VerifyGlobalIdentities(context.Context, ed25519.PublicKey, string, string) error {
	return s.check("identities")
}
func (s *auditStore) VerifyMerkleTree(context.Context) error { return s.check("tree") }

func TestRevisionTrustRequiresStableSuccessfulAudit(t *testing.T) {
	key, _, err := identity.LoadOrGenerate(filepath.Join(t.TempDir(), "registry.pem"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, full := range []bool{false, true} {
		checks := []string{"before", "after", "cases", "reviews", "transfers", "allocations", "concurrent"}
		if full {
			checks = append(checks, "ledger", "weights", "records", "settlements", "checkpoints", "operators", "announcements", "identities", "tree")
		} else {
			checks = append(checks, "boundary")
		}
		for _, check := range checks {
			t.Run(fmt.Sprintf("full=%t/%s", full, check), func(t *testing.T) {
				ctx := t.Context()
				db := &auditStore{fail: check, failure: errors.New("storage failed"), concurrent: check == "concurrent"}
				s := New(db, key, Options{RegistryScope: "example:checks"})
				verify := s.verifyOperationalState
				if full {
					verify = s.VerifyState
				}
				want := db.failure
				if db.concurrent {
					want = store.ErrInconsistentState
				}
				if err := verify(ctx); !errors.Is(err, want) || s.operationalRevisionTrusted {
					t.Fatalf("unverified revision trusted or wrong error: %v", err)
				}
				db.fail, db.concurrent = "", false
				if full {
					if err := s.verifyOperationalState(ctx); !errors.Is(err, want) {
						t.Fatal("failed audit must block ordinary reads", err)
					}
				}
				if err := verify(ctx); err != nil {
					t.Fatal("retry", err)
				}
				reads, boundaries, runs := db.reads, db.boundaries, s.FullVerificationRuns()
				if err := s.verifyOperationalState(ctx); err != nil || db.reads != reads+1 || db.boundaries != boundaries || s.FullVerificationRuns() != runs {
					t.Fatal("repeated audit on unchanged data", err)
				}
				db.revision++
				if err := s.verifyOperationalState(ctx); err != nil || db.boundaries != boundaries+1 || s.FullVerificationRuns() != runs || s.trustedOperationalRevision != db.revision {
					t.Fatal("external write must revalidate exactly once", err)
				}
			})
		}
	}
}

type ledgerReadStore struct {
	auditStore
	err           error
	publicKey     []byte
	finalizations int
}

func (s *ledgerReadStore) Ping(context.Context) error { return s.err }
func (s *ledgerReadStore) Checkpoint(context.Context, string) (store.CheckpointRecord, error) {
	return store.CheckpointRecord{}, s.err
}
func (s *ledgerReadStore) FinalizeCompletedCheckpoints(_ context.Context, _ time.Time, _, _ string, sign store.CheckpointSigner) ([]store.CheckpointRecord, error) {
	s.finalizations++
	if s.fail == "finalize" && s.finalizations <= 2 {
		return nil, s.failure
	}
	cp := protocol.Checkpoint{CheckpointDate: "2026-07-27"}
	signature, err := sign(cp)
	return []store.CheckpointRecord{{Checkpoint: cp, Signature: signature}}, err
}
func (s *ledgerReadStore) BatchReceipt(context.Context, string) (store.BatchRecord, error) {
	return store.BatchRecord{}, s.err
}
func (s *ledgerReadStore) RevenueBatchReceipt(context.Context, string) (store.RevenueBatchRecord, error) {
	return store.RevenueBatchRecord{}, s.err
}
func (s *ledgerReadStore) Deployment(context.Context, string) (store.Deployment, error) {
	return store.Deployment{PublicKeyDER: s.publicKey}, s.err
}
func (s *ledgerReadStore) MerkleInclusionProof(context.Context, int64, int64) (store.MerkleInclusionRecord, error) {
	return store.MerkleInclusionRecord{}, s.err
}
func (s *ledgerReadStore) MerkleConsistencyProof(context.Context, int64, int64) (store.MerkleConsistencyRecord, error) {
	return store.MerkleConsistencyRecord{OldTreeSize: 2, NewTreeSize: 1}, s.err
}
func (s *ledgerReadStore) GlobalIdentityDedupSnapshot(context.Context, string) (protocol.GlobalIdentityDedupSnapshot, error) {
	return protocol.GlobalIdentityDedupSnapshot{}, s.err
}

func TestCheckpointWorkerRetriesAndStops(t *testing.T) {
	db := &ledgerReadStore{auditStore: auditStore{fail: "finalize", failure: errors.New("write unavailable")}}
	s := signedService(t, db)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.RunCheckpointWorker(ctx, time.Hour)
		}()
		synctest.Wait()
		// Initial call and first tick fail, the second tick succeeds.
		for range 2 {
			time.Sleep(time.Hour)
			synctest.Wait()
		}
		cancel()
		<-done
		if db.finalizations != 3 || s.FullVerificationRuns() != 3 {
			t.Fatal(db.finalizations, s.FullVerificationRuns())
		}
	})
}

func TestLedgerReadFailures(t *testing.T) {
	ctx := t.Context()
	offline := errors.New("storage unavailable")
	db := &ledgerReadStore{err: offline}
	s := signedService(t, db)
	id := strings.Repeat("a", 32)
	for _, read := range []func() error{
		func() error { _, err := s.Health(ctx); return err },
		func() error { _, err := s.Receipt(ctx, "batch_"+id); return err },
		func() error { _, err := s.RevenueReceipt(ctx, "revbatch_"+id); return err },
		func() error { _, err := s.Checkpoint(ctx, "2026-07-27"); return err },
		func() error { _, err := s.GlobalIdentityDedupSnapshot(ctx, "2026-07"); return err },
		func() error { _, err := s.MerkleInclusionProof(ctx, 1, 1); return err },
		func() error { _, err := s.MerkleConsistencyProof(ctx, 1, 2); return err },
	} {
		if err := read(); !errors.Is(err, offline) {
			t.Fatal(err)
		}
	}
	db.err = nil
	db.fail = "ledger"
	db.failure = offline
	if _, err := s.Checkpoint(ctx, "2026-07-26"); !errors.Is(err, offline) || db.finalizations != 1 {
		t.Fatal(err, db.finalizations)
	}
	if _, err := s.GlobalIdentityDedupSnapshot(ctx, "2026-07"); err == nil {
		t.Fatal("served data after failed audit")
	}
	if _, err := s.CurrentGlobalIdentityVOPRFKey(ctx); err == nil {
		t.Fatal("served an unconfigured identity key")
	}
}

func TestProofInputsAndStorageResults(t *testing.T) {
	s := signedService(t, &ledgerReadStore{})
	for _, tc := range []struct {
		first, second int64
		want          string
	}{
		{-1, 1, "invalid_request"}, {1, -1, "invalid_request"}, {1, 2, "failed verification"},
	} {
		_, inclusion := s.MerkleInclusionProof(t.Context(), tc.first, tc.second)
		_, consistency := s.MerkleConsistencyProof(t.Context(), tc.first, tc.second)
		for _, err := range []error{inclusion, consistency} {
			if req, ok := IsRequestError(err); ok {
				if req.Code != tc.want {
					t.Fatal(req)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal(err)
			}
		}
	}
}

func TestStoredDeploymentValidation(t *testing.T) {
	ctx := t.Context()
	db := &ledgerReadStore{}
	s := signedService(t, db)
	id := "dep_" + strings.Repeat("a", 32)
	at := s.canonicalNow().Format(time.RFC3339)
	hash := protocol.Digest(nil)
	const nonce, key = "nonce-001", "request-1"
	submit := func() error {
		_, err := s.SubmitBatch(ctx, protocol.BatchRequest{ProtocolVersion: protocol.Version, RegistryScope: s.RegistryScope(),
			DeploymentID: id, Timestamp: at, Nonce: nonce, IdempotencyKey: key, PayloadHash: hash})
		return err
	}
	revenue := func() error {
		_, err := s.SubmitRevenueBatch(ctx, protocol.RevenueBatchRequest{ProtocolVersion: protocol.Version, RegistryScope: s.RegistryScope(),
			DeploymentID: id, Timestamp: at, Nonce: nonce, IdempotencyKey: key, PayloadHash: hash})
		return err
	}
	identityRequest := func() error {
		_, _, err := s.verifyGlobalIdentityRequest(ctx, protocol.GlobalIdentityLinkPath, protocol.Version, s.RegistryScope(), id, at, nonce, key, hash, "", nil)
		return err
	}
	offline := errors.New("unavailable")
	publicDER, err := x509.MarshalPKIXPublicKey(s.signingKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []func() error{submit, revenue, identityRequest} {
		db.err = offline
		if err := call(); !errors.Is(err, offline) {
			t.Fatal(err)
		}
		db.err = store.ErrNotFound
		if req, ok := IsRequestError(call()); !ok || req.Code != "deployment_not_found" {
			t.Fatal(req)
		}
		db.err = nil
		db.publicKey = []byte("invalid")
		if err := call(); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
		db.publicKey = publicDER
		if req, ok := IsRequestError(call()); !ok || req.Code != "invalid_signature" {
			t.Fatal(req)
		}
	}
	other, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.ParsePublicKeyDER(der); err == nil {
		t.Fatal("accepted a non-signing deployment key")
	}
	if !ValidatePublicID(CleanPathValue(" "+id+" ")) || !ValidatePublicID("batch_"+strings.Repeat("b", 32)) || ValidatePublicID("dep_bad") {
		t.Fatal("incorrect public ID normalization")
	}
}

func TestWriteIDSourceFailures(t *testing.T) {
	ctx := t.Context()
	db := &ledgerReadStore{}
	s := signedService(t, db)
	db.publicKey = s.signingKey.PublicKeyDER()
	id := "dep_" + strings.Repeat("a", 32)
	scope, stamp := s.RegistryScope(), s.canonicalNow().Format(time.RFC3339)
	const nonce, key = "nonce-001", "request-1"
	sign := func(path, subject, scope, hash string) string {
		return protocol.EncodeSignature(s.signingKey.Sign(protocol.CanonicalRequest("POST", path, protocol.Version,
			scope, subject, stamp, nonce, key, hash)))
	}
	reg := protocol.RegistrationRequest{ProtocolVersion: protocol.Version, RegistryScope: scope, Nonce: nonce,
		IdempotencyKey: key, Timestamp: stamp, KeyAlgorithm: protocol.KeyAlgorithmEd25519, PublicKey: s.signingKey.EncodedPublicKey(), SoftwareVersion: "1.0.0"}
	reg.PayloadHash = protocol.Digest(protocol.RegistrationPayload(reg.KeyAlgorithm, reg.PublicKey, reg.SoftwareVersion))
	reg.Signature = sign(protocol.RegistrationPath, s.signingKey.Fingerprint(), scope, reg.PayloadHash)
	batch := protocol.BatchRequest{ProtocolVersion: protocol.Version, RegistryScope: scope, Nonce: nonce, IdempotencyKey: key,
		Timestamp: stamp, DeploymentID: id, Kind: protocol.QualifiedMAUKind, Period: "2026-06", Revision: 1,
		RulesetVersion: protocol.QualifiedMAURuleset, QualifiedMAUCount: 3, CommitmentHash: protocol.ZeroHash}
	batch.PayloadHash = protocol.Digest(protocol.QualifiedMAUPayload(batch.Period, batch.RulesetVersion, 3, batch.CommitmentHash, 1, ""))
	batch.Signature = sign(protocol.BatchPath, id, scope, batch.PayloadHash)
	revenue := protocol.RevenueBatchRequest{ProtocolVersion: protocol.Version, RegistryScope: scope, Nonce: nonce, IdempotencyKey: key,
		Timestamp: stamp, DeploymentID: id, Kind: protocol.RevenueKind, Period: "2026-06-30", Revision: 1,
		RulesetVersion: protocol.RevenueRulesetVersion, CommissionRateBasisPoints: protocol.RevenueCommissionBasisPoints, Currencies: []protocol.RevenueCurrency{}}
	revenue.PayloadHash = protocol.Digest(protocol.RevenuePayload(revenue.Kind, revenue.Period, 1, "", revenue.RulesetVersion,
		revenue.CommissionRateBasisPoints, revenue.Currencies))
	revenue.Signature = sign(protocol.RevenueBatchPath, id, scope, revenue.PayloadHash)
	mutation := func() error {
		_, err := s.applyGlobalIdentityMutation(ctx, store.GlobalIdentityMutationInput{Action: protocol.GlobalIdentityActionLink})
		return err
	}
	offline := errors.New("identifiers unavailable")
	for target, call := range map[string]func() error{
		"dep_":      func() error { _, err := s.RegisterDeployment(ctx, reg); return err },
		"batch_":    func() error { _, err := s.SubmitBatch(ctx, batch); return err },
		"revbatch_": func() error { _, err := s.SubmitRevenueBatch(ctx, revenue); return err },
		"stl_":      func() error { _, err := s.CalculateSettlement(ctx, "2026-06", "EUR"); return err },
		"gievt_":    mutation, "gil_": mutation, "gid_": mutation,
	} {
		t.Run(target, func(t *testing.T) {
			s.newID = func(prefix string) (string, error) {
				if prefix == target {
					return "", offline
				}
				return prefix + strings.Repeat("b", 32), nil
			}
			if err := call(); !errors.Is(err, offline) {
				t.Fatal(target, err)
			}
		})
	}
	invalidBatch := batch
	invalidBatch.RulesetVersion = "unsupported"
	_, invalidErr := s.SubmitBatch(ctx, invalidBatch)
	if req, ok := IsRequestError(invalidErr); !ok || req.Code != "invalid_qmau_snapshot" {
		t.Fatal(invalidErr)
	}
	s.integrityFailure = offline
	_, revenueErr := s.SubmitRevenueBatch(ctx, revenue)
	if req, ok := IsRequestError(revenueErr); !ok || req.Code != "registry_integrity_unavailable" {
		t.Fatal(revenueErr)
	}
	s.integrityFailure = nil
	other := "example:other"
	batch.RegistryScope = other
	batch.Signature = sign(protocol.BatchPath, id, other, batch.PayloadHash)
	revenue.RegistryScope = other
	revenue.Signature = sign(protocol.RevenueBatchPath, id, other, revenue.PayloadHash)
	_, e1 := s.SubmitBatch(ctx, batch)
	_, e2 := s.SubmitRevenueBatch(ctx, revenue)
	for _, err := range []error{e1, e2} {
		if req, ok := IsRequestError(err); !ok || req.Code != "registry_scope_mismatch" {
			t.Fatal(err)
		}
	}
	s.integrityFailure = offline
	if req, ok := IsRequestError(mutation()); !ok || req.Code != "registry_integrity_unavailable" {
		t.Fatal(req)
	}
}

func TestIdentityCanonicalInputs(t *testing.T) {
	for _, value := range []string{"", "AA==\n", "bad", "AAE=", "AB=="} {
		if _, err := decodeCanonicalBase64("input", value, 1); err == nil {
			t.Fatal(value)
		}
	}
	if got, err := decodeCanonicalBase64("input", "AA==", 1); err != nil || len(got) != 1 || got[0] != 0 {
		t.Fatal(got, err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, value := range []string{"invalidZ", "2026-01-01T00:01:01Z", "2026-01-01T00:00:00+00:00", "\nZ"} {
		if err := validateHistoricalTimestamp("time", value, now); err == nil {
			t.Fatal(value)
		}
	}
	if err := validateHistoricalTimestamp("time", "2026-01-01T00:01:00Z", now); err != nil {
		t.Fatal(err)
	}
	if firstNonEmpty("", "") != "" || firstNonEmpty("", "a", "b") != "a" {
		t.Fatal("unexpected fallback")
	}
}

func TestCanonicalInputBoundaries(t *testing.T) {
	for _, token := range []string{strings.Repeat("x", 129), "abcdefgh\x7f"} {
		if err := validateToken("nonce", token); err == nil {
			t.Fatalf("accepted %q", token)
		}
	}
	if err := validateCanonicalText("name", "\xff", 1, 10); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	if validUTCTimestamp("2026-01-01T00:00:00\nZ") {
		t.Fatal("accepted embedded newline")
	}
	if validateSafeHTTPSURL("link", "https:opaque", false) == nil {
		t.Fatal("accepted opaque URL")
	}
	if s := New(nil, nil, Options{ValuationMultiplierBasisPoints: 125}); s.valuationMultiplierBasisPoints != 125 {
		t.Fatal(s.valuationMultiplierBasisPoints)
	}
}

func TestOperatorTokenIssueFailures(t *testing.T) {
	db := &ledgerReadStore{}
	s := signedService(t, db)
	ctx := t.Context()
	request := protocol.OperatorActionRequest{ProtocolVersion: protocol.Version, RegistryScope: s.RegistryScope(),
		Timestamp: s.canonicalNow().Format(time.RFC3339), Nonce: "nonce-001", IdempotencyKey: "request-1",
		DeploymentID: "dep_" + strings.Repeat("a", 32), Action: protocol.OperatorActionIssueClientToken, TokenTTLSeconds: 120}
	validated, err := validateOperatorActionRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	request.PayloadHash = operatorActionRequestPayloadHash(request, validated)
	request.Signature = protocol.EncodeSignature(s.signingKey.Sign(protocol.CanonicalRequest("POST", protocol.OperatorActionPath,
		request.ProtocolVersion, request.RegistryScope, request.DeploymentID, request.Timestamp, request.Nonce, request.IdempotencyKey, request.PayloadHash)))
	apply := func() error { _, err := s.ApplyOperatorAction(ctx, request); return err }
	offline := errors.New("offline")
	db.err = store.ErrNotFound
	if e, ok := IsRequestError(apply()); !ok || e.Code != "deployment_not_found" {
		t.Fatal(e)
	}
	db.err = offline
	if err := apply(); !errors.Is(err, offline) {
		t.Fatal(err)
	}
	db.err = nil
	if err := apply(); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	db.publicKey = s.signingKey.PublicKeyDER()
	s.integrityFailure = offline
	if e, ok := IsRequestError(apply()); !ok || e.Code != "registry_integrity_unavailable" {
		t.Fatal(e)
	}
	s.integrityFailure = nil
	for _, fail := range []string{"opa_", "opt_", "opc_"} {
		var prefixes []string
		s.newID = func(prefix string) (string, error) {
			prefixes = append(prefixes, prefix)
			if prefix == fail {
				return "", offline
			}
			return prefix + strings.Repeat("b", 32), nil
		}
		if err := apply(); !errors.Is(err, offline) || prefixes[len(prefixes)-1] != fail {
			t.Fatal(fail, prefixes, err)
		}
	}
}

func TestOperatorRevocationRejectsMixedFields(t *testing.T) {
	for _, action := range []string{protocol.OperatorActionRevokeClientToken, protocol.OperatorActionRevokeGroupLink} {
		for _, mutate := range []func(*protocol.OperatorActionRequest){
			func(r *protocol.OperatorActionRequest) { r.OperatorName = "test" },
			func(r *protocol.OperatorActionRequest) { r.VerificationContactRole = "operator" },
			func(r *protocol.OperatorActionRequest) { r.AuthorityAttested = true },
		} {
			req := protocol.OperatorActionRequest{Action: action}
			if action == protocol.OperatorActionRevokeClientToken {
				req.TokenID = "opt_" + strings.Repeat("a", 32)
			} else {
				req.LinkID = "opl_" + strings.Repeat("b", 32)
			}
			if _, err := validateOperatorActionRequest(req); err != nil {
				t.Fatal(err)
			}
			mutate(&req)
			if _, err := validateOperatorActionRequest(req); err == nil {
				t.Fatal(req)
			}
		}
	}
}
