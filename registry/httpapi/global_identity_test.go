package httpapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/cloudflare/circl/oprf"
	"github.com/fssrepository/myscoutee-registry/registry/globalidentity"
	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const identityMonth = "2026-06"

type identityClient struct {
	key  *identity.SigningKey
	now  time.Time
	send func(*testing.T, string, any) (int, []byte)
	operatorDeployment
}

func (c identityClient) stamp() string { return c.now.Format(time.RFC3339) }
func (c identityClient) sign(path, nonce, key string, payload []byte) (string, string) {
	digest := protocol.Digest(payload)
	message := protocol.CanonicalRequest(http.MethodPost, path, protocol.Version, testRegistryScope, c.id, c.stamp(), nonce, key, digest)
	return digest, protocol.EncodeSignature(ed25519.Sign(c.privateKey, message))
}
func (c identityClient) post(t *testing.T, path string, request any, want int, out any) {
	t.Helper()
	status, body := c.send(t, path, request)
	if status != want {
		t.Fatalf("%s: status %d, want %d: %s", path, status, want, body)
	}
	if out != nil {
		decodeResponse(t, body, out)
	}
}
func (c identityClient) link(t *testing.T, commitment string) protocol.GlobalIdentityLinkRequest {
	t.Helper()
	req := protocol.GlobalIdentityLinkRequest{ProtocolVersion: protocol.Version, RegistryScope: testRegistryScope, DeploymentID: c.id, Timestamp: c.stamp(), Nonce: "nonce_identity_link_001", IdempotencyKey: "identity_link_001", KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, NetworkIdentityCommitment: commitment, ConsentVersion: protocol.GlobalIdentityConsentVersion, ConsentEvidenceCommitment: protocol.Digest([]byte("consent")), EffectivePeriod: identityMonth, VerifiedAt: c.stamp()}
	req.PayloadHash, req.Signature = c.sign(protocol.GlobalIdentityLinkPath, req.Nonce, req.IdempotencyKey, protocol.GlobalIdentityLinkPayload(req))
	return req
}
func (c identityClient) presence(submission int, count, revision int64, prior string, all []string, index, chunks int64, part []string) protocol.GlobalIdentityPresenceBatchRequest {
	key := fmt.Sprintf("identity_presence_%d_%d", submission, index)
	req := protocol.GlobalIdentityPresenceBatchRequest{ProtocolVersion: protocol.Version, RegistryScope: testRegistryScope, DeploymentID: c.id, Timestamp: c.stamp(), Nonce: "nonce_" + key, IdempotencyKey: key,
		SubmissionID: fmt.Sprintf("gipsub_%032x", submission), Period: identityMonth, Revision: revision, SupersedesBatchID: prior, ReportedQMAUCount: count, KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, ChunkIndex: index, ChunkCount: chunks, TotalCommitmentCount: int64(len(all)), CommitmentSetHash: protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(all)), Commitments: part}
	req.PayloadHash, req.Signature = c.sign(protocol.GlobalIdentityPresenceBatchPath, req.Nonce, req.IdempotencyKey, protocol.GlobalIdentityPresenceBatchPayload(req))
	return req
}

func (c identityClient) evaluation(t *testing.T, key protocol.GlobalIdentityVOPRFKey) protocol.GlobalIdentityEvaluationRequest {
	t.Helper()
	encoded, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := new(oprf.PublicKey)
	if err = pub.UnmarshalBinary(oprf.SuiteP256, encoded); err != nil {
		t.Fatal(err)
	}
	client := oprf.NewVerifiableClient(oprf.SuiteP256, pub)
	_, request, err := client.Blind([][]byte{[]byte("synthetic member")})
	if err != nil {
		t.Fatal(err)
	}
	input, err := request.Elements[0].MarshalBinaryCompress()
	if err != nil {
		t.Fatal(err)
	}
	req := protocol.GlobalIdentityEvaluationRequest{ProtocolVersion: protocol.Version, RegistryScope: testRegistryScope, DeploymentID: c.id, Timestamp: c.stamp(), Nonce: "nonce_identity_evaluate_001", IdempotencyKey: "identity_evaluate_001", KeyVersion: key.KeyVersion, Suite: key.Suite, BlindedElement: base64.StdEncoding.EncodeToString(input)}
	req.PayloadHash, req.Signature = c.sign(protocol.GlobalIdentityEvaluatePath, req.Nonce, req.IdempotencyKey, protocol.GlobalIdentityEvaluationPayload(req.KeyVersion, req.Suite, req.BlindedElement))
	return req
}

func (c identityClient) checkLinkValidation(t *testing.T) {
	t.Helper()
	valid := c.link(t, protocol.Digest([]byte("test link")))
	check := func(r protocol.GlobalIdentityLinkRequest, status int, code string) {
		t.Helper()
		got, body := c.send(t, protocol.GlobalIdentityLinkPath, r)
		assertAPIError(t, got, body, status, code)
	}
	for _, tc := range []struct {
		status int
		code   string
		change func(*protocol.GlobalIdentityLinkRequest)
	}{
		{400, "unsupported_protocol", func(r *protocol.GlobalIdentityLinkRequest) { r.ProtocolVersion = "0" }},
		{400, "registry_scope_mismatch", func(r *protocol.GlobalIdentityLinkRequest) { r.RegistryScope = "other:scope" }},
		{400, "invalid_request", func(r *protocol.GlobalIdentityLinkRequest) { r.DeploymentID = "invalid" }},
		{404, "deployment_not_found", func(r *protocol.GlobalIdentityLinkRequest) { r.DeploymentID = fmt.Sprintf("dep_%032x", 999) }},
		{400, "invalid_request", func(r *protocol.GlobalIdentityLinkRequest) { r.Nonce = "" }},
		{400, "invalid_request", func(r *protocol.GlobalIdentityLinkRequest) { r.IdempotencyKey = "not a token" }},
		{400, "invalid_timestamp", func(r *protocol.GlobalIdentityLinkRequest) { r.Timestamp = "invalid" }},
		{400, "invalid_payload_hash", func(r *protocol.GlobalIdentityLinkRequest) { r.PayloadHash = "" }},
		{400, "invalid_payload_hash", func(r *protocol.GlobalIdentityLinkRequest) { r.PayloadHash = protocol.ZeroHash }},
		{401, "invalid_signature", func(r *protocol.GlobalIdentityLinkRequest) { r.Signature = "" }},
		{401, "invalid_signature", func(r *protocol.GlobalIdentityLinkRequest) { r.Nonce += "_different" }},
	} {
		r := valid
		tc.change(&r)
		check(r, tc.status, tc.code)
	}
	for name, change := range map[string]func(*protocol.GlobalIdentityLinkRequest){
		"commitment":   func(r *protocol.GlobalIdentityLinkRequest) { r.NetworkIdentityCommitment = "bad" },
		"consent":      func(r *protocol.GlobalIdentityLinkRequest) { r.ConsentEvidenceCommitment = "bad" },
		"period":       func(r *protocol.GlobalIdentityLinkRequest) { r.EffectivePeriod = "2026-13" },
		"timezone":     func(r *protocol.GlobalIdentityLinkRequest) { r.VerifiedAt = "2026-01-01" },
		"invalid date": func(r *protocol.GlobalIdentityLinkRequest) { r.VerifiedAt = "2026-02-31T12:00:00Z" },
		"future": func(r *protocol.GlobalIdentityLinkRequest) {
			r.VerifiedAt = c.now.Add(24 * time.Hour).Format(time.RFC3339)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			change(&r)
			r.PayloadHash, r.Signature = c.sign(protocol.GlobalIdentityLinkPath, r.Nonce, r.IdempotencyKey, protocol.GlobalIdentityLinkPayload(r))
			got, body := c.send(t, protocol.GlobalIdentityLinkPath, r)
			assertAPIError(t, got, body, 400, "invalid_request")
		})
	}
	c.post(t, protocol.GlobalIdentityLinkPath, valid, 201, nil)
}

func (c identityClient) checkManifest(t *testing.T) protocol.GlobalIdentityPresenceBatchRequest {
	t.Helper()
	commitment := protocol.Digest([]byte("manifest"))
	all := []string{commitment, commitment}
	valid := c.presence(1, 2, 1, "", all, 0, 1, all)
	for name, change := range map[string]func(*protocol.GlobalIdentityPresenceBatchRequest){
		"period":              func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.Period = "2026-13" },
		"revision":            func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.Revision = 0 },
		"negative count":      func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ReportedQMAUCount = -1 },
		"submission":          func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.SubmissionID = "invalid" },
		"no chunks":           func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ChunkCount = 0 },
		"too many chunks":     func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ChunkCount = 4097 },
		"negative index":      func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ChunkIndex = -1 },
		"index past end":      func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ChunkIndex = r.ChunkCount },
		"negative total":      func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.TotalCommitmentCount = -1 },
		"over reported count": func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ReportedQMAUCount = 1 },
		"over total":          func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.TotalCommitmentCount = 1 },
		"over capacity": func(r *protocol.GlobalIdentityPresenceBatchRequest) {
			r.TotalCommitmentCount = 4097
			r.ReportedQMAUCount = 4097
		},
		"more chunks than items": func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.ChunkCount = 3 },
		"empty chunk":            func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.Commitments = nil },
		"set hash":               func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.CommitmentSetHash = "bad" },
		"superseded id":          func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.SupersedesBatchID = "bad" },
		"bad item":               func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.Commitments = []string{"invalid"} },
		"unsorted": func(r *protocol.GlobalIdentityPresenceBatchRequest) {
			r.Commitments = []string{commitment, protocol.ZeroHash}
		},
		"missing key": func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.KeyVersion = 0 },
		"unknown key": func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.KeyVersion = 999 },
		"suite":       func(r *protocol.GlobalIdentityPresenceBatchRequest) { r.Suite = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			change(&r)
			r.PayloadHash, r.Signature = c.sign(protocol.GlobalIdentityPresenceBatchPath, r.Nonce, r.IdempotencyKey, protocol.GlobalIdentityPresenceBatchPayload(r))
			status, body := c.send(t, protocol.GlobalIdentityPresenceBatchPath, r)
			code := "invalid_request"
			if r.KeyVersion != valid.KeyVersion || r.Suite != valid.Suite {
				code = "global_identity_key_unavailable"
			}
			assertAPIError(t, status, body, 400, code)
		})
	}
	return valid
}

type identityReplies struct {
	link                          store.GlobalIdentityLink
	event                         store.GlobalIdentityEvent
	originalLink                  store.GlobalIdentityLink
	originalEvent                 store.GlobalIdentityEvent
	snapshot                      protocol.GlobalIdentityDedupSnapshot
	receipts                      map[string]store.GlobalIdentityPresenceRecord
	evaluations                   int64
	evaluation                    *store.GlobalIdentityEvaluationRecord
	lookupErr, countErr, writeErr error
	mutation                      store.GlobalIdentityMutationInput
	presence                      store.GlobalIdentityPresenceInput
}

func (s *validationStore) GlobalIdentityEvaluationByIdempotency(_ context.Context, id, k string) (store.GlobalIdentityEvaluationRecord, error) {
	if s.lookupErr != nil {
		return store.GlobalIdentityEvaluationRecord{}, s.lookupErr
	}
	if e := s.evaluation; e != nil && id == e.DeploymentID && k == e.IdempotencyKey {
		return *e, nil
	}
	return store.GlobalIdentityEvaluationRecord{}, store.ErrNotFound
}
func (s *validationStore) CountGlobalIdentityEvaluationsSince(context.Context, string, string) (int64, error) {
	return s.evaluations, s.countErr
}
func (s *validationStore) AcceptGlobalIdentityEvaluation(_ context.Context, in store.GlobalIdentityEvaluationInput) (store.GlobalIdentityEvaluationRecord, bool, error) {
	if s.writeErr != nil {
		return store.GlobalIdentityEvaluationRecord{}, false, s.writeErr
	}
	s.writes++
	s.evaluation = &store.GlobalIdentityEvaluationRecord{GlobalIdentityEvaluationInput: in}
	return *s.evaluation, false, nil
}
func (s *validationStore) ApplyGlobalIdentityMutation(_ context.Context, in store.GlobalIdentityMutationInput, sign store.GlobalIdentityEventSigner) (store.GlobalIdentityLink, store.GlobalIdentityEvent, bool, error) {
	if s.writeErr != nil {
		return store.GlobalIdentityLink{}, store.GlobalIdentityEvent{}, false, s.writeErr
	}
	if s.originalEvent.RequestHash == in.RequestHash && in.RequestHash != "" {
		return s.originalLink, s.originalEvent, true, nil
	}
	if s.event.RequestHash == in.RequestHash && in.RequestHash != "" {
		return s.link, s.event, true, nil
	}
	s.writes++
	s.mutation = in
	e := store.GlobalIdentityEvent{Action: in.Action, DeploymentID: in.DeploymentID, EventID: in.CandidateEventID, AcceptedAt: in.AcceptedAt, RegistryKeyID: in.RegistryKeyID, PreviousEventHash: s.event.EventHash, EventHash: in.PrivateEventHash, RequestHash: in.RequestHash}
	signature, err := sign(e)
	e.ReceiptSignature = signature
	s.event = e
	s.link = store.GlobalIdentityLink{LinkID: in.LinkID, DeploymentID: in.DeploymentID, LatestEventHash: e.EventHash, Status: protocol.GlobalIdentityLinkActive}
	switch in.Action {
	case protocol.GlobalIdentityActionLink:
		s.link.LinkID = in.CandidateLinkID
		s.originalLink, s.originalEvent = s.link, e
	case protocol.GlobalIdentityActionUnlink:
		s.link.Status = protocol.GlobalIdentityLinkUnlinked
		s.link.InactiveFromPeriod = in.EffectivePeriod
	}
	return s.link, e, false, err
}

func (s *validationStore) AcceptGlobalIdentityPresenceBatch(_ context.Context, in store.GlobalIdentityPresenceInput, _ store.GlobalIdentityEventSigner, sign store.GlobalIdentityPresenceReceiptSigner) (store.GlobalIdentityPresenceRecord, bool, error) {
	if s.writeErr != nil {
		return store.GlobalIdentityPresenceRecord{}, false, s.writeErr
	}
	if r, ok := s.receipts[in.RequestHash]; ok {
		return r, true, nil
	}
	s.writes++
	s.presence = in
	r := store.GlobalIdentityPresenceRecord{
		SubmissionID: in.SubmissionID, DeploymentID: in.DeploymentID, Period: in.Period, Revision: in.Revision,
		ChunkIndex: in.ChunkIndex, ChunkCount: in.ChunkCount, ReceivedChunkCount: in.ChunkIndex + 1,
		TotalCommitmentCount: in.TotalCommitmentCount, CommitmentSetHash: in.CommitmentSetHash,
		Complete: in.ChunkIndex+1 == in.ChunkCount, RequestHash: in.RequestHash, PayloadHash: in.PayloadHash,
		AcceptedAt: in.AcceptedAt, RegistryKeyID: in.RegistryKeyID,
	}
	if r.Complete {
		r.BatchID = in.CandidateBatchID
		r.LinkedObservationCount = in.TotalCommitmentCount
		r.UnlinkedQMAUCount = in.ReportedQMAUCount - in.TotalCommitmentCount
		r.Snapshot = s.snapshot
	}
	signature, err := sign(protocol.GlobalIdentityPresenceBatchResponse{
		ProtocolVersion: protocol.Version, RegistryScope: in.RegistryScope, DeploymentID: r.DeploymentID, SubmissionID: r.SubmissionID,
		Period: r.Period, Revision: r.Revision, ChunkIndex: r.ChunkIndex, ChunkCount: r.ChunkCount, ReceivedChunkCount: r.ReceivedChunkCount,
		TotalCommitmentCount: r.TotalCommitmentCount, CommitmentSetHash: r.CommitmentSetHash, RequestHash: r.RequestHash,
		PayloadHash: r.PayloadHash, AcceptedAt: r.AcceptedAt, Complete: r.Complete, BatchID: r.BatchID, RegistryKeyID: r.RegistryKeyID,
	})
	r.ReceiptSignature = signature
	if s.receipts == nil {
		s.receipts = make(map[string]store.GlobalIdentityPresenceRecord)
	}
	s.receipts[in.RequestHash] = r
	return r, false, err
}

func identityFixture(t *testing.T) (validationFixture, identityClient) {
	t.Helper()
	ring, _, err := globalidentity.LoadOrGenerate(filepath.Join(t.TempDir(), "keys.json"), true, func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	f := newValidationWithKeys(t, ring)
	return f, identityClient{f.key, f.now, f.post, f.d}
}
func TestIdentityRequestRejectionLeavesOriginalRetryable(t *testing.T) {
	f, c := identityFixture(t)
	c.checkLinkValidation(t)
	linked := f.db.mutation
	if f.db.writes != 1 || linked.CandidateLinkID == "" || linked.DeploymentID != f.d.id || linked.RequiredActiveKeyVersion != 1 || linked.PrivateEventHash == "" {
		t.Fatal("invalid link storage request")
	}
	original := c.link(t, protocol.Digest([]byte("next")))
	for _, tc := range []struct {
		err    error
		status int
	}{{store.ErrNotFound, 404}, {store.ErrGlobalIdentityLinkConflict, 409}, {context.DeadlineExceeded, 500}} {
		f.db.writeErr = tc.err
		c.post(t, protocol.GlobalIdentityLinkPath, original, tc.status, nil)
	}
}
func TestIdentityPresenceChecksBeforeCommit(t *testing.T) {
	f, c := identityFixture(t)
	q := c.checkManifest(t)
	for _, tc := range []struct {
		err    error
		status int
	}{{store.ErrNotFound, 404}, {store.ErrGlobalIdentityPresenceConflict, 409}, {nil, 201}} {
		f.db.writeErr = tc.err
		c.post(t, protocol.GlobalIdentityPresenceBatchPath, q, tc.status, nil)
	}
	if f.db.writes != 1 || f.db.presence.SubmissionID != q.SubmissionID || f.db.presence.RequiredActiveKeyVersion != q.KeyVersion || f.db.presence.CommitmentSetHash != q.CommitmentSetHash {
		t.Fatal("invalid presence persistence request")
	}
}

func TestGlobalIdentityEvaluationAndStoredReceipt(t *testing.T) {
	f, c := identityFixture(t)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest("GET", protocol.GlobalIdentityVOPRFKeyPath, nil))
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	var key protocol.GlobalIdentityVOPRFKey
	decodeResponse(t, w.Body.Bytes(), &key)
	q := c.evaluation(t, key)
	for _, change := range []func(*protocol.GlobalIdentityEvaluationRequest){
		func(q *protocol.GlobalIdentityEvaluationRequest) { q.KeyVersion = 0 },
		func(q *protocol.GlobalIdentityEvaluationRequest) { q.Suite = "unknown" },
		func(q *protocol.GlobalIdentityEvaluationRequest) { q.BlindedElement = "bad" },
		func(q *protocol.GlobalIdentityEvaluationRequest) { q.KeyVersion = 2 },
	} {
		invalid := q
		change(&invalid)
		invalid.PayloadHash, invalid.Signature = c.sign(protocol.GlobalIdentityEvaluatePath, invalid.Nonce, invalid.IdempotencyKey, protocol.GlobalIdentityEvaluationPayload(invalid.KeyVersion, invalid.Suite, invalid.BlindedElement))
		c.post(t, protocol.GlobalIdentityEvaluatePath, invalid, 400, nil)
	}
	invalid := q
	invalid.Signature = ""
	c.post(t, protocol.GlobalIdentityEvaluatePath, invalid, 401, nil)
	f.db.lookupErr = context.DeadlineExceeded
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 500, nil)
	f.db.lookupErr = nil
	f.db.countErr = context.DeadlineExceeded
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 500, nil)
	f.db.countErr = nil
	f.db.evaluations = 60
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 429, nil)
	f.db.evaluations = 59
	f.db.writeErr = store.ErrGlobalIdentityRateLimited
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 429, nil)
	f.db.writeErr = nil
	var first, again protocol.GlobalIdentityEvaluationResponse
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 201, &first)
	f.db.evaluations = 60
	c.post(t, protocol.GlobalIdentityEvaluatePath, q, 200, &again)
	if first.Duplicate || first.EvaluatedElement == "" || first.Proof == "" || first.ReceiptSignature == "" || first.PublicKey != key.PublicKey {
		t.Fatal("missing evaluation receipt")
	}
	first.Duplicate = true
	if first != again || f.db.writes != 1 {
		t.Fatal("duplicate evaluation changed or wrote twice")
	}
	other := c.evaluation(t, key)
	c.post(t, protocol.GlobalIdentityEvaluatePath, other, 409, nil)
}

func (c identityClient) source(t *testing.T, count, revision int64, supersedes string) string {
	t.Helper()
	key := fmt.Sprintf("identity_source_%d", revision)
	req := signedQualifiedMAU(t, c.privateKey, c.id, c.stamp(), "nonce_"+key, key, identityMonth, count, protocol.Digest([]byte(key)), revision, supersedes)
	var response protocol.BatchResponse
	c.post(t, protocol.BatchPath, req, 201, &response)
	verifyQualifiedMAUReceipt(t, req, response)
	return response.BatchID
}
func (c identityClient) acceptChunk(t *testing.T, req protocol.GlobalIdentityPresenceBatchRequest, status int) protocol.GlobalIdentityPresenceBatchResponse {
	t.Helper()
	var got protocol.GlobalIdentityPresenceBatchResponse
	c.post(t, protocol.GlobalIdentityPresenceBatchPath, req, status, &got)
	key := c.key.PublicKey()
	if got.RegistryPublicKey != c.key.EncodedPublicKey() || got.RegistryKeyID != c.key.KeyID() {
		t.Fatal("receipt signed by unexpected registry")
	}
	signature, err := base64.StdEncoding.DecodeString(got.ReceiptSignature)
	if err != nil || !ed25519.Verify(key, protocol.GlobalIdentityPresenceChunkReceiptMessage(got), signature) {
		t.Fatal("receipt verification failed", err)
	}
	if got.SubmissionID != req.SubmissionID || got.ChunkIndex != req.ChunkIndex || got.ReceivedChunkCount != req.ChunkIndex+1 || got.Complete != (req.ChunkIndex+1 == req.ChunkCount) || got.Duplicate != (status == 200) || got.PayloadHash != req.PayloadHash {
		t.Fatalf("incorrect receipt %+v", got)
	}
	return got
}
func TestIdentityConsentCorrectionUnlinkAndReplay(t *testing.T) {
	f, c := identityFixture(t)
	original := c.link(t, protocol.Digest([]byte("sample A")))
	bad := original
	bad.ConsentVersion = "retired"
	bad.PayloadHash, bad.Signature = c.sign(protocol.GlobalIdentityLinkPath, bad.Nonce, bad.IdempotencyKey, protocol.GlobalIdentityLinkPayload(bad))
	c.post(t, protocol.GlobalIdentityLinkPath, bad, 400, nil)
	var linked, corrected, unlinked, duplicate protocol.GlobalIdentityMutationResponse
	c.post(t, protocol.GlobalIdentityLinkPath, original, 201, &linked)
	if linked.Link.Status != protocol.GlobalIdentityLinkActive || linked.Link.DeploymentID != c.id || linked.Duplicate || linked.Link.LatestEventHash != linked.Event.EventHash {
		t.Fatal(linked)
	}
	action := protocol.GlobalIdentityLinkActionRequest{ProtocolVersion: protocol.Version, RegistryScope: testRegistryScope, DeploymentID: c.id, Timestamp: c.stamp(), Nonce: "nonce_identity_correct_001", IdempotencyKey: "identity_correct_001", LinkID: linked.Link.LinkID, Action: protocol.GlobalIdentityActionCorrect, ReplacementKeyVersion: 1, ReplacementSuite: original.Suite, ReplacementCommitment: protocol.Digest([]byte("sample B")), ConsentVersion: original.ConsentVersion, ConsentEvidenceCommitment: original.ConsentEvidenceCommitment, VerifiedAt: c.stamp(), EffectivePeriod: identityMonth, ReasonCommitment: protocol.Digest([]byte("correction"))}
	submit := func(req protocol.GlobalIdentityLinkActionRequest, want int, out any) {
		t.Helper()
		req.PayloadHash, req.Signature = c.sign(protocol.GlobalIdentityLinkActionPath, req.Nonce, req.IdempotencyKey, protocol.GlobalIdentityLinkActionPayload(req))
		c.post(t, protocol.GlobalIdentityLinkActionPath, req, want, out)
	}
	for _, change := range []func(*protocol.GlobalIdentityLinkActionRequest){
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.Action = "UNKNOWN" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.LinkID = "invalid" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.EffectivePeriod = "2026-00" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.ReasonCommitment = "bad" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.ReplacementCommitment = "bad" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.ConsentVersion = "retired" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.ConsentEvidenceCommitment = "bad" },
		func(q *protocol.GlobalIdentityLinkActionRequest) { q.VerifiedAt = "invalid" },
	} {
		q := action
		change(&q)
		submit(q, 400, nil)
	}
	c.post(t, protocol.GlobalIdentityLinkActionPath, action, 400, nil)
	submit(action, 201, &corrected)
	if corrected.Link.LinkID != linked.Link.LinkID || corrected.Event.PreviousEventHash != linked.Event.EventHash || corrected.Event.Action != protocol.GlobalIdentityActionCorrect {
		t.Fatal(corrected)
	}
	before := f.db.writes
	submit(action, http.StatusOK, &duplicate)
	corrected.Duplicate = true
	if !reflect.DeepEqual(duplicate, corrected) || f.db.writes != before {
		t.Fatal("correction retry changed the receipt or wrote another event")
	}
	action.Action = protocol.GlobalIdentityActionUnlink
	action.Nonce = "nonce_identity_unlink_001"
	action.IdempotencyKey = "identity_unlink_001"
	submit(action, 400, nil)
	action.ReplacementKeyVersion = 0
	submit(action, 400, nil)
	action.ReplacementSuite = ""
	submit(action, 400, nil)
	action.ReplacementCommitment = ""
	submit(action, 400, nil)
	action.ConsentVersion = ""
	submit(action, 400, nil)
	action.ConsentEvidenceCommitment = ""
	submit(action, 400, nil)
	action.VerifiedAt = ""
	submit(action, 201, &unlinked)
	if unlinked.Link.Status != protocol.GlobalIdentityLinkUnlinked || unlinked.Link.InactiveFromPeriod != identityMonth || unlinked.Event.PreviousEventHash != corrected.Event.EventHash {
		t.Fatal(unlinked)
	}
	c.post(t, protocol.GlobalIdentityLinkPath, original, 200, &duplicate)
	linked.Duplicate = true
	if !reflect.DeepEqual(duplicate, linked) {
		t.Fatal("a retry returned the latest link instead of its original receipt")
	}
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func TestIdentityPresenceAcrossDeploymentsAndRevisions(t *testing.T) {
	f, a := identityFixture(t)
	otherFixture, b := identityFixture(t)
	b.id = fmt.Sprintf("dep_%032x", 2)
	b.send, b.key = f.post, f.key
	f.db.other = otherFixture.db.deployment
	f.db.other.DeploymentID = b.id
	shared := protocol.Digest([]byte("shared synthetic commitment"))
	all := []string{shared, shared}
	for _, client := range []identityClient{a, b} {
		var link protocol.GlobalIdentityMutationResponse
		client.post(t, protocol.GlobalIdentityLinkPath, client.link(t, shared), 201, &link)
		if link.Link.DeploymentID != client.id {
			t.Fatal("wrong deployment")
		}
	}
	first := a.presence(1, 3, 1, "", all, 0, 2, all[:1])
	second := a.presence(1, 3, 1, "", all, 1, 2, all[1:])
	f.db.writeErr = store.ErrNotFound
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, first, 404, nil)
	f.db.writeErr = nil
	source := a.source(t, 3, 1, "")
	f.db.writeErr = store.ErrGlobalIdentityPresenceConflict
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, second, 409, nil)
	wrong := a.presence(2, 4, 1, "", all, 0, 1, all)
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, wrong, 409, nil)
	f.db.writeErr = nil
	partial := a.acceptChunk(t, first, 201)
	if partial.BatchID != "" || partial.Snapshot != nil || partial.Event != nil {
		t.Fatal("partial submission published")
	}
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal("partial audit", err)
	}
	retry := a.acceptChunk(t, first, 200)
	partial.Duplicate = true
	if !reflect.DeepEqual(partial, retry) {
		t.Fatal("chunk retry differs from stored receipt")
	}
	f.db.snapshot = identitySnapshot(3, 2, 1)
	accepted := a.acceptChunk(t, second, 201)
	if accepted.Snapshot == nil || accepted.LinkedCount != 2 || accepted.UnlinkedCount != 1 || accepted.Snapshot.DeduplicatedNetworkQMAU != 2 || accepted.Snapshot.DuplicateReduction != 1 {
		t.Fatal(accepted.Snapshot)
	}
	b.source(t, 2, 1, "")
	f.db.snapshot = identitySnapshot(5, 3, 2)
	other := b.acceptChunk(t, b.presence(3, 2, 1, "", all[:1], 0, 1, all[:1]), 201)
	checkSnapshot := func(want *protocol.GlobalIdentityDedupSnapshot, total, linked, unique, unlinked int64) {
		t.Helper()
		status, body := f.get(t, protocol.GlobalIdentityDedupPathPrefix+identityMonth)
		if status != 200 || bytes.Contains(body, []byte(shared)) || bytes.Contains(body, []byte(a.id)) || bytes.Contains(body, []byte(b.id)) {
			t.Fatalf("invalid public snapshot %d %s", status, body)
		}
		var got protocol.GlobalIdentityDedupSnapshot
		decodeResponse(t, body, &got)
		if want == nil || got != *want || got.ReportedQMAUCount != total || got.LinkedObservationCount != linked || got.GloballyUniqueLinkedCount != unique || got.UnlinkedQMAUCount != unlinked || got.DeduplicatedNetworkQMAU != unique+unlinked || got.DuplicateReduction != linked-unique || got.CoveredDeploymentCount != 2 {
			t.Fatalf("incorrect aggregate: %+v, receipt %+v", got, want)
		}
	}
	checkSnapshot(other.Snapshot, 5, 3, 1, 2)
	a.source(t, 1, 2, source)
	f.db.writeErr = store.ErrGlobalIdentityPresenceConflict
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, a.presence(4, 1, 2, "", nil, 0, 1, []string{}), 409, nil)
	f.db.writeErr = nil
	f.db.snapshot = identitySnapshot(3, 1, 2)
	revised := a.acceptChunk(t, a.presence(5, 1, 2, accepted.BatchID, nil, 0, 1, []string{}), 201)
	checkSnapshot(revised.Snapshot, 3, 1, 1, 2)
	retry = a.acceptChunk(t, second, 200)
	accepted.Duplicate = true
	if !reflect.DeepEqual(accepted, retry) {
		t.Fatal("historical retry changed after revision")
	}
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal("revised audit", err)
	}
}

// A newer QMAU report may replace a local, unsent presence report. In that
// case there is no previous presence batch to supersede in the registry.
func TestFirstPresenceMayFollowRevisedSource(t *testing.T) {
	f, c := identityFixture(t)
	first := c.source(t, 2, 1, "")
	second := c.source(t, 1, 2, first)
	f.db.writeErr = store.ErrGlobalIdentityPresenceConflict
	c.post(t, protocol.GlobalIdentityPresenceBatchPath, c.presence(20, 1, 2, first, nil, 0, 1, []string{}), 409, nil)
	f.db.writeErr = nil
	accepted := c.acceptChunk(t, c.presence(21, 1, 2, "", nil, 0, 1, []string{}), 201)
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal("first presence audit", err)
	}
	c.source(t, 2, 3, second)
	f.db.writeErr = store.ErrGlobalIdentityPresenceConflict
	c.post(t, protocol.GlobalIdentityPresenceBatchPath, c.presence(22, 2, 3, "", nil, 0, 1, []string{}), 409, nil)
	f.db.writeErr = nil
	c.acceptChunk(t, c.presence(23, 2, 3, accepted.BatchID, nil, 0, 1, []string{}), 201)
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal("successor audit", err)
	}
}

func TestPresenceManifestValidation(t *testing.T) {
	f, c := identityFixture(t)
	for _, tc := range []struct {
		period, code string
		status       int
	}{{"2026-13", "invalid_request", 400}, {identityMonth, "global_identity_snapshot_not_found", 404}} {
		status, body := f.get(t, protocol.GlobalIdentityDedupPathPrefix+tc.period)
		assertAPIError(t, status, body, tc.status, tc.code)
	}
	valid := c.checkManifest(t)
	commitment := valid.Commitments[0]
	c.source(t, 2, 1, "")
	f.db.writeErr = store.ErrGlobalIdentityLinkConflict
	c.post(t, protocol.GlobalIdentityPresenceBatchPath, valid, 409, nil)
	f.db.writeErr = nil
	c.post(t, protocol.GlobalIdentityLinkPath, c.link(t, commitment), 201, nil)
	c.acceptChunk(t, valid, 201)
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStagedPresenceReservesNonceAndIdempotencyKey(t *testing.T) {
	f, c := identityFixture(t)
	shared := protocol.Digest([]byte("shared"))
	c.post(t, protocol.GlobalIdentityLinkPath, c.link(t, shared), http.StatusCreated, nil)
	c.source(t, 2, 1, "")
	all := []string{shared, shared}
	first := c.presence(1, 2, 1, "", all, 0, 2, all[:1])
	c.acceptChunk(t, first, http.StatusCreated)
	for _, tc := range []struct {
		nonce, key, code string
		err              error
	}{
		{first.Nonce, "another_link_01", "replay_conflict", store.ErrReplayConflict},
		{"another_nonce_02", first.IdempotencyKey, "idempotency_conflict", store.ErrIdempotencyConflict},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f.db.writeErr = tc.err
			defer func() { f.db.writeErr = nil }()
			link := c.link(t, protocol.Digest([]byte(tc.code)))
			link.Nonce, link.IdempotencyKey = tc.nonce, tc.key
			link.PayloadHash, link.Signature = c.sign(protocol.GlobalIdentityLinkPath, link.Nonce, link.IdempotencyKey, protocol.GlobalIdentityLinkPayload(link))
			status, body := f.post(t, protocol.GlobalIdentityLinkPath, link)
			assertAPIError(t, status, body, http.StatusConflict, tc.code)
		})
	}
	c.acceptChunk(t, first, http.StatusOK)
	c.acceptChunk(t, c.presence(1, 2, 1, "", all, 1, 2, all[1:]), http.StatusCreated)
	if err := f.svc.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func identitySnapshot(total, linked, deployments int64) protocol.GlobalIdentityDedupSnapshot {
	return protocol.GlobalIdentityDedupSnapshot{RegistryScope: testRegistryScope, Period: identityMonth, ReportedQMAUCount: total, LinkedObservationCount: linked, GloballyUniqueLinkedCount: 1, UnlinkedQMAUCount: total - linked, DeduplicatedNetworkQMAU: 1 + total - linked, DuplicateReduction: linked - 1, CoveredDeploymentCount: deployments}
}

func TestIdentityMissingKeys(t *testing.T) {
	f := newValidationFixture(t)
	status, body := f.get(t, protocol.GlobalIdentityVOPRFKeyPath)
	if status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("global_identity_unavailable")) {
		t.Fatal(status, string(body))
	}
}

type identityAuditFailure struct{ *validationStore }

func (identityAuditFailure) OperationalRevision(context.Context) (store.OperationalRevision, error) {
	return 0, store.ErrInconsistentState
}

func TestIdentityFailureBeforePersistence(t *testing.T) {
	f := newValidationFixture(t)
	c := identityClient{f.key, f.now, f.post, f.d}
	ring, _, err := globalidentity.LoadOrGenerate(filepath.Join(t.TempDir(), "keys.json"), true, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	opts := service.Options{GlobalIdentityKeys: ring, RegistryScope: testRegistryScope, TimestampSkew: time.Minute, Now: func() time.Time { return f.now }}
	healthy := service.New(f.db, f.key, opts)
	key, err := healthy.CurrentGlobalIdentityVOPRFKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	evaluation := c.evaluation(t, key)
	presence := c.presence(1, 1, 1, "", nil, 0, 1, nil)
	check := func(err error, code string) {
		t.Helper()
		if req, ok := service.IsRequestError(err); !ok || req.Code != code {
			t.Fatalf("got %v, want %s", err, code)
		}
	}
	_, err = f.svc.EvaluateGlobalIdentity(t.Context(), evaluation)
	check(err, "global_identity_unavailable")
	_, err = f.svc.SubmitGlobalIdentityPresenceBatch(t.Context(), presence)
	check(err, "global_identity_key_unavailable")
	unavailable := service.New(identityAuditFailure{f.db}, f.key, opts)
	_, err = unavailable.CurrentGlobalIdentityVOPRFKey(t.Context())
	check(err, "registry_integrity_unavailable")
	_, err = unavailable.EvaluateGlobalIdentity(t.Context(), evaluation)
	check(err, "registry_integrity_unavailable")
	_, err = unavailable.SubmitGlobalIdentityPresenceBatch(t.Context(), presence)
	check(err, "registry_integrity_unavailable")
	invalid := presence
	invalid.Signature = ""
	_, err = healthy.SubmitGlobalIdentityPresenceBatch(t.Context(), invalid)
	check(err, "invalid_signature")
	items := make([]string, 4097)
	_, err = healthy.SubmitGlobalIdentityPresenceBatch(t.Context(), c.presence(2, 4097, 1, "", items, 0, 2, items))
	check(err, "invalid_request")
	for _, fail := range []string{"gieval_", "gievt_", "batch_"} {
		opts.NewID = func(prefix string) (string, error) {
			if prefix == fail {
				return "", context.Canceled
			}
			return fmt.Sprintf("%s%032x", prefix, 1), nil
		}
		svc := service.New(f.db, f.key, opts)
		if fail == "gieval_" {
			_, err = svc.EvaluateGlobalIdentity(t.Context(), evaluation)
		} else {
			_, err = svc.SubmitGlobalIdentityPresenceBatch(t.Context(), presence)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatal(fail, err)
		}
	}
	opts.RegistryScope = "bad scope"
	evaluation.RegistryScope = opts.RegistryScope
	_, err = service.New(f.db, f.key, opts).EvaluateGlobalIdentity(t.Context(), evaluation)
	check(err, "registry_scope_mismatch")
	f.assertEmpty(t)
}
