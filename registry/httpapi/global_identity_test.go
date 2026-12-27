package httpapi_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/cloudflare/circl/oprf"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

const identityMonth = "2026-06"

type identityClient struct {
	*operatorAPIFixture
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
	status, body := jsonRequest(t, http.MethodPost, c.server.URL+path, request)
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
func (c identityClient) source(t *testing.T, count, revision int64, supersedes string) string {
	t.Helper()
	key := fmt.Sprintf("identity_source_%d", revision)
	req := signedQualifiedMAU(t, c.privateKey, c.id, c.stamp(), "nonce_"+key, key, identityMonth, count, protocol.Digest([]byte(key)), revision, supersedes)
	var response protocol.BatchResponse
	c.post(t, protocol.BatchPath, req, 201, &response)
	verifyQualifiedMAUReceipt(t, req, response)
	return response.BatchID
}
func (c identityClient) presence(submission int, count, revision int64, prior string, all []string, index, chunks int64, part []string) protocol.GlobalIdentityPresenceBatchRequest {
	key := fmt.Sprintf("identity_presence_%d_%d", submission, index)
	req := protocol.GlobalIdentityPresenceBatchRequest{ProtocolVersion: protocol.Version, RegistryScope: testRegistryScope, DeploymentID: c.id, Timestamp: c.stamp(), Nonce: "nonce_" + key, IdempotencyKey: key,
		SubmissionID: fmt.Sprintf("gipsub_%032x", submission), Period: identityMonth, Revision: revision, SupersedesBatchID: prior, ReportedQMAUCount: count, KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, ChunkIndex: index, ChunkCount: chunks, TotalCommitmentCount: int64(len(all)), CommitmentSetHash: protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(all)), Commitments: part}
	req.PayloadHash, req.Signature = c.sign(protocol.GlobalIdentityPresenceBatchPath, req.Nonce, req.IdempotencyKey, protocol.GlobalIdentityPresenceBatchPayload(req))
	return req
}
func (c identityClient) acceptChunk(t *testing.T, req protocol.GlobalIdentityPresenceBatchRequest, status int) protocol.GlobalIdentityPresenceBatchResponse {
	t.Helper()
	var got protocol.GlobalIdentityPresenceBatchResponse
	c.post(t, protocol.GlobalIdentityPresenceBatchPath, req, status, &got)
	key := c.runtime.SigningKey.PublicKey()
	if got.RegistryPublicKey != c.runtime.SigningKey.EncodedPublicKey() || got.RegistryKeyID != c.runtime.SigningKey.KeyID() {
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
	f := newOperatorAPIFixture(t)
	c := identityClient{f, f.registerDeployment(t, "identity")}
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
	submit(action, 201, &corrected)
	if corrected.Link.LinkID != linked.Link.LinkID || corrected.Event.PreviousEventHash != linked.Event.EventHash || corrected.Event.Action != protocol.GlobalIdentityActionCorrect {
		t.Fatal(corrected)
	}
	action.Action = protocol.GlobalIdentityActionUnlink
	action.Nonce = "nonce_identity_unlink_001"
	action.IdempotencyKey = "identity_unlink_001"
	submit(action, 400, nil)
	action.ReplacementKeyVersion = 0
	action.ReplacementSuite = ""
	action.ReplacementCommitment = ""
	action.ConsentVersion = ""
	action.ConsentEvidenceCommitment = ""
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
	if err := f.runtime.Service.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func TestIdentityPresenceAcrossDeploymentsAndRevisions(t *testing.T) {
	f := newOperatorAPIFixture(t)
	a := identityClient{f, f.registerDeployment(t, "presencea")}
	b := identityClient{f, f.registerDeployment(t, "presenceb")}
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
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, first, 404, nil)
	source := a.source(t, 3, 1, "")
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, second, 409, nil)
	wrong := a.presence(2, 4, 1, "", all, 0, 1, all)
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, wrong, 409, nil)
	partial := a.acceptChunk(t, first, 201)
	if partial.BatchID != "" || partial.Snapshot != nil || partial.Event != nil {
		t.Fatal("partial submission published")
	}
	if err := f.runtime.Service.VerifyState(t.Context()); err != nil {
		t.Fatal("partial audit", err)
	}
	retry := a.acceptChunk(t, first, 200)
	partial.Duplicate = true
	if !reflect.DeepEqual(partial, retry) {
		t.Fatal("chunk retry differs from stored receipt")
	}
	accepted := a.acceptChunk(t, second, 201)
	if accepted.Snapshot == nil || accepted.LinkedCount != 2 || accepted.UnlinkedCount != 1 || accepted.Snapshot.DeduplicatedNetworkQMAU != 2 || accepted.Snapshot.DuplicateReduction != 1 {
		t.Fatal(accepted.Snapshot)
	}
	b.source(t, 2, 1, "")
	other := b.acceptChunk(t, b.presence(3, 2, 1, "", all[:1], 0, 1, all[:1]), 201)
	checkSnapshot := func(want *protocol.GlobalIdentityDedupSnapshot, total, linked, unique, unlinked int64) {
		t.Helper()
		status, body := rawRequest(t, "GET", f.server.URL+protocol.GlobalIdentityDedupPathPrefix+identityMonth, nil, false)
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
	a.post(t, protocol.GlobalIdentityPresenceBatchPath, a.presence(4, 1, 2, "", nil, 0, 1, []string{}), 409, nil)
	revised := a.acceptChunk(t, a.presence(5, 1, 2, accepted.BatchID, nil, 0, 1, []string{}), 201)
	checkSnapshot(revised.Snapshot, 3, 1, 1, 2)
	retry = a.acceptChunk(t, second, 200)
	accepted.Duplicate = true
	if !reflect.DeepEqual(accepted, retry) {
		t.Fatal("historical retry changed after revision")
	}
	if err := f.runtime.Service.VerifyState(t.Context()); err != nil {
		t.Fatal("revised audit", err)
	}
}
func TestGlobalIdentityEvaluationAndStoredReceipt(t *testing.T) {
	f := newOperatorAPIFixture(t)
	c := identityClient{f, f.registerDeployment(t, "evaluation")}
	status, body := rawRequest(t, "GET", f.server.URL+protocol.GlobalIdentityVOPRFKeyPath, nil, false)
	if status != 200 {
		t.Fatal(status, string(body))
	}
	var key protocol.GlobalIdentityVOPRFKey
	decodeResponse(t, body, &key)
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
	var got, again protocol.GlobalIdentityEvaluationResponse
	c.post(t, protocol.GlobalIdentityEvaluatePath, req, 201, &got)
	if got.Duplicate || got.PublicKey != key.PublicKey || got.Proof == "" || got.EvaluatedElement == "" || got.ReceiptSignature == "" {
		t.Fatal("incomplete evaluation receipt")
	}
	c.post(t, protocol.GlobalIdentityEvaluatePath, req, 200, &again)
	got.Duplicate = true
	if got != again {
		t.Fatal("retry changed stored evaluation")
	}
	if err = f.runtime.Service.VerifyState(t.Context()); err != nil {
		t.Fatal(err)
	}
}
