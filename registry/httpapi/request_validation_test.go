package httpapi_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/httpapi"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

// No service is available here. Method, request target and JSON validation
// must reject malformed requests before any service or storage lookup.
func TestRegistryRouteValidation(t *testing.T) {
	h := httpapi.New(nil, httpapi.Options{})
	check := func(method, path string, status int, code string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader("{"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertAPIError(t, w.Code, w.Body.Bytes(), status, code)
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Error("missing nosniff", path)
		}
		return w
	}
	for _, path := range []string{protocol.RegistrationPath, protocol.GlobalIdentityEvaluatePath, protocol.GlobalIdentityLinkPath, protocol.GlobalIdentityLinkActionPath, protocol.GlobalIdentityPresenceBatchPath, protocol.BatchPath, protocol.RevenueBatchPath, protocol.SettlementQueryPath, protocol.OperatorActionPath} {
		t.Run(path, func(t *testing.T) {
			if w := check("GET", path, 405, "method_not_allowed"); w.Header().Get("Allow") != "POST" {
				t.Error("wrong allowed method")
			}
			check("POST", path, 400, "invalid_json")
			check("POST", path+"?extra=1", 400, "invalid_request_target")
		})
	}
	for _, path := range []string{"/versionz", "/healthz", protocol.IdentityPath, protocol.GlobalIdentityVOPRFKeyPath, protocol.GlobalIdentityDedupPathPrefix + "2026-07", protocol.OperatorClaimStatusPathPrefix + "id", protocol.LeaderboardPath, protocol.AnnouncementPath, "/v1/leaderboard/groups/group/deployments", "/v1/mau/batches/id/receipt", "/v1/revenue/batches/id/receipt", "/v1/ledger/checkpoints/date", "/v1/ledger/merkle/inclusion/1/1", "/v1/ledger/merkle/consistency/0/1"} {
		if w := check("POST", path, 405, "method_not_allowed"); w.Header().Get("Allow") != "GET" {
			t.Error("wrong allowed method", path)
		}
	}
	for _, target := range []string{"/unknown", protocol.GlobalIdentityDedupPathPrefix, protocol.GlobalIdentityDedupPathPrefix + "x/y", "/v1/leaderboard/groups//deployments", "/v1/leaderboard/groups/a/b/deployments", "/v1/mau/batches//receipt", "/v1/mau/batches/a/b/receipt", "/v1/revenue/batches//receipt", "/v1/revenue/batches/a/b/receipt", "/v1/ledger/checkpoints/", "/v1/ledger/checkpoints/a/b"} {
		check("GET", target, 404, "not_found")
	}
	for _, pair := range []string{"1", "/1", "1/", "1/2/3", "x/1", "01/1", "1/x", "1/01", "-1/1", "1/-1"} {
		for _, op := range []string{"inclusion", "consistency"} {
			check("GET", "/v1/ledger/merkle/"+op+"/"+pair, 404, "not_found")
		}
	}
	check("GET", "/v1/ledger/merkle/inclusion/1/0", 404, "not_found")
	for _, suffix := range []string{"", "a/b"} {
		check("GET", protocol.OperatorClaimStatusPathPrefix+suffix, 400, "invalid_request")
	}
	for _, query := range []string{"limit=%zz", "limit=1&limit=2", "kind=", "limit=x", "limit=0", "limit=101", "include_expired=yes", "unknown=x"} {
		check("GET", protocol.AnnouncementPath+"?"+query, 400, "invalid_request")
	}
	for _, query := range []string{"limit=%zz", "limit=1&limit=2", "limit=0", "limit=101", "limit=abc", "view=all", "cursor=", "unknown=x"} {
		check("GET", "/v1/leaderboard/groups/g/deployments?"+query, 400, "invalid_request")
	}
}

func TestRegistryJSONLimits(t *testing.T) {
	h := httpapi.New(nil, httpapi.Options{MaxRequestBodyBytes: 64})
	for _, tc := range []struct {
		media, body string
		status      int
		code        string
	}{
		{"text/plain", "{}", 415, "unsupported_media_type"},
		{"application/json; charset=UTF-8", "{", 400, "invalid_json"},
		{"application/json; charset=latin1", "{}", 415, "unsupported_media_type"},
		{"application/json; invalid", "{}", 415, "unsupported_media_type"},
		{"application/json", strings.Repeat(" ", 65), 413, "request_too_large"},
		{"application/json", "{\xff}", 400, "invalid_json"},
		{"application/json", `{"x":[{"x":1,"x":2}]}`, 400, "invalid_json"},
		{"application/json", `{"x":1`, 400, "invalid_json"},
		{"application/json", `{"x`, 400, "invalid_json"},
		{"application/json", `{"x":[1`, 400, "invalid_json"},
		{"application/json", `{}?`, 400, "invalid_json"},
		{"application/json", `{}{}`, 400, "invalid_json"},
	} {
		for _, chunked := range []bool{false, true} {
			r := httptest.NewRequest("POST", protocol.RegistrationPath, strings.NewReader(tc.body))
			if chunked {
				r.ContentLength = -1
			}
			r.Header.Set("Content-Type", tc.media)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			assertAPIError(t, w.Code, w.Body.Bytes(), tc.status, tc.code)
		}
	}
}

func TestRegistryLookupErrors(t *testing.T) {
	handler := newValidationFixture(t).handler
	suffix := strings.Repeat("a", 32)
	for _, tc := range []struct {
		path   string
		status int
		code   string
	}{
		{"/v1/mau/batches/bad/receipt", 400, "invalid_request"},
		{"/v1/mau/batches/batch_" + suffix + "/receipt", 404, "receipt_not_found"},
		{"/v1/revenue/batches/bad/receipt", 400, "invalid_request"},
		{"/v1/revenue/batches/revbatch_" + suffix + "/receipt", 404, "revenue_receipt_not_found"},
		{"/v1/ledger/checkpoints/2026-02-29", 400, "invalid_request"},
		{"/v1/ledger/checkpoints/2026-07-28", 409, "checkpoint_not_finalized"},
		{"/v1/ledger/checkpoints/2020-01-01", 404, "checkpoint_not_found"},
		{"/v1/ledger/merkle/inclusion/1/1", 404, "merkle_proof_not_found"},
		{"/v1/ledger/merkle/consistency/1/2", 404, "merkle_proof_not_found"},
		{protocol.OperatorClaimStatusPathPrefix + "bad", 400, "invalid_request"},
		{protocol.GlobalIdentityDedupPathPrefix + "2026-01", 404, "global_identity_snapshot_not_found"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
			assertAPIError(t, w.Code, w.Body.Bytes(), tc.status, tc.code)
		})
	}
}

func TestRejectedRequestsPreserveRetry(t *testing.T) {
	for name, run := range map[string]func(*testing.T, validationFixture){"batch": checkBatchRejection, "signed": checkSignedRequests} {
		t.Run(name, func(t *testing.T) {
			run(t, newValidationFixture(t))
		})
	}
}

func checkBatchRejection(t *testing.T, f validationFixture) {
	d := f.d
	req := signedBatch(t, d.privateKey, d.id, f.now.Format(time.RFC3339), "nonce_install_test", "key_install_test", "2026-07")
	for _, tc := range []struct {
		name, code string
		change     func(*protocol.BatchRequest)
	}{
		{"version", "unsupported_protocol", func(q *protocol.BatchRequest) { q.ProtocolVersion = "0" }},
		{"scope", "invalid_request", func(q *protocol.BatchRequest) { q.RegistryScope = "" }},
		{"deployment", "invalid_request", func(q *protocol.BatchRequest) { q.DeploymentID = "bad" }},
		{"nonce", "invalid_request", func(q *protocol.BatchRequest) { q.Nonce = "" }},
		{"key", "invalid_request", func(q *protocol.BatchRequest) { q.IdempotencyKey = "bad key!" }},
		{"hash", "invalid_request", func(q *protocol.BatchRequest) { q.PayloadHash = "bad" }},
		{"time", "invalid_timestamp", func(q *protocol.BatchRequest) { q.Timestamp = "badZ" }},
		{"period", "invalid_request", func(q *protocol.BatchRequest) { q.Period = "bad" }},
		{"commitment", "invalid_request", func(q *protocol.BatchRequest) { q.CommitmentHash = "bad" }},
		{"wrong commitment", "invalid_commitment", func(q *protocol.BatchRequest) { q.CommitmentHash = protocol.ZeroHash }},
		{"ruleset", "invalid_installation_test", func(q *protocol.BatchRequest) { q.RulesetVersion = "other" }},
		{"count", "invalid_installation_test", func(q *protocol.BatchRequest) { q.QualifiedMAUCount = 1 }},
		{"revision", "invalid_installation_test", func(q *protocol.BatchRequest) { q.Revision = 1 }},
		{"prior", "invalid_installation_test", func(q *protocol.BatchRequest) { q.SupersedesBatchID = "prior" }},
		{"kind", "invalid_batch_kind", func(q *protocol.BatchRequest) { q.Kind = "other" }},
		{"payload", "invalid_payload_hash", func(q *protocol.BatchRequest) { q.Period = "2026-06" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := req
			tc.change(&q)
			status, body := f.post(t, protocol.BatchPath, q)
			assertAPIError(t, status, body, 400, tc.code)
		})
	}
	for _, p := range []struct {
		revision, count int64
		prior           string
	}{{0, 0, ""}, {1, -1, ""}, {1, 0, "prior"}, {2, 0, ""}, {2, 0, "bad"}} {
		q := req
		q.Kind, q.RulesetVersion = protocol.QualifiedMAUKind, protocol.QualifiedMAURuleset
		q.Revision, q.QualifiedMAUCount, q.SupersedesBatchID = p.revision, p.count, p.prior
		status, body := f.post(t, protocol.BatchPath, q)
		assertAPIError(t, status, body, 400, "invalid_qmau_snapshot")
	}
	f.assertEmpty(t)
	status, body := f.post(t, protocol.BatchPath, req)
	if status != 201 {
		t.Fatalf("rejected input consumed the idempotency key: %d %s", status, body)
	}
}

func checkSignedRequests(t *testing.T, f validationFixture) {
	d := f.d
	timestamp := f.now.Format(time.RFC3339)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claim := operatorClaimRequest("Example Cooperative")
	claim.Nonce, claim.IdempotencyKey = "nonce_claim_validation", "claim_validation"
	for _, tc := range []struct {
		path, idField, scopeError, contentField, changedContent string
		request                                                 any
		success                                                 int
	}{
		{protocol.RegistrationPath, "idempotency_key", "invalid_request", "software_version", "changed",
			signedRegistration(t, key, timestamp, "nonce_registration_validation", "registration_validation", "test-1"), 201},
		{protocol.RevenueBatchPath, "idempotency_key", "invalid_request", "period", "2026-07-26",
			signedRevenueBatch(t, d.privateKey, d.id, timestamp, "nonce_revenue_validation", "revenue_validation", "2026-07-27", 1, "", []protocol.RevenueCurrency{revenueCurrency("EUR", 100, 0, 1)}), 201},
		{protocol.SettlementQueryPath, "query_id", "registry_scope_mismatch", "currency_code", "EUR",
			signedSettlementQuery(d, timestamp, "nonce_query_validation", "query_validation"), 200},
		{protocol.OperatorActionPath, "idempotency_key", "registry_scope_mismatch", "legal_name", "Different Company",
			signedAction(t, f.now, d, claim), 201},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var original map[string]json.RawMessage
			raw, err := json.Marshal(tc.request)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &original); err != nil {
				t.Fatal(err)
			}
			type invalidField struct {
				field, value, code string
				status             int
			}
			invalid := []invalidField{
				{"protocol_version", "0", "unsupported_protocol", 400},
				{"registry_scope", "", tc.scopeError, 400},
				{"nonce", "", "invalid_request", 400},
				{tc.idField, "bad key", "invalid_request", 400},
				{"timestamp", "badZ", "invalid_timestamp", 400},
				{"payload_hash", "bad", "invalid_request", 400},
				{tc.contentField, tc.changedContent, "invalid_payload_hash", 400},
				{"signature", "bad", "invalid_signature", 401},
				{"signature", protocol.EncodeSignature(make([]byte, 64)), "invalid_signature", 401},
			}
			if tc.path == protocol.RegistrationPath {
				invalid = append(invalid,
					invalidField{"public_key", "bad", "invalid_request", 400},
					invalidField{"key_algorithm", "other", "invalid_request", 400},
					invalidField{"software_version", strings.Repeat("x", 129), "invalid_request", 400})
			} else {
				invalid = append(invalid,
					invalidField{"deployment_id", "bad", "invalid_request", 400},
					invalidField{"deployment_id", "dep_" + strings.Repeat("a", 32), "deployment_not_found", 404},
				)
			}
			for _, bad := range invalid {
				t.Run(bad.field, func(t *testing.T) {
					q := maps.Clone(original)
					value, err := json.Marshal(bad.value)
					if err != nil {
						t.Fatal(err)
					}
					q[bad.field] = value
					status, body := f.post(t, tc.path, q)
					assertAPIError(t, status, body, bad.status, bad.code)
				})
			}
			status, body := f.post(t, tc.path, tc.request)
			if status != tc.success {
				t.Fatalf("valid retry after rejection: %d %s", status, body)
			}
		})
	}
}

func TestOperatorActionFields(t *testing.T) {
	f := newValidationFixture(t)
	d := f.d
	reject := func(t *testing.T, q protocol.OperatorActionRequest) {
		t.Helper()
		q.Nonce, q.IdempotencyKey = "nonce_operator_fields", "operator_fields"
		status, body := f.post(t, protocol.OperatorActionPath, signedAction(t, f.now, d, q))
		assertAPIError(t, status, body, 400, "invalid_request")
	}
	for name, change := range map[string]func(*protocol.OperatorActionRequest){
		"legacy name":  func(q *protocol.OperatorActionRequest) { q.OperatorName = "second name" },
		"legal name":   func(q *protocol.OperatorActionRequest) { q.LegalName = " leading" },
		"registration": func(q *protocol.OperatorActionRequest) { q.RegistrationNumber = strings.Repeat("x", 81) },
		"jurisdiction": func(q *protocol.OperatorActionRequest) { q.Jurisdiction = "" },
		"address":      func(q *protocol.OperatorActionRequest) { q.RegisteredAddress = "" },
		"contact":      func(q *protocol.OperatorActionRequest) { q.VerificationContactName = "" },
		"role":         func(q *protocol.OperatorActionRequest) { q.VerificationContactRole = "" },
		"credentials":  func(q *protocol.OperatorActionRequest) { q.Website = "https://user@example.test" },
		"avatar":       func(q *protocol.OperatorActionRequest) { q.OperatorAvatarURL = "https://example.test/avatar#fragment" },
		"mixed action": func(q *protocol.OperatorActionRequest) { q.TokenTTLSeconds = 60 },
	} {
		t.Run(name, func(t *testing.T) {
			q := operatorClaimRequest("Example")
			change(&q)
			reject(t, q)
		})
	}
	for _, email := range []string{"", "review", "@example.test", "review@", "a..b@example.test", "a@b@c.test", "a@localhost", "a@-example.test", "a@example..test", strings.Repeat("a", 65) + "@example.test"} {
		t.Run("email/"+email, func(t *testing.T) {
			q := operatorClaimRequest("Example")
			q.VerificationContactEmail = email
			reject(t, q)
		})
	}
	for _, q := range []protocol.OperatorActionRequest{
		{Action: "unknown"},
		{Action: protocol.OperatorActionWithdrawClaim, LegalName: "Example"},
		{Action: protocol.OperatorActionDeactivateDeployment, TokenID: "other"},
		{Action: protocol.OperatorActionReactivateDeployment, LinkID: "other"},
		{Action: protocol.OperatorActionIssueClientToken, TokenTTLSeconds: 59},
		{Action: protocol.OperatorActionIssueClientToken, TokenTTLSeconds: 3601},
		{Action: protocol.OperatorActionIssueClientToken, TokenTTLSeconds: 60, ClientToken: "other"},
		{Action: protocol.OperatorActionRevokeClientToken, TokenID: "bad"},
		{Action: protocol.OperatorActionRedeemClientToken, ClientToken: "bad key"},
		{Action: protocol.OperatorActionRedeemClientToken, TokenTTLSeconds: 60},
		{Action: protocol.OperatorActionRevokeGroupLink, LinkID: "bad"},
	} {
		t.Run(q.Action, func(t *testing.T) { reject(t, q) })
	}
}

type operatorDeployment struct {
	id         string
	privateKey ed25519.PrivateKey
}

func signOperatorActionPayload(
	t *testing.T,
	privateKey ed25519.PrivateKey,
	request *protocol.OperatorActionRequest,
) {
	t.Helper()
	clientTokenHash := ""
	if request.Action == protocol.OperatorActionRedeemClientToken {
		clientTokenHash = protocol.Digest([]byte(request.ClientToken))
	}
	request.PayloadHash = protocol.Digest(protocol.OperatorActionPayload(
		request.Action,
		request.OperatorName,
		request.OperatorAvatarURL,
		clientTokenHash,
		request.TokenTTLSeconds,
		request.TokenID,
		request.LinkID,
	))
	if request.Action == protocol.OperatorActionClaim {
		request.PayloadHash = protocol.Digest(protocol.OperatorClaimPayload(
			request.LegalName,
			request.RegistrationNumber,
			request.Jurisdiction,
			request.RegisteredAddress,
			request.Website,
			request.VerificationContactName,
			request.VerificationContactRole,
			request.VerificationContactEmail,
			request.AuthorityAttested,
			request.OperatorAvatarURL,
		))
	}
	resignOperatorAction(t, privateKey, request)
}

func operatorClaimRequest(legalName string) protocol.OperatorActionRequest {
	return protocol.OperatorActionRequest{
		Action:                   protocol.OperatorActionClaim,
		LegalName:                legalName,
		RegistrationNumber:       "REG-2026-001",
		Jurisdiction:             "Slovakia",
		RegisteredAddress:        "Main Street 1, 811 01 Bratislava, Slovakia",
		Website:                  "https://operator.example.test",
		VerificationContactName:  "Review Contact",
		VerificationContactRole:  "Director",
		VerificationContactEmail: "review@example.test",
		AuthorityAttested:        true,
	}
}

func resignOperatorAction(
	t *testing.T,
	privateKey ed25519.PrivateKey,
	request *protocol.OperatorActionRequest,
) {
	t.Helper()
	request.Signature = protocol.EncodeSignature(ed25519.Sign(
		privateKey,
		protocol.CanonicalRequest(
			http.MethodPost,
			protocol.OperatorActionPath,
			request.ProtocolVersion,
			request.RegistryScope,
			request.DeploymentID,
			request.Timestamp,
			request.Nonce,
			request.IdempotencyKey,
			request.PayloadHash,
		),
	))
}

func signedAction(t *testing.T, now time.Time, deployment operatorDeployment, request protocol.OperatorActionRequest) protocol.OperatorActionRequest {
	t.Helper()
	request.ProtocolVersion = protocol.Version
	request.RegistryScope = testRegistryScope
	request.DeploymentID = deployment.id
	request.Timestamp = now.Format(time.RFC3339)
	signOperatorActionPayload(t, deployment.privateKey, &request)
	return request
}

type panickingBody struct{}

func (panickingBody) Read([]byte) (int, error) { panic("private reader failure") }

func TestRegistryRecoveryDoesNotExposePanic(t *testing.T) {
	h := httpapi.New(nil, httpapi.Options{})
	req := httptest.NewRequest(http.MethodPost, protocol.RegistrationPath, panickingBody{})
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	assertAPIError(t, w.Code, w.Body.Bytes(), http.StatusInternalServerError, "internal_error")
	if strings.Contains(w.Body.String(), "private reader failure") {
		t.Fatal(w.Body.String())
	}
}
