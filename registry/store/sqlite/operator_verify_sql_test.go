package sqlite

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func operatorAuditValues(e store.OperatorAuditEvent) []driver.Value {
	return []driver.Value{e.AuditIndex, e.ActionID, e.DeploymentID, e.SubjectDeploymentID, e.RelatedDeploymentID, e.Action,
		e.RequestTimestamp, e.Nonce, e.IdempotencyKey, e.PayloadHash, e.RequestHash, e.DeploymentSignature,
		e.OperatorName, e.OperatorAvatarURL, e.ClaimState, e.GroupID, e.LinkID, e.TokenID, e.ClientTokenHash,
		e.SourceClaimActionID, e.SourcePrivateRecordHash, e.TokenTTLSeconds, e.TokenExpiresAt, e.AcceptedAt, e.PreviousAuditHash,
		e.AuditHash, e.RegistryKeyID, e.ReceiptSignature}
}

func TestOperatorSQLSignedHistory(t *testing.T) {
	const (
		events      = "FROM operator_audit_events"
		deployments = "FROM deployments"
		nonces      = "FROM operator_action_nonces"
		claimed     = protocol.OperatorClaimStateClaimed
	)
	registry := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := registry.Public().(ed25519.PublicKey)
	signer := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", ed25519.SeedSize)))
	der := registryPublicKeyDER(signer.Public().(ed25519.PublicKey))
	e := store.OperatorAuditEvent{AuditIndex: 1, ActionID: "opa_" + strings.Repeat("a", 32), DeploymentID: "actor", SubjectDeploymentID: "actor",
		Action: protocol.OperatorActionClaim, RequestTimestamp: issuedAt, Nonce: "nonce", IdempotencyKey: "key", OperatorName: "Company", OperatorAvatarURL: "avatar",
		ClaimState: claimed, GroupID: "group", AcceptedAt: operatorAt, PreviousAuditHash: protocol.OperatorAuditZeroHash, RegistryKeyID: "kid"}
	e.PayloadHash = protocol.Digest(protocol.OperatorActionPayload(e.Action, e.OperatorName, e.OperatorAvatarURL, "", 0, "", ""))
	nonceRow := func(nonce, at string) []driver.Value {
		msg := protocol.CanonicalRequest("POST", protocol.OperatorActionPath, protocol.Version, "scope", e.DeploymentID, at, nonce, e.IdempotencyKey, e.PayloadHash)
		return []driver.Value{e.DeploymentID, nonce, protocol.Digest(msg), e.IdempotencyKey, e.PayloadHash, at, ed25519.Sign(signer, msg), e.ActionID}
	}
	nonce := nonceRow(e.Nonce, e.RequestTimestamp)
	e.RequestHash = nonce[2].(string)
	e.DeploymentSignature = nonce[6].([]byte)
	e.AuditHash = operatorAuditHash(e)
	e.ReceiptSignature = ed25519.Sign(registry, protocol.OperatorActionReceiptMessage(operatorReceipt(e, "scope")))
	audit := readSQL(events, operatorAuditValues(e)...)
	keys := readSQL(deployments, "actor", der)
	private := readSQL(privateSubmissionSQL)
	signatures := sqlStep{match: nonces, rows: [][]driver.Value{nonce, nonceRow("retry", expiresAt)}}
	state := readSQL(networkSQL, 1, e.ActionID, "actor", true, true, claimed, 1, 1, "group", "group", "Company", "avatar", claimed, "", "", e.AuditHash, operatorAt)
	t.Run("operational boundary", func(t *testing.T) {
		verify := func(steps ...sqlStep) error {
			return scriptedStore(t, steps...).verifyOperatorBoundary(t.Context(), pub, "kid", "scope")
		}
		key := readSQL(deployments, der)
		rest := []sqlStep{key, private, readSQL(nonces, e.ActionID), readSQL(networkSQL, e.ActionID)}
		if err := verify(append([]sqlStep{audit}, rest...)...); err != nil {
			t.Fatal(err)
		}
		for col, value := range map[int]driver.Value{0: 0, 1: "bad", 23: "invalid", 24: "bad", 26: "wrong"} {
			if err := verify(audit.withColumn(col, value)); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(col, err)
			}
		}
		next := e
		next.AuditIndex = 2
		next.PreviousAuditHash = e.AuditHash
		next.AuditHash = operatorAuditHash(next)
		next.ReceiptSignature = ed25519.Sign(registry, protocol.OperatorActionReceiptMessage(operatorReceipt(next, "scope")))
		pair := sqlStep{match: events, rows: [][]driver.Value{operatorAuditValues(next), operatorAuditValues(e)}}
		if err := verify(append([]sqlStep{pair}, rest...)...); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []sqlStep{audit.withColumn(0, 2), pair.withColumn(0, 3), pair.withColumn(24, "other")} {
			if err := verify(bad); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
		for col, value := range map[int]driver.Value{9: "other", 10: "other", 11: []byte("bad"), 25: "bad", 27: []byte("bad")} {
			if err := verify(audit.withColumn(col, value), key, private); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(col, err)
			}
		}
	})
	steps := []sqlStep{audit, keys, private, signatures, state, readSQL(reviewSQL), readSQL(eligibilitySQL), readSQL(claimStatusSQL), readSQL(eligibilityCurrent)}
	verify := func(steps ...sqlStep) error {
		return scriptedStore(t, steps...).VerifyOperatorNetwork(t.Context(), pub, "kid", "scope")
	}
	if err := verify(steps...); err != nil {
		t.Fatal(err)
	}
	if err := scriptedStore(t).VerifyOperatorNetwork(t.Context(), nil, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	reject := func(i int, step sqlStep) {
		t.Helper()
		if err := verify(append(slices.Clone(steps[:i]), step)...); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	for i, v := range map[int]driver.Value{0: 2, 1: "bad", 2: "missing", 3: "missing", 4: "missing", 9: "other", 10: "other",
		11: []byte("bad"), 12: "different", 14: "invalid", 23: "bad", 24: "other", 25: "other", 26: "other", 27: []byte("bad")} {
		row := operatorAuditValues(e)
		row[i] = v
		err := verify(readSQL(events, row...), keys, private)
		if !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(i, err)
		}
	}
	next := e
	next.AuditIndex = 2
	next.ActionID = "opa_" + strings.Repeat("b", 32)
	next.PreviousAuditHash = e.AuditHash
	next.AcceptedAt = issuedAt
	if err := verify(sqlStep{match: events, rows: [][]driver.Value{operatorAuditValues(e), operatorAuditValues(next)}}, keys, private); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "non-monotonic") {
		t.Fatal(err)
	}
	t.Run("signed redemption following a claim", func(t *testing.T) {
		link := next
		link.Action = protocol.OperatorActionRedeemClientToken
		link.Nonce, link.IdempotencyKey, link.AcceptedAt = "redeem", "link-key", expiresAt
		link.RelatedDeploymentID, link.GroupID, link.LinkID, link.ClientTokenHash = "issuer", "remote", "link", protocol.ZeroHash
		link.PayloadHash = protocol.Digest(protocol.OperatorActionPayload(link.Action, "", "", link.ClientTokenHash, 0, "", ""))
		message := protocol.CanonicalRequest("POST", protocol.OperatorActionPath, protocol.Version, "scope", link.DeploymentID, link.RequestTimestamp, link.Nonce, link.IdempotencyKey, link.PayloadHash)
		link.RequestHash = protocol.Digest(message)
		link.DeploymentSignature = ed25519.Sign(signer, message)
		link.AuditHash = operatorAuditHash(link)
		link.ReceiptSignature = ed25519.Sign(registry, protocol.OperatorActionReceiptMessage(operatorReceipt(link, "scope")))
		pair := sqlStep{match: events, rows: [][]driver.Value{operatorAuditValues(e), operatorAuditValues(link)}}
		keyRows := sqlStep{match: deployments, rows: [][]driver.Value{keys.rows[0], {"issuer", registryPublicKeyDER(pub)}}}
		second := readSQL(networkSQL, 2, link.ActionID, "actor", true, true, claimed, 1, 1, "group", "remote", "Company", "avatar", claimed, "link", "issuer", link.AuditHash, expiresAt)
		states := sqlStep{match: networkSQL, rows: [][]driver.Value{state.rows[0], second.rows[0]}}
		db := scriptedStore(t, pair, keyRows, private, states)
		history, err := db.verifyOperatorAuditEvents(t.Context(), pub, "kid", "scope")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.verifyOperatorNetworkStateRows(t.Context(), history.ordered); err != nil {
			t.Fatal(err)
		}
	})
	for _, field := range []string{"request", "signature"} {
		mismatch := e
		if field == "request" {
			mismatch.RequestHash = protocol.ZeroHash
		} else {
			mismatch.DeploymentSignature = nil
		}
		actions := map[string]verifiedOperatorAction{e.ActionID: {event: mismatch, publicKey: signer.Public().(ed25519.PublicKey)}}
		if err := scriptedStore(t, readSQL(nonces, nonce...)).verifyOperatorActionNonces(t.Context(), actions, "scope"); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "initial nonce") {
			t.Fatal(field, err)
		}
	}
	reject(2, operatorSource()[1])
	other, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	badType, err := x509.MarshalPKIXPublicKey(other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte("bad"), badType} {
		reject(1, readSQL(deployments, "actor", bad))
	}
	for i, bad := range map[int]driver.Value{0: "other", 2: "bad", 3: "other", 4: "bad", 6: []byte("bad"), 7: "unknown"} {
		row := slices.Clone(nonce)
		row[i] = bad
		reject(3, readSQL(nonces, row...))
	}
	reject(3, readSQL(nonces, nonceRow(e.Nonce, expiresAt)...))
	reject(3, readSQL(nonces, nonceRow("other", issuedAt)...))
	reject(4, readSQL(networkSQL))
	reject(4, sqlStep{match: networkSQL, rows: [][]driver.Value{state.rows[0], state.rows[0]}})
	t.Run("external commit", func(t *testing.T) {
		current := []sqlStep{audit, readSQL(deployments, der), private, readSQL(nonces, e.ActionID), readSQL(networkSQL, e.ActionID)}
		verify := func(steps ...sqlStep) error {
			return scriptedStore(t, steps...).verifyOperatorBoundary(t.Context(), pub, "kid", "scope")
		}
		if err := verify(current...); err != nil {
			t.Fatal(err)
		}
		for i, step := range current {
			if i == 0 {
				continue
			}
			err := verify(append(slices.Clone(current[:i]), sqlStep{match: step.match, err: sqlFailure})...)
			if err == nil {
				t.Fatal(i)
			}
		}
		for _, bad := range [][]byte{[]byte("bad"), badType} {
			if err := verify(audit, readSQL(deployments, bad)); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
		for _, i := range []int{3, 4} {
			if err := verify(append(slices.Clone(current[:i]), readSQL(current[i].match, "other"))...); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
	})
}

func TestOperatorSQLPayloadFields(t *testing.T) {
	for _, tc := range []struct {
		action, token, tokenID, linkID string
		ttl                            int64
	}{
		{protocol.OperatorActionIssueClientToken, "", "", "", 60},
		{protocol.OperatorActionRevokeClientToken, "", "token", "", 0},
		{protocol.OperatorActionRedeemClientToken, "digest", "", "", 0},
		{protocol.OperatorActionRevokeGroupLink, "", "", "link", 0},
	} {
		e := store.OperatorAuditEvent{Action: tc.action, TokenTTLSeconds: 60, TokenID: "token", ClientTokenHash: "digest", LinkID: "link"}
		want := protocol.Digest(protocol.OperatorActionPayload(tc.action, "", "", tc.token, tc.ttl, tc.tokenID, tc.linkID))
		if got, structured, err := operatorEventPayloadHash(e, store.OperatorClaimSubmission{}); err != nil || structured || got != want {
			t.Fatal(tc, got, err)
		}
	}
	e := store.OperatorAuditEvent{ActionID: "claim", Action: protocol.OperatorActionRedeemClientToken, DeploymentID: "actor", RelatedDeploymentID: "issuer",
		ClaimState: protocol.OperatorClaimStatePendingReview, GroupID: "group", OperatorName: "Company", OperatorAvatarURL: "avatar",
		ClientTokenHash: "digest", AcceptedAt: operatorAt, SourceClaimActionID: "opa_" + strings.Repeat("a", 32), SourcePrivateRecordHash: protocol.ZeroHash}
	e.PayloadHash = protocol.Digest(protocol.OperatorActionPayload(e.Action, "", "", "digest", 0, "", ""))
	s := store.OperatorClaimSubmission{ClaimActionID: "claim", DeploymentID: "actor", GroupID: "group", LegalName: "Company", AuthorityAttested: true,
		OperatorAvatarURL: "avatar", PayloadHash: e.PayloadHash, SubmittedAt: operatorAt}
	s.PrivateRecordHash = protocol.Digest(protocol.OperatorClaimPrivateRecordMessage("claim", "actor", "group", e.PayloadHash, "Company", "", "", "", "", "", "", "", true, "avatar", operatorAt))
	if got, structured, err := operatorEventPayloadHash(e, s); err != nil || !structured || got != e.PayloadHash {
		t.Fatal(got, structured, err)
	}
	reject := func(event store.OperatorAuditEvent, submission store.OperatorClaimSubmission) {
		t.Helper()
		if _, _, err := operatorEventPayloadHash(event, submission); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(event, submission, err)
		}
	}
	legacy := e
	legacy.SourceClaimActionID, legacy.SourcePrivateRecordHash = "", ""
	if hash, structured, err := operatorEventPayloadHash(legacy, s); err != nil || !structured || hash != e.PayloadHash {
		t.Fatal(hash, structured, err)
	}
	reject(e, store.OperatorClaimSubmission{})
	for name, mutate := range map[string]func(*store.OperatorAuditEvent){
		"missing source": func(a *store.OperatorAuditEvent) { a.SourceClaimActionID = "" },
		"action":         func(a *store.OperatorAuditEvent) { a.Action = protocol.OperatorActionClaim },
		"state":          func(a *store.OperatorAuditEvent) { a.ClaimState = protocol.OperatorClaimStateClaimed },
		"link":           func(a *store.OperatorAuditEvent) { a.LinkID = "link" },
		"issuer":         func(a *store.OperatorAuditEvent) { a.RelatedDeploymentID = "" },
		"source":         func(a *store.OperatorAuditEvent) { a.SourceClaimActionID = "bad" },
		"source hash":    func(a *store.OperatorAuditEvent) { a.SourcePrivateRecordHash = "bad" },
		"claim":          func(a *store.OperatorAuditEvent) { a.ActionID = "other" },
		"deployment":     func(a *store.OperatorAuditEvent) { a.DeploymentID = "other" },
		"group":          func(a *store.OperatorAuditEvent) { a.GroupID = "other" },
		"company":        func(a *store.OperatorAuditEvent) { a.OperatorName = "other" },
		"avatar":         func(a *store.OperatorAuditEvent) { a.OperatorAvatarURL = "other" },
		"payload":        func(a *store.OperatorAuditEvent) { a.PayloadHash = "other" },
		"timestamp":      func(a *store.OperatorAuditEvent) { a.AcceptedAt = issuedAt },
	} {
		t.Run(name, func(t *testing.T) { bad := e; mutate(&bad); reject(bad, s) })
	}
	s.AuthorityAttested = false
	reject(e, s)
	e.Action = protocol.OperatorActionClaim
	e.SourceClaimActionID, e.SourcePrivateRecordHash = "", ""
	reject(e, store.OperatorClaimSubmission{})
	e.ClaimState = protocol.OperatorClaimStateClaimed
	reject(e, s)
}
