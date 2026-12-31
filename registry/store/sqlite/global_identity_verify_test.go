package sqlite

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

// All read failures during an audit must invalidate the result, even if an
// earlier query already returned enough information to serve a response.
func checkAuditQueries(t *testing.T, steps []sqlStep, verify func(*testing.T, *Store) error) {
	t.Helper()
	if err := verify(t, scriptedStore(t, steps...)); err != nil {
		t.Fatal(err)
	}
	for i, step := range steps {
		t.Run(fmt.Sprintf("%02d_%s", i, step.match), func(t *testing.T) {
			for _, fail := range []sqlStep{{match: step.match, err: sqlFailure}, {match: step.match, iterationErr: sqlFailure}, readSQL(step.match, nil)} {
				script := append(slices.Clone(steps[:i]), fail)
				if err := verify(t, scriptedStore(t, script...)); !errors.Is(err, store.ErrInconsistentState) {
					t.Fatalf("audit accepted a failed query: %v", err)
				}
			}
		})
	}
}

func TestIdentitySQLAudit(t *testing.T) {
	const count = "SELECT COUNT(*) FROM global_identity_events"
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	keys := readSQL(identityKey, 1, protocol.GlobalIdentityVOPRFSuite, make([]byte, 33), issuedAt)
	submissions := readSQL(presenceSubmission)
	totals := readSQL(snapshotRevision)
	history := readSQL("JOIN global_identity_link_history h")
	counts := readSQL("SELECT COUNT(*) FROM global_identity_link_history", 0, 0)
	mismatch := readSQL("FROM global_identity_links l", 0)
	links := readSQL("SELECT COUNT(*) FROM global_identity_links", 0)
	aliases := readSQL(identityAlias)
	identities := readSQL("FROM global_identities")
	direct := []sqlStep{history, counts, mismatch, links, aliases, identities}
	full := func(t *testing.T, s *Store) error { return s.VerifyGlobalIdentities(t.Context(), key, "kid", "scope") }
	boundary := func(t *testing.T, s *Store) error {
		return s.verifyGlobalIdentityBoundary(t.Context(), key, "kid", "scope")
	}
	t.Run("full", func(t *testing.T) {
		steps := slices.Concat([]sqlStep{keys, readSQL("FROM global_identity_evaluations"), readSQL(identityEvents), submissions, totals}, direct)
		checkAuditQueries(t, steps, full)
	})
	t.Run("boundary", func(t *testing.T) {
		steps := slices.Concat([]sqlStep{keys, readSQL(count, 0), submissions, totals}, direct)
		checkAuditQueries(t, steps, boundary)
		for _, event := range []sqlStep{readSQL(identityEvents), {match: identityEvents, err: sqlFailure}} {
			if err := boundary(t, scriptedStore(t, keys, readSQL(count, 1), event)); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal(err)
			}
		}
	})
	t.Run("direct", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			row  sqlStep
		}{
			{"history count", readSQL(counts.match, 1, 0)}, {"inconsistent links", readSQL(mismatch.match, 1)},
			{"orphan link", readSQL(links.match, 1)}, {"orphan alias", readSQL(aliases.match, 1, "commitment", "ghost")},
			{"orphan identity", readSQL(identities.match, "ghost", issuedAt)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				i := slices.IndexFunc(direct, func(s sqlStep) bool { return s.match == tc.row.match })
				s := scriptedStore(t, append(slices.Clone(direct[:i]), tc.row)...)
				if err := s.verifyGlobalIdentityDirectRows(t.Context()); !errors.Is(err, store.ErrInconsistentState) {
					t.Fatal(err)
				}
			})
		}
	})
	for i, bad := range []driver.Value{2, "other", []byte("short"), "invalid"} {
		values := slices.Clone(keys.rows[0])
		values[i] = bad
		if err := full(t, scriptedStore(t, readSQL(identityKey, values...))); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "version") {
			t.Fatal(i, err)
		}
	}
}

func TestIdentitySQLHistoryTransitions(t *testing.T) {
	const (
		link     = protocol.GlobalIdentityActionLink
		unlink   = protocol.GlobalIdentityActionUnlink
		correct  = protocol.GlobalIdentityActionCorrect
		active   = protocol.GlobalIdentityLinkActive
		inactive = protocol.GlobalIdentityLinkUnlinked
	)
	created := []driver.Value{link, "2026-06", issuedAt, "link", "source", active, 1, "suite", "original", "v1", "consent", issuedAt, "2026-06", ""}
	removed := []driver.Value{unlink, "2026-07", operatorAt, "link", "source", inactive, 1, "suite", "original", "v1", "consent", issuedAt, "2026-06", "2026-07"}
	corrected := []driver.Value{correct, "2026-07", operatorAt, "link", "source", active, 2, "suite", "rotated", "v2", "updated", operatorAt, "2026-06", ""}
	change := func(row []driver.Value, i int, value driver.Value) []driver.Value {
		r := slices.Clone(row)
		r[i] = value
		return r
	}
	reject := func(t *testing.T, reason string, rows ...[]driver.Value) {
		t.Helper()
		s := scriptedStore(t, sqlStep{match: "JOIN global_identity_link_history h", rows: rows})
		if err := s.verifyGlobalIdentityDirectRows(t.Context()); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("want %q got %v", reason, err)
		}
	}
	reject(t, "unsupported history", change(created, 0, "unknown"))
	reject(t, "invalid creation", created, created)
	reject(t, "invalid creation", change(created, 5, inactive))
	reject(t, "invalid creation", change(created, 12, "2026-05"))
	reject(t, "invalid creation", change(created, 13, "2026-07"))
	other := change(created, 3, "second")
	reject(t, "conflicts with the replayed alias", created, change(other, 4, "foreign"))
	reject(t, "multiple creation points", created, change(change(other, 2, operatorAt), 8, "other"))
	reject(t, "unsupported history", created, change(other, 8, "other"), change(created, 0, "unknown"))
	reject(t, "unsupported history", created, corrected, change(created, 0, "unknown"))
	reject(t, "invalid unlink", removed)
	reject(t, "invalid unlink", created, removed, removed)
	reject(t, "invalid correction", corrected)
	reject(t, "invalid correction", created, removed, corrected)
	reject(t, "invalid correction", created, change(corrected, 5, inactive))
	reject(t, "invalid correction", created, change(corrected, 12, "2026-01"))
	reject(t, "invalid correction", created, change(corrected, 13, "2026-09"))
	reject(t, "correction conflicts", created, change(corrected, 4, "other"))
	for i, field := range []string{"identity", "status", "key", "suite", "commitment", "consent", "evidence", "verified", "active period", "inactive period"} {
		t.Run("unlink "+field, func(t *testing.T) {
			var bad driver.Value = "changed"
			if field == "key" {
				bad = 2
			}
			reject(t, "invalid unlink", created, change(removed, i+4, bad))
		})
	}
}

func TestIdentitySQLDeploymentKeys(t *testing.T) {
	const query = "FROM deployments"
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	s := scriptedStore(t, readSQL(query), readSQL(query, []byte("bad")), readSQL(query, der))
	for range 2 {
		if got, err := s.globalIdentityDeploymentKey(t.Context(), "actor"); got != nil || !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(got, err)
		}
	}
	if got, err := s.globalIdentityDeploymentKey(t.Context(), "actor"); err != nil || !got.Equal(key) {
		t.Fatal(got, err)
	}
	if globalIdentityActionPath("unknown") != "" {
		t.Fatal("unrecognized action has a request path")
	}
}

func TestIdentitySQLChunkAudit(t *testing.T) {
	const (
		items      = "FROM global_identity_presence_chunk_items"
		completion = "FROM global_identity_presence_completions"
		suite      = protocol.GlobalIdentityVOPRFSuite
	)
	actor := "dep_" + strings.Repeat("a", 32)
	submission := "gipsub_" + strings.Repeat("b", 32)
	prior := "batch_" + strings.Repeat("c", 32)
	manifest := globalIdentityPresenceSubmissionAudit{submissionID: submission, deploymentID: actor, period: "2026-07",
		registryScope: "scope", keyVersion: 1, suite: suite, revision: 2, supersedesBatchID: prior, reportedQMAUCount: 3,
		chunkCount: 2, totalCommitmentCount: 3, commitmentSetHash: protocol.ZeroHash, createdAt: issuedAt}
	chunk := func(i int, at string, n int) []driver.Value {
		return []driver.Value{i, "key", "nonce", at, "request", "payload", []byte("proof"), n, i + 1, i + 1, 0, "", "", at, "kid", "digest", []byte("receipt")}
	}
	rows := sqlStep{match: presenceChunks, rows: [][]driver.Value{chunk(0, issuedAt, 2), chunk(1, operatorAt, 1)}}
	values := sqlStep{match: items, rows: [][]driver.Value{{0, 0, 1, "a"}, {0, 1, 1, "b"}, {1, 0, 1, "c"}}}
	for _, step := range []*sqlStep{&rows, &values} {
		step.check = func(t *testing.T, args []driver.NamedValue) {
			if len(args) != 1 || args[0].Value != submission {
				t.Fatal(args)
			}
		}
	}
	load := func(t *testing.T, s *Store) error {
		got, err := s.globalIdentityPresenceChunkAudits(t.Context(), manifest)
		if err == nil && (len(got) != 2 || !slices.Equal(got[0].commitments, []string{"a", "b"}) || !slices.Equal(got[1].commitments, []string{"c"})) {
			t.Fatal(got)
		}
		return err
	}
	checkAuditQueries(t, []sqlStep{rows, values}, load)
	for _, tc := range []struct {
		name                 string
		index, item, version int
	}{
		{"negative chunk", -1, 0, 1}, {"missing chunk", 2, 0, 1}, {"nonsequential item", 0, 1, 1}, {"foreign key version", 0, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := load(t, scriptedStore(t, rows, readSQL(items, tc.index, tc.item, tc.version, "x"))); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "indexes") {
				t.Fatal(err)
			}
		})
	}
	for index, bad := range map[int]int{0: 1, 8: 2, 9: 2} {
		row := chunk(0, issuedAt, 2)
		row[index] = bad
		if err := load(t, scriptedStore(t, readSQL(presenceChunks, row...))); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "sequencing") {
			t.Fatal(index, err)
		}
	}
	tooMany := manifest
	tooMany.chunkCount = 1
	if _, err := scriptedStore(t, rows).globalIdentityPresenceChunkAudits(t.Context(), tooMany); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	header := readSQL("JOIN deployments", submission, actor, "scope", "2026-07", 2, prior, 3, 1, suite, 2, 3, protocol.ZeroHash, issuedAt, der)
	steps := []sqlStep{readSQL(presenceSubmission, submission), header, readSQL(identityKey, suite), readSQL("FROM mau_batches", 3),
		readSQL(presenceBatch, prior, 1), readSQL(completion), rows, values}
	reject := func(t *testing.T, script []sqlStep, want string) {
		t.Helper()
		err := scriptedStore(t, script...).verifyGlobalIdentityPresenceChunks(t.Context(), key, "kid", "scope", nil)
		if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q got %v", want, err)
		}
	}
	for i, step := range steps {
		reject(t, append(slices.Clone(steps[:i]), sqlStep{match: step.match, err: sqlFailure}), sqlFailure.Error())
	}
	reject(t, steps, "request verification")
	for _, tc := range []struct {
		i      int
		value  driver.Value
		reason string
	}{
		{13, []byte("invalid"), "deployment key"}, {4, 0, "invalid manifest fields"}, {12, operatorAt, "invalid creation timestamp"},
	} {
		row := slices.Clone(header.rows[0])
		row[tc.i] = tc.value
		script := slices.Clone(steps)
		script[1] = readSQL(header.match, row...)
		if tc.i != 12 {
			script = script[:2]
		}
		reject(t, script, tc.reason)
	}
	reject(t, append(slices.Clone(steps[:2]), readSQL(identityKey, "other")), "mismatched VOPRF")
	reject(t, append(slices.Clone(steps[:3]), readSQL("FROM mau_batches", 4)), "differs from its QMAU")
	reject(t, append(slices.Clone(steps[:4]), readSQL(presenceBatch)), "invalid first revision")
	for _, bad := range []sqlStep{readSQL(presenceBatch, "other", 1), readSQL(presenceBatch, prior, 2)} {
		reject(t, append(slices.Clone(steps[:4]), bad), "does not extend")
	}
	reject(t, append(slices.Clone(steps[:6]), readSQL(presenceChunks), readSQL(items)), "invalid chunk count")
}

func TestIdentitySQLReceiptBinding(t *testing.T) {
	chunk := globalIdentityPresenceChunkAudit{complete: true, completedBatchID: "batch", completedEventHash: "event"}
	completion := globalIdentityPresenceCompletionAudit{exists: true, batchID: "batch", eventIndex: 1}
	events := map[int64]store.GlobalIdentityEvent{1: {EventHash: "event", SubjectID: "batch"}}
	for _, c := range []globalIdentityPresenceChunkAudit{
		{registryKeyID: "kid"},
		{registryKeyID: "kid", requestHash: protocol.ZeroHash},
		{registryKeyID: "kid", requestHash: protocol.ZeroHash, payloadHash: protocol.ZeroHash},
	} {
		if err := verifyGlobalIdentityPresenceChunkReceipt(globalIdentityPresenceSubmissionAudit{}, c, completion, events, nil, "kid", "scope"); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	check := func(c globalIdentityPresenceChunkAudit, x globalIdentityPresenceCompletionAudit, reason string) {
		t.Helper()
		err := verifyGlobalIdentityPresenceChunkReceipt(globalIdentityPresenceSubmissionAudit{}, c, x, events, nil, "kid", "scope")
		if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
			t.Fatal(reason, err)
		}
	}
	for _, field := range []string{"absent", "index", "event", "subject", "batch", "hash", "partial batch", "partial hash"} {
		c, x := chunk, completion
		want := "does not match"
		switch field {
		case "absent":
			x.exists = false
			want = "orphaned"
		case "index":
			x.completingChunkIndex = 1
			want = "orphaned"
		case "event":
			x.eventIndex = 2
		case "subject":
			x.batchID = "other"
		case "batch":
			c.completedBatchID = "other"
		case "hash":
			c.completedEventHash = "other"
		case "partial batch":
			c.complete = false
			want = "exposes"
		case "partial hash":
			c.complete = false
			c.completedBatchID = ""
			want = "exposes"
		}
		check(c, x, want)
	}
}

func TestIdentitySQLEvaluationAudit(t *testing.T) {
	const suite = protocol.GlobalIdentityVOPRFSuite
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	_, der, err := protocol.EncodePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	point, proof := make([]byte, 33), make([]byte, 64)
	encoded := base64.StdEncoding.EncodeToString(point)
	payload := protocol.Digest(protocol.GlobalIdentityEvaluationPayload(1, suite, encoded))
	msg := protocol.CanonicalRequest("POST", protocol.GlobalIdentityEvaluatePath, protocol.Version, "scope", "actor", issuedAt, "nonce", "key", payload)
	hash := protocol.Digest(msg)
	result := protocol.Digest(protocol.GlobalIdentityEvaluationResult(1, suite, encoded, encoded, base64.StdEncoding.EncodeToString(proof)))
	receipt := protocol.GlobalIdentityEvaluationReceiptMessage(protocol.Version, "scope", "actor", 1, suite, hash, result, operatorAt, "kid")
	row := []driver.Value{"gieval_" + strings.Repeat("a", 32), "actor", "key", "nonce", issuedAt, hash, ed25519.Sign(priv, msg), payload, 1, suite, point, point, point, proof, result, operatorAt, ed25519.Sign(priv, receipt), der, suite, point}
	run := func(values []driver.Value) error {
		return scriptedStore(t, readSQL("FROM global_identity_evaluations", values...)).verifyGlobalIdentityEvaluations(t.Context(), pub, "kid", "scope")
	}
	if err := run(row); err != nil {
		t.Fatal(err)
	}
	for index, bad := range []driver.Value{"invalid", "other", "wrong", "other", "today", "short", proof, "bad", 2, "suite", proof, proof, proof, point, "bad", "later", proof, point, "other", proof} {
		copy := slices.Clone(row)
		copy[index] = bad
		if err := run(copy); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(index, err)
		}
	}
	for _, index := range []int{5, 7, 14} {
		copy := slices.Clone(row)
		copy[index] = protocol.ZeroHash
		if err := run(copy); err == nil || !strings.Contains(err.Error(), "signature or hash") {
			t.Fatal(index, err)
		}
	}
	other, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := x509.MarshalPKIXPublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.ParsePublicKeyDER(wrong); err == nil {
		t.Fatal("wrong deployment key type")
	}
}

func TestIdentitySQLSignedEventAudit(t *testing.T) {
	const history = "FROM global_identity_link_history"
	const link = "link"
	const actor = "actor"
	const period = "2026-07"
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	_, der, err := protocol.EncodePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	public := readSQL("FROM deployments", der)
	events := sqlStep{match: identityEvents}
	var sources []sqlStep
	previous := protocol.ZeroHash
	for i, action := range []string{protocol.GlobalIdentityActionLink, protocol.GlobalIdentityActionCorrect, protocol.GlobalIdentityActionUnlink} {
		index := int64(i + 1)
		e := store.GlobalIdentityEvent{EventIndex: index, EventID: fmt.Sprintf("gievt_%032x", index), Action: action, DeploymentID: actor, Period: period, SubjectID: link,
			AggregateCommitment: protocol.Digest([]byte(action)), AcceptedAt: operatorAt, PreviousEventHash: previous, RegistryScope: "scope", RegistryKeyID: "kid",
			IdempotencyKey: "key-" + action, RequestNonce: "nonce-" + action, RequestTimestamp: issuedAt}
		reason := ""
		version := int64(1)
		commitment, consent := "network-"+action, "consent"
		path := protocol.GlobalIdentityLinkPath
		if i == 0 {
			e.PayloadHash = protocol.Digest(protocol.GlobalIdentityLinkPayload(protocol.GlobalIdentityLinkRequest{KeyVersion: version, Suite: "suite", NetworkIdentityCommitment: commitment, ConsentVersion: "v1", ConsentEvidenceCommitment: consent, VerifiedAt: issuedAt, EffectivePeriod: period}))
		} else {
			path = protocol.GlobalIdentityLinkActionPath
			reason = "reason"
			req := protocol.GlobalIdentityLinkActionRequest{Action: action, LinkID: link, EffectivePeriod: period, ReasonCommitment: reason}
			if i == 1 {
				req.ReplacementKeyVersion, req.ReplacementSuite, req.ReplacementCommitment = version, "suite", commitment
				req.ConsentVersion, req.ConsentEvidenceCommitment, req.VerifiedAt = "v1", consent, issuedAt
			} else {
				version, commitment, consent = 0, "", ""
			}
			e.PayloadHash = protocol.Digest(protocol.GlobalIdentityLinkActionPayload(req))
		}
		e.PrivateEventHash = protocol.Digest(protocol.GlobalIdentityPrivateEventCommitment(action, actor, link, version, commitment, consent, reason, period, e.PayloadHash))
		msg := protocol.CanonicalRequest("POST", path, protocol.Version, "scope", actor, issuedAt, e.RequestNonce, e.IdempotencyKey, e.PayloadHash)
		e.RequestHash = protocol.Digest(msg)
		e.RequestSignature = ed25519.Sign(priv, msg)
		e.EventHash = protocol.Digest(protocol.GlobalIdentityEventHashMessage(globalIdentityProtocolEvent(e)))
		e.ReceiptSignature = ed25519.Sign(priv, protocol.GlobalIdentityEventReceiptMessage(globalIdentityProtocolEvent(e)))
		previous = e.EventHash
		events.rows = append(events.rows, []driver.Value{index, e.EventID, action, actor, period, e.AggregateCommitment, 0, 0, operatorAt, e.PreviousEventHash, e.EventHash, "scope", "kid", e.ReceiptSignature, e.IdempotencyKey, e.RequestNonce, issuedAt, e.RequestHash, e.PayloadHash, e.RequestSignature, e.PrivateEventHash, link})
		sources = append(sources, readSQL(history, link, actor, "identity", "active", 1, "suite", commitment, "v1", consent, issuedAt, period, "", index, "", reason))
	}
	run := func(steps ...sqlStep) (map[int64]store.GlobalIdentityEvent, error) {
		return scriptedStore(t, steps...).verifyGlobalIdentityEvents(t.Context(), pub, "kid", "scope")
	}
	if got, err := run(events, sources[0], public, sources[1], sources[2]); err != nil || len(got) != 3 || got[3].EventHash != previous {
		t.Fatal(got, err)
	}
	bad := func(steps ...sqlStep) {
		t.Helper()
		if got, err := run(steps...); got != nil || !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(got, err)
		}
	}
	one := readSQL(identityEvents, events.rows[0]...)
	for col, value := range map[int]driver.Value{0: 2, 1: "bad", 2: "other", 5: "bad", 8: "bad", 9: "other", 10: "bad", 11: "other", 12: "other", 16: "bad", 17: "bad", 18: "bad", 20: "bad"} {
		row := slices.Clone(one.rows[0])
		row[col] = value
		bad(readSQL(identityEvents, row...))
	}
	earlier := slices.Clone(events.rows[1])
	earlier[8] = issuedAt
	bad(sqlStep{match: identityEvents, rows: [][]driver.Value{one.rows[0], earlier}})
	bad(one, readSQL(history))
	bad(one, sources[0], readSQL("FROM deployments"))
	for _, col := range []int{0, 1} {
		row := slices.Clone(sources[0].rows[0])
		row[col] = "other"
		bad(one, readSQL(history, row...))
	}
	for col, value := range map[int]driver.Value{10: protocol.ZeroHash, 13: []byte("wrong"), 17: protocol.ZeroHash, 18: protocol.ZeroHash, 19: []byte("wrong"), 20: protocol.ZeroHash} {
		row := slices.Clone(one.rows[0])
		row[col] = value
		bad(readSQL(identityEvents, row...), sources[0], public)
	}
}

func TestIdentitySQLPresenceSource(t *testing.T) {
	const (
		complete = "FROM global_identity_presence_completions"
		items    = "FROM global_identity_presence_items"
		parts    = "FROM global_identity_presence_chunk_items"
	)
	value := protocol.Digest([]byte("one"))
	req := protocol.GlobalIdentityPresenceBatchRequest{SubmissionID: "gipsub_" + strings.Repeat("a", 32), Period: "2026-07", Revision: 2, SupersedesBatchID: "prior", ReportedQMAUCount: 3, KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, ChunkCount: 1, TotalCommitmentCount: 2, Commitments: []string{value, value}}
	req.CommitmentSetHash = protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(req.Commitments))
	payload := protocol.GlobalIdentityPresenceBatchPayload(req)
	aggregate := protocol.GlobalIdentityLegacyPresenceBatchPayload(req.Period, req.Revision, "prior", 3, 1, req.Suite, req.Commitments)
	event := store.GlobalIdentityEvent{Action: protocol.GlobalIdentityActionPresence, EventIndex: 5, SubjectID: "batch", DeploymentID: "actor", RegistryScope: "scope", Period: req.Period, PayloadHash: protocol.Digest(payload), EventHash: "event", AcceptedAt: operatorAt}
	header := readSQL(presenceBatch, "batch", "actor", req.Period, 2, "prior", 3, 1, req.Suite, 2, 1, event.PayloadHash, operatorAt)
	rows := [][]driver.Value{{0, 1, value}, {1, 1, value}}
	manifest := readSQL(complete, req.SubmissionID, "scope", 1, 2, req.CommitmentSetHash, 0, 2, 1, 1, "batch", "event", event.PayloadHash, protocol.Digest(aggregate))
	active := readSQL("FROM global_identity_link_history", 1)
	active.check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != "actor" || args[6].Value != int64(5) || args[8].Value != "" || args[10].Value != int64(5) {
			t.Fatalf("incorrect historical boundary: %v", args)
		}
	}
	steps := []sqlStep{header, readSQL(identityKey, req.Suite), {match: items, rows: rows}, readSQL("FROM mau_batches", 3), readSQL(presenceBatch, "prior", 1), active, manifest, {match: parts, rows: rows}}
	run := func(steps []sqlStep) ([]byte, string, error) {
		return scriptedStore(t, steps...).globalIdentityEventSource(t.Context(), event)
	}
	message, private, err := run(steps)
	want := protocol.Digest(protocol.GlobalIdentityPrivateEventCommitment(event.Action, "actor", "batch", 1, "", "", "", req.Period, protocol.Digest(aggregate)))
	if err != nil || string(message) != string(payload) || private != want {
		t.Fatal(err, string(message), private)
	}
	legacy := append(slices.Clone(steps[:6]), readSQL(complete))
	if msg, _, err := run(legacy); err != nil || string(msg) != string(aggregate) {
		t.Fatal(err, string(msg))
	}
	reject := func(bad []sqlStep) {
		t.Helper()
		if _, _, err := run(bad); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatalf("invalid source accepted after %d queries: %v", len(bad), err)
		}
	}
	for i, step := range steps {
		for _, failure := range []sqlStep{{match: step.match, err: sqlFailure}, {match: step.match, iterationErr: sqlFailure}, readSQL(step.match, nil)} {
			reject(append(slices.Clone(steps[:i]), failure))
		}
	}
	change := func(i, col int, bad driver.Value, last int) {
		input := slices.Clone(steps[:last+1])
		row := slices.Clone(input[i].rows[0])
		row[col] = bad
		input[i] = readSQL(input[i].match, row...)
		reject(input)
	}
	for _, col := range []int{0, 1, 2, 10, 11} {
		change(0, col, "other", 0)
	}
	change(0, 8, 3, 2)
	change(0, 9, 2, 2)
	reject([]sqlStep{header.withColumn(5, 1).withColumn(9, -1), steps[1], steps[2]})
	altered := slices.Clone(steps)
	altered[7] = altered[7].withColumn(2, protocol.ZeroHash)
	reject(altered)
	distinct := slices.Clone(steps[:6])
	distinct[2] = steps[2].withColumn(2, protocol.ZeroHash)
	reject(append(distinct, readSQL(active.match, 0)))
	change(1, 0, "other", 1)
	change(3, 0, 4, 3)
	change(4, 0, "other", 4)
	change(4, 1, 2, 4)
	change(5, 0, 0, 5)
	for i, bad := range []driver.Value{"bad", "other", 0, 3, "other", -1, 3, 2, 0, "other", "other", "wrong", "other"} {
		last := 6
		if i == 6 || i == 12 {
			last = 7
		}
		change(6, i, bad, last)
	}
	change(6, 2, 4097, 6)
	change(6, 5, 1, 6)
	for _, i := range []int{2, 7} {
		for _, bad := range [][]driver.Value{{2, 1, value}, {1, 2, value}, {1, 1, "bad"}, {1, 1, protocol.ZeroHash}} {
			reject(append(slices.Clone(steps[:i]), sqlStep{match: steps[i].match, rows: [][]driver.Value{rows[0], bad}}))
		}
	}
}

func TestIdentitySQLSignedChunkReplay(t *testing.T) {
	const suite = protocol.GlobalIdentityVOPRFSuite
	const completions = "FROM global_identity_presence_completions"
	const items = "FROM global_identity_presence_chunk_items"
	const active = "FROM global_identity_link_history"
	deployment := ed25519.NewKeyFromSeed(make([]byte, 32))
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	event := store.GlobalIdentityEvent{EventIndex: 5, SubjectID: "batch", EventHash: protocol.Digest([]byte("event"))}
	events := map[int64]store.GlobalIdentityEvent{5: event}
	a, b := protocol.ZeroHash, protocol.Digest([]byte("b"))
	commitments := []string{a, b}
	sub := globalIdentityPresenceSubmissionAudit{submissionID: "gipsub_" + strings.Repeat("b", 32), deploymentID: "dep_" + strings.Repeat("a", 32), deploymentKey: deployment.Public().(ed25519.PublicKey), period: "2026-07", registryScope: "scope", keyVersion: 1, suite: suite, revision: 1, reportedQMAUCount: 3, chunkCount: 2, totalCommitmentCount: 2, createdAt: issuedAt, commitmentSetHash: protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(commitments))}
	aggregate := protocol.Digest(protocol.GlobalIdentityLegacyPresenceBatchPayload(sub.period, 1, "", 3, 1, suite, commitments))
	completed := readSQL(completions, 1, event.SubjectID, event.EventIndex, aggregate, operatorAt)
	chunk := func(i int64, complete bool, values ...string) []driver.Value {
		at := issuedAt
		if i == 1 {
			at = operatorAt
		}
		nonce, id := fmt.Sprintf("nonce-%04d", i), fmt.Sprintf("request-%04d", i)
		r := protocol.GlobalIdentityPresenceBatchRequest{ProtocolVersion: protocol.Version, RegistryScope: sub.registryScope, DeploymentID: sub.deploymentID, Timestamp: at, Nonce: nonce, IdempotencyKey: id, SubmissionID: sub.submissionID, Period: sub.period, Revision: 1, ReportedQMAUCount: 3, KeyVersion: 1, Suite: suite, ChunkIndex: i, ChunkCount: sub.chunkCount, TotalCommitmentCount: sub.totalCommitmentCount, CommitmentSetHash: sub.commitmentSetHash, Commitments: values}
		payload := protocol.Digest(protocol.GlobalIdentityPresenceBatchPayload(r))
		request := protocol.CanonicalRequest("POST", protocol.GlobalIdentityPresenceBatchPath, protocol.Version, "scope", sub.deploymentID, at, nonce, id, payload)
		record := store.GlobalIdentityPresenceRecord{RegistryScope: "scope", SubmissionID: sub.submissionID, DeploymentID: sub.deploymentID, Period: sub.period, Revision: 1, ChunkIndex: i, ChunkCount: sub.chunkCount, ReceivedChunkCount: i + 1, TotalCommitmentCount: sub.totalCommitmentCount, CommitmentSetHash: sub.commitmentSetHash, Complete: complete, AcceptedAt: at, RegistryKeyID: "kid", RequestHash: protocol.Digest(request), PayloadHash: payload}
		done := 0
		if complete {
			record.BatchID = event.SubjectID
			record.Event = event
			done = 1
		}
		receipt := protocol.GlobalIdentityPresenceChunkReceiptMessage(globalIdentityPresenceReceiptView(record))
		return []driver.Value{i, id, nonce, at, record.RequestHash, payload, ed25519.Sign(deployment, request), len(values), i + 1, i + 1, done, record.BatchID, record.Event.EventHash, at, "kid", protocol.Digest(receipt), ed25519.Sign(key, receipt)}
	}
	check := func(wantFailure bool, completion, rows, values sqlStep, links ...sqlStep) {
		t.Helper()
		steps := []sqlStep{readSQL(identityKey, suite), readSQL("FROM mau_batches", 3), readSQL(presenceBatch), completion, rows, values}
		err := scriptedStore(t, append(steps, links...)...).verifyGlobalIdentityPresenceSubmission(t.Context(), sub, key.Public().(ed25519.PublicKey), "kid", "scope", events)
		if wantFailure && !errors.Is(err, store.ErrInconsistentState) || !wantFailure && err != nil {
			t.Fatal(wantFailure, err)
		}
	}
	allow := readSQL(active, 1)
	pending := readSQL(completions)
	first := readSQL(presenceChunks, chunk(0, false, a)...)
	one := readSQL(items, 0, 0, 1, a)
	all := sqlStep{match: presenceChunks, rows: [][]driver.Value{first.rows[0], chunk(1, true, b)}}
	two := sqlStep{match: items, rows: [][]driver.Value{one.rows[0], {1, 0, 1, b}}}
	check(false, pending, first, one, allow)
	check(false, completed, all, two, allow, allow)
	check(true, pending, first.withColumn(7, 4097), one)
	sub.totalCommitmentCount = 3
	sub.commitmentSetHash = protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage([]string{a, a, b}))
	check(false, pending, readSQL(presenceChunks, chunk(0, false, a, a)...), sqlStep{match: items, rows: [][]driver.Value{one.rows[0], {0, 1, 1, a}}}, allow)
	sub.totalCommitmentCount = 2
	sub.commitmentSetHash = protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(commitments))
	for col, value := range map[int]driver.Value{3: "bad", 4: protocol.ZeroHash, 6: []byte("bad"), 7: 0, 13: "bad"} {
		check(true, pending, first.withColumn(col, value), one)
	}
	for col, value := range map[int]driver.Value{14: "other", 15: protocol.ZeroHash, 16: []byte("bad")} {
		check(true, pending, first.withColumn(col, value), one, allow)
	}
	check(true, pending, first, one, readSQL(active, 0))
	check(true, pending, first, one, sqlStep{match: active, err: sqlFailure})
	check(true, pending, first, readSQL(items))
	check(true, pending, readSQL(presenceChunks, chunk(0, false, "bad")...), one.withColumn(3, "bad"))
	check(true, pending, readSQL(presenceChunks, chunk(0, false, b, a)...), sqlStep{match: items, rows: [][]driver.Value{{0, 0, 1, b}, {0, 1, 1, a}}}, allow)
	check(true, completed, first, one, allow)
	for _, bad := range []sqlStep{completed.withColumn(3, "other"), completed.withColumn(4, issuedAt)} {
		check(true, bad, all, two, allow, allow)
	}
	check(true, completed, sqlStep{match: presenceChunks, rows: [][]driver.Value{first.rows[0], chunk(1, false, b)}}, two, allow, allow)
	check(true, completed, sqlStep{match: presenceChunks, rows: [][]driver.Value{chunk(0, false, b), chunk(1, true, a)}}, sqlStep{match: items, rows: [][]driver.Value{{0, 0, 1, b}, {1, 0, 1, a}}}, allow, allow)
	for _, col := range []int{3, 13} {
		bad := readSQL(presenceChunks, chunk(1, true, b)...).withColumn(col, "2025-01-01T00:00:00Z")
		check(true, completed, sqlStep{match: presenceChunks, rows: [][]driver.Value{first.rows[0], bad.rows[0]}}, two, allow)
	}
	sub.totalCommitmentCount = 3
	check(true, completed, sqlStep{match: presenceChunks, rows: [][]driver.Value{chunk(0, false, a), chunk(1, true, b)}}, two, allow, allow)
	sub.totalCommitmentCount = 2
	sub.commitmentSetHash = protocol.ZeroHash
	check(true, completed, sqlStep{match: presenceChunks, rows: [][]driver.Value{chunk(0, false, a), chunk(1, true, b)}}, two, allow, allow)

	sub.chunkCount = 1
	single := func(values []string, rows sqlStep, links ...sqlStep) {
		t.Helper()
		sub.totalCommitmentCount = int64(len(values))
		sub.commitmentSetHash = protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(values))
		payload := protocol.Digest(protocol.GlobalIdentityLegacyPresenceBatchPayload(sub.period, 1, "", 3, 1, suite, values))
		done := completed.withColumn(0, 0).withColumn(3, payload).withColumn(4, issuedAt)
		check(false, done, readSQL(presenceChunks, chunk(0, true, values...)...), rows, links...)
	}
	single(nil, readSQL(items))
	single(commitments, sqlStep{match: items, rows: [][]driver.Value{one.rows[0], {0, 1, 1, b}}}, allow, allow)
}

func TestIdentitySQLSnapshotEventBinding(t *testing.T) {
	event := store.GlobalIdentityEvent{EventIndex: 1, EventHash: "event", Period: "2026-07", RegistryScope: "scope", PrivateEventHash: "private", ReportedCount: 5, DeduplicatedCount: 4, AcceptedAt: operatorAt}
	event.AggregateCommitment = protocol.Digest(protocol.GlobalIdentitySnapshotCommitmentMessage(event.Period, 1, 5, 3, 2, 2, 4, 1, 1, 1, event.PrivateEventHash))
	row := readSQL("FROM global_identity_dedup_snapshots", event.Period, 1, 5, 3, 2, 2, 4, 1, 1, event.AggregateCommitment, 1, event.EventHash, operatorAt)
	check := func(step sqlStep, ev store.GlobalIdentityEvent) error {
		return scriptedStore(t, step).verifyGlobalIdentitySnapshots(t.Context(), map[int64]store.GlobalIdentityEvent{1: ev}, "scope")
	}
	if err := check(row, event); err != nil {
		t.Fatal(err)
	}
	for i, value := range map[int]driver.Value{0: "other", 1: 3, 2: 4, 3: 1, 4: 1, 5: 4, 6: 3, 7: 0, 8: 2, 9: "bad", 10: 2, 11: "other", 12: issuedAt} {
		if err := check(row.withColumn(i, value), event); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(i, err)
		}
	}
	duplicate := sqlStep{match: row.match, rows: [][]driver.Value{row.rows[0], row.rows[0]}}
	if err := check(duplicate, event); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	bad := event
	bad.RegistryScope = "other"
	if err := check(row, bad); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	bad = event
	bad.AggregateCommitment = "other"
	if err := check(row, bad); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	if err := ensureGlobalIdentityAcceptedAt(operatorAt, "bad"); !errors.Is(err, store.ErrAcceptedAtBeforeHead) {
		t.Fatal(err)
	}
}
