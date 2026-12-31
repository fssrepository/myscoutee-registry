package sqlite

import (
	"crypto/ed25519"
	"database/sql/driver"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestRecordSQLAuditReads(t *testing.T) {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	checkAuditQueries(t, []sqlStep{
		readSQL("FROM deployments"), readSQL("FROM mau_batches b"),
		readSQL("FROM ledger_entries WHERE entry_type IN", 0), readSQL("FROM mau_batches WHERE kind"),
		readSQL("FROM revenue_query_rows"), readSQL("FROM revenue_batches b"),
		readSQL("FROM ledger_entries WHERE entry_type =", 0), readSQL("FROM revenue_query_rows row"),
		readSQL("FROM idempotency_records"), readSQL("FROM used_nonces"),
	}, func(t *testing.T, s *Store) error { return s.VerifyRecords(t.Context(), key, "kid", "scope") })
}

func TestRecordSQLRevisionAndAggregateBoundaries(t *testing.T) {
	root := []driver.Value{"deployment", "2026-06", "first", 1, ""}
	next := []driver.Value{"deployment", "2026-06", "second", 2, "first"}
	for _, tc := range []struct {
		name   string
		rows   [][]driver.Value
		reason string
	}{
		{"next period", [][]driver.Value{root, next, {"deployment", "2026-07", "new", 1, ""}}, ""},
		{"missing root", [][]driver.Value{next}, "canonical root"},
		{"root has parent", [][]driver.Value{{"deployment", "2026-06", "first", 1, "other"}}, "canonical root"},
		{"gap", [][]driver.Value{root, {"deployment", "2026-06", "later", 3, "first"}}, "branches"},
		{"fork", [][]driver.Value{root, {"deployment", "2026-06", "other", 2, "gone"}}, "branches"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := scriptedStore(t, sqlStep{match: "FROM mau_batches", rows: tc.rows})
			err := db.verifyQualifiedMAURevisions(t.Context())
			if tc.reason == "" && err != nil || tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
				t.Fatal(err)
			}
		})
	}
	row := []driver.Value{"2026-06", "EUR", 2, int64(math.MaxInt64), 0, 1, 1, 1, 1}
	for _, tc := range []struct {
		digits int
		reason string
	}{{3, "fraction digits"}, {2, "overflows"}} {
		second := []driver.Value{"2026-06", "EUR", tc.digits, 1, 0, 1, 1, 1, 1}
		db := scriptedStore(t, sqlStep{match: "FROM revenue_query_rows row", rows: [][]driver.Value{row, second}})
		if err := db.verifyRevenueAggregates(t.Context()); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatal(err)
		}
	}
}

func TestRecordSQLProofBinding(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	hash := protocol.Digest([]byte("payload"))
	d := verifiedDeployment{record: store.Deployment{DeploymentID: "dep", PublicKeyFingerprint: "fp", RegistrationIdempotencyKey: "register", RegistrationTimestamp: issuedAt, RegistrationNonce: "registration", PayloadHash: hash}, publicKey: pub}
	b := verifiedBatch{record: store.BatchRecord{DeploymentID: "dep", BatchID: "mau", IdempotencyKey: "snapshot", PayloadHash: hash}, requestTimestamp: issuedAt, requestNonce: "first"}
	r := verifiedRevenueBatch{record: store.RevenueBatchRecord{DeploymentID: "dep", BatchID: "rev", IdempotencyKey: "revenue", PayloadHash: hash}, requestTimestamp: issuedAt, requestNonce: "second"}
	deployments := map[string]verifiedDeployment{"dep": d}
	batches := map[string]verifiedBatch{"mau": b}
	revenue := map[string]verifiedRevenueBatch{"rev": r}
	links := [][]driver.Value{
		{"fp", "register", hash, "deployment", "dep"}, {"fp", "additional", hash, "deployment", "dep"},
		{"dep", "snapshot", hash, "batch", "mau"}, {"dep", "revenue", hash, "batch", "rev"},
	}
	load := func(t *testing.T, rows [][]driver.Value) (map[requestKey]*acceptedRequest, error) {
		t.Helper()
		db := scriptedStore(t, sqlStep{match: "FROM idempotency_records", rows: rows})
		return db.verifiedRequests(t.Context(), deployments, batches, revenue)
	}
	for _, i := range []int{2, 3} {
		deployments["other"] = d
		row := slices.Clone(links[i])
		row[0] = "other"
		if _, err := load(t, [][]driver.Value{row}); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), "invalid") {
			t.Fatal(i, err)
		}
		delete(deployments, "other")
	}
	for i, link := range links {
		if i != 1 {
			without := slices.Delete(slices.Clone(links), i, i+1)
			if _, err := load(t, without); !errors.Is(err, store.ErrInconsistentState) {
				t.Fatal("missing initial link", link, err)
			}
		}
		if _, err := load(t, append(slices.Clone(links), link)); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal("duplicate link", link, err)
		}
	}
	for _, tc := range []struct {
		idx, col int
		value    string
	}{
		{0, 3, "unknown"}, {0, 2, "bad"}, {0, 2, protocol.ZeroHash}, {0, 4, "ghost"}, {0, 0, "unknown"},
		{2, 0, "unknown"}, {2, 1, "other"}, {2, 2, protocol.ZeroHash}, {2, 4, "missing"},
		{3, 0, "other"}, {3, 1, "other"}, {3, 2, protocol.ZeroHash},
	} {
		rows := slices.Clone(links)
		rows[tc.idx] = slices.Clone(rows[tc.idx])
		rows[tc.idx][tc.col] = tc.value
		if _, err := load(t, rows); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(tc, err)
		}
	}
	proof := func(i int, path, nonce, stamp string) []driver.Value {
		row := links[i]
		message := protocol.CanonicalRequest("POST", path, protocol.Version, "scope", row[0].(string), stamp, nonce, row[1].(string), hash)
		return []driver.Value{row[0], nonce, protocol.Digest(message), row[1], hash, stamp, ed25519.Sign(priv, message), row[3], row[4], operatorAt}
	}
	proofs := [][]driver.Value{
		proof(0, protocol.RegistrationPath, "registration", issuedAt),
		proof(1, protocol.RegistrationPath, "additional", operatorAt),
		proof(2, protocol.BatchPath, "first", issuedAt),
		proof(3, protocol.RevenueBatchPath, "second", issuedAt),
		proof(3, protocol.RevenueBatchPath, "retry", operatorAt),
	}
	verify := func(rows [][]driver.Value) error {
		accepted, err := load(t, links)
		if err != nil {
			t.Fatal(err)
		}
		db := scriptedStore(t, sqlStep{match: "FROM used_nonces", rows: rows})
		return db.verifyNonceRecords(t.Context(), accepted, "scope")
	}
	if err := verify(proofs); err != nil {
		t.Fatal(err)
	}
	for i, reason := range []string{"no accepted", "no accepted", "no accepted", "missing its initial"} {
		if err := verify(slices.Delete(slices.Clone(proofs), i, i+1)); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatal(i, err)
		}
	}
	for col, bad := range []driver.Value{"other", "wrong", "bad", "wrong", "bad", "bad", []byte("bad"), "wrong", "wrong", "bad"} {
		rows := slices.Clone(proofs)
		rows[3] = slices.Clone(rows[3])
		rows[3][col] = bad
		if err := verify(rows); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(col, err)
		}
	}
	for _, replacement := range [][]driver.Value{proof(3, protocol.BatchPath, "second", issuedAt), proof(3, protocol.RevenueBatchPath, "second", operatorAt)} {
		rows := slices.Clone(proofs)
		rows[3] = replacement
		if err := verify(rows); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(replacement, err)
		}
	}
}

// Both batch queries return sixteen source columns and the same ledger columns.
func TestRecordSQLBatchLedgerBinding(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	q := ledgerIntegrityBatchInput("audit")
	q.CandidateBatchID = "batch_" + strings.Repeat("a", 32)
	q.CommitmentHash = protocol.Digest(protocol.InstallationTestCommitment(q.DeploymentID, q.IdempotencyKey))
	q.PayloadHash = protocol.Digest(protocol.BatchPayload(q.Kind, q.Period, q.RulesetVersion, 0, q.CommitmentHash))
	q.DeploymentSignature = ed25519.Sign(priv, protocol.CanonicalRequest("POST", protocol.BatchPath, protocol.Version, q.RegistryScope, q.Signer, q.RequestTimestamp, q.Nonce, q.IdempotencyKey, q.PayloadHash))
	receipt := ed25519.Sign(priv, protocol.MAUReceiptMessage(protocol.Version, q.RegistryScope, q.CandidateBatchID, q.DeploymentID, 1, "entry", protocol.ZeroHash, q.PayloadHash, q.Kind, q.Period, q.RulesetVersion, 0, q.AcceptedAt, q.CheckpointDate, "kid"))
	install := []driver.Value{q.CandidateBatchID, q.DeploymentID, q.IdempotencyKey, q.RequestTimestamp, q.Nonce, q.DeploymentSignature,
		q.Kind, q.Period, q.RulesetVersion, 0, q.CommitmentHash, 0, "", q.PayloadHash, q.AcceptedAt, receipt,
		protocol.Version, q.RegistryScope, 1, protocol.InstallationEntryType, q.DeploymentID, q.CandidateBatchID, q.Kind, q.Period, q.RulesetVersion, 0, q.PayloadHash, protocol.ZeroHash, "entry", q.AcceptedAt}
	r := revenueInput()
	r.PayloadHash = protocol.Digest(protocol.RevenuePayload(r.Kind, r.Period, 1, "", r.RulesetVersion, 500, nil))
	r.DeploymentSignature = ed25519.Sign(priv, protocol.CanonicalRequest("POST", protocol.RevenueBatchPath, protocol.Version, r.RegistryScope, r.Signer, r.RequestTimestamp, r.Nonce, r.IdempotencyKey, r.PayloadHash))
	receipt = ed25519.Sign(priv, protocol.RevenueReceiptMessage(protocol.Version, r.RegistryScope, r.CandidateBatchID, r.DeploymentID, 1, "entry", protocol.ZeroHash, r.PayloadHash, r.Kind, r.Period, 1, "", r.RulesetVersion, 500, 0, r.AcceptedAt, r.CheckpointDate, "kid"))
	revenue := []driver.Value{r.CandidateBatchID, r.DeploymentID, r.IdempotencyKey, r.RequestTimestamp, r.Nonce, r.DeploymentSignature,
		r.Kind, r.Period, 1, "", r.RulesetVersion, 500, 0, r.PayloadHash, r.AcceptedAt, receipt,
		protocol.Version, r.RegistryScope, 1, protocol.RevenueEntryType, r.DeploymentID, r.CandidateBatchID, r.Kind, r.Period, r.RulesetVersion, 0, r.PayloadHash, protocol.ZeroHash, "entry", r.AcceptedAt}
	deployments := map[string]verifiedDeployment{q.DeploymentID: {publicKey: pub}}
	for _, isRevenue := range []bool{false, true} {
		base := install
		if isRevenue {
			base = revenue
		}
		run := func(rows [][]driver.Value, valid bool) error {
			count := readSQL("SELECT COUNT(*) FROM ledger_entries", 1)
			if isRevenue {
				steps := []sqlStep{readSQL("FROM revenue_query_rows"), {match: "FROM revenue_batches b", rows: rows}}
				if valid {
					steps = append(steps, count, readSQL("FROM revenue_query_rows row"))
				}
				_, err := scriptedStore(t, steps...).verifyRevenueBatches(t.Context(), deployments, pub, "kid", r.RegistryScope)
				return err
			}
			steps := []sqlStep{{match: "FROM mau_batches b", rows: rows}, count}
			if valid {
				steps = append(steps, readSQL("FROM mau_batches WHERE kind"))
			}
			_, err := scriptedStore(t, steps...).verifyBatches(t.Context(), deployments, pub, "kid", q.RegistryScope)
			return err
		}
		if err := run([][]driver.Value{base}, true); err != nil {
			t.Fatal(err)
		}
		reject := func(reason string, changes map[int]driver.Value) {
			t.Helper()
			row := slices.Clone(base)
			for i, v := range changes {
				row[i] = v
			}
			if err := run([][]driver.Value{row}, false); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
				t.Fatalf("revenue=%t, changes=%v: %v, want %s", isRevenue, changes, err, reason)
			}
		}
		for col, value := range map[int]driver.Value{0: "bad", 16: "bad", 17: "bad", 19: "bad", 20: "other", 21: "other", 22: "other", 23: "other", 24: "other", 25: 2, 26: "bad", 29: "other"} {
			reject("does not match its ledger entry", map[int]driver.Value{col: value})
		}
		reject("unknown deployment", map[int]driver.Value{1: "unknown"})
		reject("invalid timestamp", map[int]driver.Value{14: "bad", 29: "bad"})
		reject("payload hash verification failed", map[int]driver.Value{13: "other", 26: "other"})
		if isRevenue {
			for _, changes := range []map[int]driver.Value{{6: "bad", 22: "bad"}, {10: "bad", 24: "bad"}, {7: "bad", 23: "bad"}, {8: 0}, {12: protocol.MaximumRevenueCurrencyRows + 1}} {
				reject("invalid protocol metadata", changes)
			}
			reject("currency count", map[int]driver.Value{12: 1})
			second := slices.Clone(base)
			second[8], second[9] = 2, base[0]
			if err := run([][]driver.Value{base, second}, false); err == nil || !strings.Contains(err.Error(), "payload hash verification failed") {
				t.Fatal(err)
			}
			second[8], second[9] = 2, "wrong"
			if err := run([][]driver.Value{base, second}, false); err == nil || !strings.Contains(err.Error(), "does not supersede") {
				t.Fatal(err)
			}
		} else {
			for _, changes := range []map[int]driver.Value{{10: "bad"}, {11: 2}, {12: "other"}, {19: protocol.QualifiedMAUEntryType}} {
				reject("installation commitment", changes)
			}
			reject("unsupported kind", map[int]driver.Value{6: "bad", 22: "bad"})
			for _, changes := range []map[int]driver.Value{{}, {8: protocol.QualifiedMAURuleset, 24: protocol.QualifiedMAURuleset}, {8: protocol.QualifiedMAURuleset, 24: protocol.QualifiedMAURuleset, 11: 1}} {
				changes[6], changes[22] = protocol.QualifiedMAUKind, protocol.QualifiedMAUKind
				reject("invalid QMAU metadata", changes)
			}
		}
	}
}

func TestRecordSQLRejectsUnboundSources(t *testing.T) {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	_, der, err := protocol.EncodePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dep_" + strings.Repeat("a", 31) + "x", "dep_" + strings.Repeat("1", 32)} {
		s := scriptedStore(t, readSQL("FROM deployments", id, der, protocol.PublicKeyFingerprint(der), "wrong", "1", issuedAt, "nonce", "key", []byte("sig"), operatorAt, "hash", []byte("receipt")))
		_, err := s.verifyDeployments(t.Context(), key, "kid", "scope")
		if !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	orphan := readSQL("FROM revenue_query_rows", "orphan", 0, 1, "dep", "2026-07-26", 1, "", "EUR", 2, 100, 0, 100, 100, 5, 1, operatorAt, "entry")
	s := scriptedStore(t, orphan, readSQL("FROM revenue_batches b"), readSQL("SELECT COUNT(*) FROM ledger_entries", 0))
	if _, err := s.verifyRevenueBatches(t.Context(), nil, key, "kid", "scope"); err == nil || !strings.Contains(err.Error(), "unknown batches") {
		t.Fatal(err)
	}
}

func TestRecordSQLResultIdentity(t *testing.T) {
	r := &acceptedRequest{resultID: "a", path: protocol.BatchPath}
	if r.matchesResult("b", protocol.BatchPath) || r.matchesResult("a", protocol.RevenueBatchPath) {
		t.Fatal("mismatched result accepted")
	}
	for _, bad := range []string{"dep_/", "dep_:", "dep_g"} {
		if validHexID(bad, "dep_", 1) {
			t.Fatal(bad)
		}
	}
	for _, amounts := range [][2]int64{{-1, 0}, {0, -1}, {math.MaxInt64, 1}} {
		if _, ok := checkedRevenueAdd(amounts[0], amounts[1]); ok {
			t.Fatal(amounts)
		}
	}
}

func TestRecordSQLRevenueProjection(t *testing.T) {
	s := &Store{}
	record := store.RevenueBatchRecord{CurrencyCount: 1}
	row := persistedRevenueQueryRow{currency: revenueInput().Currencies[0]}
	if _, err := s.verifyRevenueQueryRows(record, []persistedRevenueQueryRow{row}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*persistedRevenueQueryRow){
		func(r *persistedRevenueQueryRow) { r.index++ }, func(r *persistedRevenueQueryRow) { r.ledgerIndex++ },
		func(r *persistedRevenueQueryRow) { r.deploymentID = "other" }, func(r *persistedRevenueQueryRow) { r.period = "other" },
		func(r *persistedRevenueQueryRow) { r.revision++ }, func(r *persistedRevenueQueryRow) { r.supersedesBatchID = "other" },
		func(r *persistedRevenueQueryRow) { r.acceptedAt = issuedAt }, func(r *persistedRevenueQueryRow) { r.sourceEntryHash = protocol.ZeroHash },
		func(r *persistedRevenueQueryRow) { r.currency.CurrencyCode = "" }, func(r *persistedRevenueQueryRow) { r.currency.FractionDigits++ },
	} {
		bad := row
		change(&bad)
		if _, err := s.verifyRevenueQueryRows(record, []persistedRevenueQueryRow{bad}); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(bad, err)
		}
	}
}
