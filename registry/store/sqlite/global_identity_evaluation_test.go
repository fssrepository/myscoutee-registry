package sqlite

import (
	"database/sql/driver"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestIdentitySQLKeyMetadata(t *testing.T) {
	const lookup = "FROM global_identity_voprf_keys WHERE key_version = ?"
	const count = "COUNT(*) FROM global_identity_voprf_keys"
	key := store.GlobalIdentityVOPRFKey{KeyVersion: 3, Suite: "suite", PublicKey: []byte("public"), ActivatedAt: issuedAt}
	row := func(k store.GlobalIdentityVOPRFKey) sqlStep {
		return readSQL(lookup, k.KeyVersion, k.Suite, k.PublicKey, k.ActivatedAt)
	}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	keys := []store.GlobalIdentityVOPRFKey{key}
	syncKeys := func(t *testing.T, s *Store) error { return s.EnsureGlobalIdentityVOPRFKeys(t.Context(), keys) }
	for name, steps := range map[string][]sqlStep{
		"insert":   {begin, readSQL(lookup), writeSQL("INSERT INTO global_identity_voprf_keys"), readSQL(count, 1), commit},
		"existing": {begin, row(key), readSQL(count, 1), commit},
	} {
		t.Run(name, func(t *testing.T) {
			if err := syncKeys(t, scriptedStore(t, steps...)); err != nil {
				t.Fatal(err)
			}
			checkTransactionFailures(t, steps, syncKeys)
		})
	}
	for _, field := range []string{"suite", "activated", "public", "count"} {
		t.Run(field, func(t *testing.T) {
			changed := key
			switch field {
			case "suite":
				changed.Suite = "another"
			case "activated":
				changed.ActivatedAt = operatorAt
			case "public":
				changed.PublicKey = []byte("unexpected")
			}
			steps := []sqlStep{begin, row(changed)}
			if field == "count" {
				steps = append(steps, readSQL(count, 2))
			}
			if err := syncKeys(t, scriptedStore(t, append(steps, rollback)...)); !errors.Is(err, store.ErrGlobalIdentityKeyMismatch) {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		step sqlStep
		want error
	}{
		{row(key), nil}, {readSQL(lookup), store.ErrNotFound}, {sqlStep{match: lookup, err: sqlFailure}, sqlFailure},
	} {
		got, err := scriptedStore(t, tc.step).GlobalIdentityVOPRFKey(t.Context(), key.KeyVersion)
		if !errors.Is(err, tc.want) || err == nil && !reflect.DeepEqual(got, key) {
			t.Fatal(got, err)
		}
	}
}

func TestIdentitySQLEvaluation(t *testing.T) {
	in := store.GlobalIdentityEvaluationInput{EvaluationID: "evaluation", DeploymentID: "actor", IdempotencyKey: "key", Nonce: "nonce",
		RequestTimestamp: issuedAt, RequestHash: "request", RequestSignature: []byte("signed"), PayloadHash: "payload",
		KeyVersion: 3, Suite: "suite", BlindedElement: []byte("input"), PublicKey: []byte("public"), EvaluatedElement: []byte("value"),
		Proof: []byte("proof"), ResponseHash: "response", EvaluatedAt: operatorAt, ReceiptSignature: []byte("receipt"), RateWindowStart: issuedAt, RateLimit: 2}
	const byKey = "WHERE deployment_id = ? AND idempotency_key = ?"
	const byNonce = "WHERE deployment_id = ? AND request_nonce = ?"
	const recent = "WHERE deployment_id = ? AND evaluated_at >= ?"
	const key = "FROM global_identity_voprf_keys"
	row := readSQL(byKey, "evaluation", "actor", "key", "nonce", issuedAt, "request", []byte("signed"), "payload", int64(3), "suite", []byte("input"), []byte("public"), []byte("value"), []byte("proof"), "response", operatorAt, []byte("receipt"))
	persisted := in
	persisted.RateLimit, persisted.RateWindowStart = 0, ""
	insert := writeSQL("INSERT INTO global_identity_evaluations")
	insert.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != len(row.rows[0]) {
			t.Fatal("missing evaluation columns")
		}
		for i, arg := range args {
			if !reflect.DeepEqual(arg.Value, row.rows[0][i]) {
				t.Errorf("column %d got %v, want %v", i, arg.Value, row.rows[0][i])
			}
		}
	}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	steps := []sqlStep{begin, readSQL(byKey), readSQL(byNonce), readSQL(networkSQL), readSQL(recent, 1), readSQL(key, "suite", []byte("public")), insert, commit}
	for _, tc := range []struct {
		name  string
		steps []sqlStep
		dup   bool
		want  store.GlobalIdentityEvaluationInput
	}{
		{"last allowed", steps, false, in},
		{"replay", []sqlStep{begin, row, commit}, true, persisted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record, dup, err := scriptedStore(t, tc.steps...).AcceptGlobalIdentityEvaluation(t.Context(), in)
			if err != nil || dup != tc.dup || !reflect.DeepEqual(record.GlobalIdentityEvaluationInput, tc.want) {
				t.Fatal(record, dup, err)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
				got, dup, err := s.AcceptGlobalIdentityEvaluation(t.Context(), in)
				if got.EvaluationID != "" || dup {
					t.Fatal("storage failure yielded a receipt")
				}
				return err
			})
		})
	}
	for _, tc := range []struct {
		name   string
		prefix int
		last   sqlStep
		want   error
	}{
		{"payload conflict", 1, row, store.ErrIdempotencyConflict},
		{"nonce conflict", 2, readSQL(byNonce, "other"), store.ErrReplayConflict},
		{"nonce without evaluation", 2, readSQL(byNonce, "request"), store.ErrInconsistentState},
		{"inactive", 3, operatorStateRead("actor", "", "", 1, false), store.ErrDeploymentInactive},
		{"empty window", 3, readSQL(networkSQL), store.ErrInconsistentState},
		{"invalid limit", 3, readSQL(networkSQL), store.ErrInconsistentState},
		{"limit reached", 4, readSQL(recent, 2), store.ErrGlobalIdentityRateLimited},
		{"missing key", 5, readSQL(key), store.ErrNotFound},
		{"wrong suite", 5, readSQL(key, "other", in.PublicKey), store.ErrGlobalIdentityKeyMismatch},
		{"wrong key", 5, readSQL(key, in.Suite, []byte("another")), store.ErrGlobalIdentityKeyMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := in
			switch tc.name {
			case "payload conflict":
				input.PayloadHash = "another"
			case "empty window":
				input.RateWindowStart = ""
			case "invalid limit":
				input.RateLimit = 0
			}
			s := scriptedStore(t, append(slices.Clone(steps[:tc.prefix]), tc.last, rollback)...)
			record, dup, err := s.AcceptGlobalIdentityEvaluation(t.Context(), input)
			if !errors.Is(err, tc.want) || dup || record.EvaluationID != "" {
				t.Fatal(record, dup, err)
			}
		})
	}
	s := scriptedStore(t, row, readSQL(recent, 2), sqlStep{match: recent, err: sqlFailure})
	record, err := s.GlobalIdentityEvaluationByIdempotency(t.Context(), in.DeploymentID, in.IdempotencyKey)
	if err != nil || !reflect.DeepEqual(record.GlobalIdentityEvaluationInput, persisted) {
		t.Fatal(record, err)
	}
	if count, err := s.CountGlobalIdentityEvaluationsSince(t.Context(), in.DeploymentID, in.RateWindowStart); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if count, err := s.CountGlobalIdentityEvaluationsSince(t.Context(), in.DeploymentID, in.RateWindowStart); !errors.Is(err, sqlFailure) || count != 0 {
		t.Fatal(count, err)
	}
}
