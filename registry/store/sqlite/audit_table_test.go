package sqlite

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/fssrepository/myscoutee-registry/registry/store"
	"strings"
	"testing"
)

func (f *registryCaseRegressionFixture) checkAuditRows(t *testing.T, verify func(context.Context, ed25519.PublicKey, string, string) error, table string, changes map[string][]string) {
	t.Helper()
	ctx := t.Context()
	f.store.checkAuditTable(t, table, changes, func() error { return verify(ctx, f.publicKey, f.registryKeyID, registryCaseRegressionScope) })
}

// The store uses a single connection. Present a damaged copy of one table
// to the verifier without editing the immutable records or their triggers.
func (s *Store) checkAuditTable(t *testing.T, table string, changes map[string][]string, audit func() error) {
	t.Helper()
	ctx, db := t.Context(), s.db
	if err := audit(); err != nil {
		t.Fatal(err)
	}
	for reason, values := range changes {
		for _, change := range values {
			t.Run(table+"/"+change, func(t *testing.T) {
				if _, err := db.ExecContext(ctx, "CREATE TEMP TABLE "+table+" AS SELECT * FROM main."+table); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := db.ExecContext(ctx, "DROP TABLE temp."+table); err != nil {
						t.Error(err)
					}
				}()
				statement := "UPDATE temp." + table + " SET " + change
				if where, ok := strings.CutPrefix(change, "DELETE"); ok {
					statement = "DELETE FROM temp." + table + where
				}
				result, err := db.ExecContext(ctx, statement)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); n == 0 || err != nil {
					t.Fatal(n, err)
				}
				if err := audit(); !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), reason) {
					t.Errorf("want %q, got %v", reason, err)
				}
			})
		}
	}
}
