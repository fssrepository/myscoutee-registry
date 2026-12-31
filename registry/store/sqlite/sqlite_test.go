package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestExistingRegistryPreflightDoesNotInitialize(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	reject := func(path string) {
		t.Helper()
		if db, err := OpenExisting(path); err == nil {
			db.Close()
			t.Fatalf("opened %s", path)
		}
	}
	reject(dir)
	reject(missing)
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "registry.db")
	link := filepath.Join(dir, "link.db")
	if err := os.WriteFile(path, []byte("not a database"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	reject(link)
	if _, err := InspectExistingRegistryIdentity(missing); err == nil {
		t.Fatal("missing database")
	}
	if _, err := OpenMatching(missing, store.RegistryIdentity{}); err == nil {
		t.Fatal("opened missing database")
	}
	reject(filepath.Join(path, "child"))
	files := localDatabase()
	files.resolve = func(string) (string, error) { return "", sqlFailure }
	if _, err := files.open(path, true, nil); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	if _, err := files.inspectPath(path); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	files = localDatabase()
	files.connect = func(string, string) (*sql.DB, error) { return nil, sqlFailure }
	for _, create := range []bool{false, true} {
		if _, err := files.open(path, create, nil); !errors.Is(err, sqlFailure) {
			t.Fatal(err)
		}
	}
	table := readSQL("FROM sqlite_master", 1)
	identity := readSQL("FROM registry_identity", "1", "test", "key", []byte("der"), issuedAt)
	count := readSQL("COUNT(*) FROM registry_identity", 1)
	for _, steps := range [][]sqlStep{
		{{match: "sqlite_master", err: sqlFailure}},
		{readSQL("sqlite_master", 0)},
		{table, readSQL("FROM registry_identity")},
		{table, identity, readSQL("COUNT(*)", 2)},
		{table, identity, {match: "COUNT(*)", err: sqlFailure}},
	} {
		files.connect = func(_ string, dsn string) (*sql.DB, error) {
			if u, err := url.Parse(dsn); err != nil || u.Query().Get("mode") != "ro" {
				t.Fatal(dsn)
			}
			return scriptedStore(t, steps...).db, nil
		}
		if _, err := files.open(path, false, nil); err == nil {
			t.Fatal(steps)
		}
	}
	preflight := []sqlStep{table, identity, count}
	files.connect = func(string, string) (*sql.DB, error) {
		return sql.OpenDB(&sqlScript{t: t, steps: preflight, closeErr: sqlFailure}), nil
	}
	if _, err := files.open(path, false, nil); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	files.migrations = fstest.MapFS{"migrations/README": {}}
	files.connect = func(_ string, dsn string) (*sql.DB, error) {
		u, err := url.Parse(dsn)
		if err != nil || u.Path != path {
			t.Fatal(dsn, err)
		}
		switch u.Query().Get("mode") {
		case "ro":
			return scriptedStore(t, preflight...).db, nil
		case "rw":
			return scriptedStore(t, openDatabaseSteps()...).db, nil
		default:
			t.Fatalf("unsafe mode %s", dsn)
			return nil, sqlFailure
		}
	}
	if _, err := files.open(path, false, &store.RegistryIdentity{}); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	expected := store.RegistryIdentity{ProtocolVersion: "1", RegistryScope: "test", RegistryKeyID: "key", PublicKeyDER: []byte("der")}
	for _, id := range []*store.RegistryIdentity{nil, &expected} {
		db, err := files.open(path, false, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func openDatabaseSteps() []sqlStep {
	return []sqlStep{writeSQL("CREATE TABLE IF NOT EXISTS schema_migrations"), readSQL("FROM ledger_entries", 0), readSQL("FROM ledger_merkle_nodes", 0), readSQL("PRAGMA journal_mode", "WAL"), readSQL("PRAGMA foreign_keys", 1)}
}

func TestOpenDatabaseFailureClosesConnection(t *testing.T) {
	files := localDatabase()
	files.migrations = fstest.MapFS{"migrations/README": {}}
	path := filepath.Join(t.TempDir(), "registry.db")
	files.connect = func(string, string) (*sql.DB, error) { return sql.OpenDB(&sqlScript{t: t, pingErr: sqlFailure}), nil }
	if _, err := files.open(path, true, nil); !errors.Is(err, sqlFailure) {
		t.Fatal(err)
	}
	for i := range openDatabaseSteps() {
		steps := openDatabaseSteps()[:i+1]
		steps[i].err = sqlFailure
		db := scriptedStore(t, steps...).db
		files.connect = func(string, string) (*sql.DB, error) { return db, nil }
		if _, err := files.open(path, true, nil); !errors.Is(err, sqlFailure) || db.Ping() == nil {
			t.Fatal(i, err)
		}
	}
	for _, steps := range [][]sqlStep{
		{readSQL("PRAGMA journal_mode", "delete")},
		{readSQL("PRAGMA journal_mode", "wal"), readSQL("PRAGMA foreign_keys", 0)},
	} {
		if err := verifyPragmas(t.Context(), scriptedStore(t, steps...).db); err == nil {
			t.Fatal(steps)
		}
	}
}

func TestRegistryIdentityBoundary(t *testing.T) {
	s := newLedgerIntegrityStore(t)
	ctx := t.Context()
	identity, err := s.RegistryIdentity(ctx)
	if err != nil || identity == nil {
		t.Fatal(identity, err)
	}
	if err := s.EnsureRegistryIdentity(ctx, *identity); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*store.RegistryIdentity){
		"version": func(v *store.RegistryIdentity) { v.ProtocolVersion = "2" },
		"scope":   func(v *store.RegistryIdentity) { v.RegistryScope = "other" },
		"key id":  func(v *store.RegistryIdentity) { v.RegistryKeyID = "other" },
		"key":     func(v *store.RegistryIdentity) { v.PublicKeyDER = []byte("other") },
	} {
		t.Run(name, func(t *testing.T) {
			other := *identity
			change(&other)
			if err := s.EnsureRegistryIdentity(ctx, other); !errors.Is(err, store.ErrRegistryKeyMismatch) {
				t.Fatal(err)
			}
			if err := s.EnsureRegistryIdentity(ctx, *identity); err != nil {
				t.Fatal("original identity changed", err)
			}
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.EnsureRegistryIdentity(canceled, *identity); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if pristine, err := s.PersistentStateIsPristine(canceled); pristine || !errors.Is(err, context.Canceled) {
		t.Fatal(pristine, err)
	}
	if pristine, err := s.PersistentStateIsPristine(ctx); pristine || err != nil {
		t.Fatal(pristine, err)
	}
}

func TestRegistryIdentityConcurrentInitialization(t *testing.T) {
	id := store.RegistryIdentity{ProtocolVersion: "1", RegistryScope: "test", RegistryKeyID: "key", PublicKeyDER: []byte("der"), CreatedAt: "later"}
	noID := readSQL("FROM registry_identity")
	insert := writeSQL("INSERT INTO registry_identity")
	insert.err = sqlFailure
	for _, tc := range []struct {
		name string
		read sqlStep
		want error
	}{
		{"winner with same key", readSQL("FROM registry_identity", "1", "test", "key", []byte("der"), "earlier"), nil},
		{"other key", readSQL("FROM registry_identity", "1", "test", "other", []byte("der"), "earlier"), sqlFailure},
		{"read failed", sqlStep{match: "FROM registry_identity", err: context.Canceled}, sqlFailure},
		{"still missing", noID, sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := scriptedStore(t, noID, insert, tc.read)
			if err := db.EnsureRegistryIdentity(t.Context(), id); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
}
