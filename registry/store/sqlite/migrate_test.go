package sqlite

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

type unreadableMigration struct{ fs.FS }

func (unreadableMigration) ReadFile(string) ([]byte, error) { return nil, fs.ErrPermission }

func TestMigrationInputs(t *testing.T) {
	for _, name := range []string{"initial.sql", "_empty.sql", "x_bad.sql", "0_invalid.sql", "-1_invalid.sql"} {
		if _, err := migrationVersion(name); err == nil {
			t.Fatal(name)
		}
	}
	create := writeSQL("CREATE TABLE IF NOT EXISTS schema_migrations")
	lookup := readSQL("SELECT 1 FROM schema_migrations")
	files := fstest.MapFS{"migrations/0001_test.sql": {Data: []byte("CREATE TABLE example")}}
	for _, tc := range []struct {
		name  string
		files fs.FS
		want  error
		steps []sqlStep
	}{
		{"missing directory", fstest.MapFS{}, fs.ErrNotExist, []sqlStep{create}},
		{"bad name", fstest.MapFS{"migrations/invalid.sql": {}}, nil, []sqlStep{create}},
		{"read failure", unreadableMigration{files}, fs.ErrPermission, []sqlStep{create, lookup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := migrate(t.Context(), scriptedStore(t, tc.steps...).db, tc.files)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
}

func TestMigrationTransaction(t *testing.T) {
	files := fstest.MapFS{
		"migrations/subfolder/file.sql": {},
		"migrations/README":             {},
		"migrations/0001_previous.sql":  {Data: []byte("old")},
		"migrations/0002_next.sql":      {Data: []byte("new")},
	}
	const lookup = "SELECT 1 FROM schema_migrations"
	steps := []sqlStep{writeSQL("CREATE TABLE IF NOT EXISTS schema_migrations"), readSQL(lookup, 1), readSQL(lookup), {match: "BEGIN"}, writeSQL("new"), writeSQL("INSERT INTO schema_migrations"), {match: "COMMIT"}}
	if err := migrate(t.Context(), scriptedStore(t, steps...).db, files); err != nil {
		t.Fatal(err)
	}
	for i := range steps {
		failed := append([]sqlStep(nil), steps[:i+1]...)
		failed[i].err = sqlFailure
		if i == 4 || i == 5 {
			failed = append(failed, sqlStep{match: "ROLLBACK"})
		}
		if err := migrate(t.Context(), scriptedStore(t, failed...).db, files); !errors.Is(err, sqlFailure) {
			t.Fatal(i, err)
		}
	}
}
