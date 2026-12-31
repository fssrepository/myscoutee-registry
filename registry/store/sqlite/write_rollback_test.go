package sqlite

import (
	"slices"
	"strings"
	"testing"
)

// Abort one insert at a time on the fixture connection. Each failure must
// preserve all participating tables and leave the same request retryable.
func checkInsertRollback(t *testing.T, s *Store, write func() (bool, error), tables ...string) {
	t.Helper()
	counts := func() []int {
		t.Helper()
		rows := make([]int, len(tables))
		for i, table := range tables {
			if err := s.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table).Scan(&rows[i]); err != nil {
				t.Fatal(err)
			}
		}
		return rows
	}
	before := counts()
	for _, table := range tables {
		t.Run(table, func(t *testing.T) {
			if _, err := s.db.ExecContext(t.Context(), "CREATE TEMP TRIGGER fail_write BEFORE INSERT ON "+table+" BEGIN SELECT RAISE(ABORT, 'insert interrupted'); END"); err != nil {
				t.Fatal(err)
			}
			duplicate, err := write()
			if _, dropErr := s.db.ExecContext(t.Context(), "DROP TRIGGER fail_write"); dropErr != nil {
				t.Fatal(dropErr)
			}
			if duplicate || err == nil || !strings.Contains(err.Error(), "insert interrupted") {
				t.Fatalf("expected insert failure, got %v, duplicate=%t", err, duplicate)
			}
			if after := counts(); !slices.Equal(before, after) {
				t.Fatalf("partial write in %v: %v -> %v", tables, before, after)
			}
		})
	}
}
