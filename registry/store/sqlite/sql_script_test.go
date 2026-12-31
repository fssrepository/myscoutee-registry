package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Script the database/sql boundary, including failures at Begin and Commit.
// No files, schema or SQL engine are needed for these transaction tests.
type sqlStep struct {
	match        string
	rows         [][]driver.Value
	result       driver.Result
	err          error
	iterationErr error
	check        func(*testing.T, []driver.NamedValue)
}

func readSQL(match string, values ...driver.Value) sqlStep {
	step := sqlStep{match: match}
	if len(values) > 0 {
		step.rows = [][]driver.Value{values}
	}
	return step
}

func writeSQL(match string) sqlStep {
	return sqlStep{match: match, result: driver.RowsAffected(1)}
}

type sqlScript struct {
	pingErr, closeErr error
	t                 *testing.T
	steps             []sqlStep
}
type scriptedRows struct {
	rows         [][]driver.Value
	columns      []string
	iterationErr error
}

func (r *scriptedRows) Columns() []string { return r.columns }

func (r *scriptedRows) Close() error { return nil }

func (r *scriptedRows) Next(dst []driver.Value) error {
	if len(r.rows) == 0 {
		if r.iterationErr != nil {
			return r.iterationErr
		}
		return io.EOF
	}
	copy(dst, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func (s *sqlScript) Connect(context.Context) (driver.Conn, error) { return s, nil }

func (s *sqlScript) Driver() driver.Driver { return s }

func (s *sqlScript) Open(string) (driver.Conn, error) { return s, nil }

func (s *sqlScript) Close() error               { return s.closeErr }
func (s *sqlScript) Ping(context.Context) error { return s.pingErr }

func (s *sqlScript) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepared statement")
}

func (s *sqlScript) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	return s.Begin()
}
func (s *sqlScript) Begin() (driver.Tx, error) { return s, s.next("BEGIN", nil).err }

func (s *sqlScript) Rollback() error { return s.next("ROLLBACK", nil).err }

func (s *sqlScript) Commit() error { return s.next("COMMIT", nil).err }

func (s *sqlScript) next(query string, args []driver.NamedValue) sqlStep {
	query = strings.Join(strings.Fields(query), " ")
	if len(s.steps) == 0 || !strings.Contains(query, s.steps[0].match) {
		want := "no more statements"
		if len(s.steps) > 0 {
			want = s.steps[0].match
		}
		err := fmt.Errorf("expected %q, got %q", want, query)
		s.t.Error(err)
		return sqlStep{err: err}
	}
	step := s.steps[0]
	s.steps = s.steps[1:]
	if step.check != nil {
		step.check(s.t, args)
	}
	return step
}

func (s *sqlScript) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	step := s.next(q, args)
	if step.err != nil {
		return nil, step.err
	}
	if step.result != nil {
		return nil, fmt.Errorf("expected write to %s", step.match)
	}
	n := 1
	if len(step.rows) > 0 {
		n = len(step.rows[0])
	}
	return &scriptedRows{rows: step.rows, columns: make([]string, n), iterationErr: step.iterationErr}, nil
}

func (s *sqlScript) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	step := s.next(q, args)
	if step.result == nil && step.err == nil {
		return nil, fmt.Errorf("expected read of %s", step.match)
	}
	return step.result, step.err
}

func scriptedStore(t *testing.T, steps ...sqlStep) *Store {
	t.Helper()
	script := &sqlScript{t: t, steps: steps}
	db := sql.OpenDB(script)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
		if len(script.steps) > 0 {
			t.Errorf("%d missing statements starting at %s", len(script.steps), script.steps[0].match)
		}
	})
	return &Store{db: db}
}

var sqlFailure = errors.New("scripted storage failure")

// A failed statement must abort the transaction immediately. database/sql
// owns the connection after a failed commit, so no second rollback is issued.
func checkTransactionFailures(t *testing.T, steps []sqlStep, call func(*testing.T, *Store) error) {
	t.Helper()
	for i, step := range steps {
		t.Run(fmt.Sprintf("failure_%02d_%s", i, step.match), func(t *testing.T) {
			script := append([]sqlStep(nil), steps[:i+1]...)
			script[i].err = sqlFailure
			if step.match != "BEGIN" && step.match != "COMMIT" {
				script = append(script, sqlStep{match: "ROLLBACK"})
			}
			if err := call(t, scriptedStore(t, script...)); !errors.Is(err, sqlFailure) {
				t.Fatalf("storage error lost: %v", err)
			}
		})
	}
}

func scriptedTx(t *testing.T, steps ...sqlStep) *sql.Tx {
	t.Helper()
	full := append([]sqlStep{{match: "BEGIN"}}, steps...)
	s := scriptedStore(t, append(full, sqlStep{match: "ROLLBACK"})...)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tx.Rollback(); err != nil {
			t.Error(err)
		}
	})
	return tx
}

// withColumn leaves the baseline script intact for the next replay.
func (step sqlStep) withColumn(column int, value driver.Value) sqlStep {
	step.rows = append([][]driver.Value(nil), step.rows...)
	step.rows[0] = append([]driver.Value(nil), step.rows[0]...)
	step.rows[0][column] = value
	return step
}
