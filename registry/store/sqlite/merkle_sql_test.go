package sqlite

import (
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

const (
	ledgerSizeSQL = "COUNT(*) FROM ledger_entries"
	nodeCountSQL  = "COUNT(*) FROM ledger_merkle_nodes"
	entryHashSQL  = "WHERE ledger_index = ?"
	nodeHashSQL   = "WHERE tree_level = ? AND node_index = ?"
)

func TestMerkleSQLProofReads(t *testing.T) {
	digest := protocol.Digest([]byte("entry"))
	leaf := readSQL(entryHashSQL, digest)
	hashed, err := merkleLeafBytes(digest)
	if err != nil {
		t.Fatal(err)
	}
	parent := merkleNodeBytes(hashed, hashed)
	node := readSQL(nodeHashSQL, parent)
	root := readSQL(nodeHashSQL, merkleNodeBytes(parent, parent))
	begin, size, commit, rollback := sqlStep{match: "BEGIN"}, readSQL(ledgerSizeSQL, 4), sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	for _, tc := range []struct {
		name  string
		index int64
		reads []sqlStep
	}{
		{"left", 1, []sqlStep{leaf, leaf, node, root}},
		{"right", 4, []sqlStep{leaf, leaf, node, root}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := slices.Concat([]sqlStep{begin, size}, tc.reads, []sqlStep{commit})
			proof, err := scriptedStore(t, steps...).MerkleInclusionProof(t.Context(), tc.index, 0)
			if err != nil || proof.LedgerIndex != tc.index || proof.TreeSize != 4 || len(proof.AuditPath) != 2 || proof.RootHash != encodeMerkleHash(merkleNodeBytes(parent, parent)) {
				t.Fatal(proof, err)
			}
			checkTransactionFailures(t, steps, func(t *testing.T, s *Store) error {
				p, err := s.MerkleInclusionProof(t.Context(), tc.index, 0)
				if p.RootHash != "" {
					t.Error("partial proof")
				}
				return err
			})
		})
	}
	for _, tc := range []struct {
		name  string
		old   int64
		steps []sqlStep
		path  int
	}{
		{"one to four", 1, []sqlStep{begin, size, leaf, root, leaf, node, commit}, 2},
		{"three to four", 3, []sqlStep{begin, size, node, leaf, root, leaf, leaf, node, commit}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof, err := scriptedStore(t, tc.steps...).MerkleConsistencyProof(t.Context(), tc.old, 0)
			if err != nil || proof.OldTreeSize != tc.old || proof.NewTreeSize != 4 || len(proof.AuditPath) != tc.path {
				t.Fatal(proof, err)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
				p, err := s.MerkleConsistencyProof(t.Context(), tc.old, 0)
				if p.NewRootHash != "" {
					t.Error("partial proof")
				}
				return err
			})
		})
	}
	for _, tc := range []struct {
		step sqlStep
		want error
	}{{readSQL(entryHashSQL), store.ErrNotFound}, {readSQL(entryHashSQL, "bad"), store.ErrInconsistentState}} {
		if _, err := scriptedStore(t, begin, size, tc.step, rollback).MerkleInclusionProof(t.Context(), 1, 4); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	for _, bounds := range [][2]int64{{0, 1}, {1, -1}, {1, 5}, {2, 1}} {
		if _, err := scriptedStore(t, begin, size, rollback).MerkleInclusionProof(t.Context(), bounds[0], bounds[1]); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(bounds, err)
		}
	}
	for _, bounds := range [][2]int64{{-1, 1}, {2, 1}, {1, 5}} {
		if _, err := scriptedStore(t, begin, size, rollback).MerkleConsistencyProof(t.Context(), bounds[0], bounds[1]); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(bounds, err)
		}
	}
	if got, err := merkleSubtreeRootTx(t.Context(), scriptedTx(t, leaf, leaf), 1, 2); err != nil || !equalHash(got, parent) {
		t.Fatal(got, err)
	}
	tx := scriptedTx(t)
	if _, err := merkleSubtreeRootTx(t.Context(), tx, 0, 0); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	if err := appendMerkleEntryTx(t.Context(), tx, 0, digest); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
	if err := appendMerkleEntryTx(t.Context(), tx, 1, "bad"); !errors.Is(err, store.ErrInconsistentState) {
		t.Fatal(err)
	}
}

func TestMerkleSQLReconciliation(t *testing.T) {
	const scan = "SELECT ledger_index, entry_hash"
	const nodes = "SELECT tree_level, node_index, node_hash"
	const bounds = "MAX(node_index)"
	a, b := protocol.Digest([]byte("a")), protocol.Digest([]byte("b"))
	left, err := merkleLeafBytes(a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := merkleLeafBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	root := merkleNodeBytes(left, right)
	size := readSQL(ledgerSizeSQL, 2)
	entries := sqlStep{match: scan, rows: [][]driver.Value{{1, a}, {2, b}}}
	reads := []sqlStep{size, readSQL(nodeCountSQL, 0), entries}
	migration := []sqlStep{{match: "BEGIN"}, readSQL(nodeHashSQL), writeSQL("INSERT INTO ledger_merkle_nodes"), {match: "COMMIT"}}
	migration[2].check = func(t *testing.T, args []driver.NamedValue) {
		if args[0].Value != int64(1) || args[1].Value != int64(0) || !equalHash(args[2].Value.([]byte), root) {
			t.Error("unexpected migrated root")
		}
	}
	if err := reconcileMerkleTree(t.Context(), scriptedStore(t, slices.Concat(reads, migration)...).db); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []sqlStep{entries.withColumn(0, 2), entries.withColumn(1, "bad")} {
		if err := reconcileMerkleTree(t.Context(), scriptedStore(t, size, reads[1], bad).db); !errors.Is(err, store.ErrInconsistentState) {
			t.Fatal(err)
		}
	}
	if err := scriptedStore(t, size, reads[1]).VerifyMerkleTree(t.Context()); err == nil || !strings.Contains(err.Error(), "internal-node count") {
		t.Fatal(err)
	}
	for i := range migration {
		steps := slices.Concat(reads, migration[:i+1])
		steps[len(steps)-1].err = sqlFailure
		if i > 0 && i < len(migration)-1 {
			steps = append(steps, sqlStep{match: "ROLLBACK"})
		}
		if err := reconcileMerkleTree(t.Context(), scriptedStore(t, steps...).db); !errors.Is(err, sqlFailure) {
			t.Fatal(i, err)
		}
	}
	verify := []sqlStep{size, readSQL(nodeCountSQL, 1), readSQL(bounds, 1, 0), readSQL(nodes, 1, 0, root), readSQL(entryHashSQL, a), readSQL(entryHashSQL, b)}
	if err := scriptedStore(t, verify...).VerifyMerkleTree(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		steps  []sqlStep
		verify bool
	}{{"migration", reads, false}, {"audit", verify, true}} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(steps []sqlStep) error {
				s := scriptedStore(t, steps...)
				if tc.verify {
					return s.VerifyMerkleTree(t.Context())
				}
				return reconcileMerkleTree(t.Context(), s.db)
			}
			for i := range tc.steps {
				partial := slices.Clone(tc.steps[:i+1])
				partial[i].err = sqlFailure
				if err := run(partial); !errors.Is(err, sqlFailure) {
					t.Fatal(i, err)
				}
			}
			i := len(tc.steps) - 1
			if tc.verify {
				i = 3
			}
			partial := slices.Clone(tc.steps[:i+1])
			partial[i].iterationErr = sqlFailure
			if err := run(partial); !errors.Is(err, sqlFailure) {
				t.Fatal(err)
			}
			partial[i] = readSQL(partial[i].match, "bad")
			if err := run(partial); err == nil || !strings.Contains(err.Error(), "scan") {
				t.Fatal(err)
			}
		})
	}
	for _, step := range []sqlStep{readSQL(bounds, 0, 0), readSQL(bounds, 1, nil), readSQL(bounds, 1, 1)} {
		if err := scriptedStore(t, size, verify[1], step).VerifyMerkleTree(t.Context()); err == nil || !strings.Contains(err.Error(), "discontinuous") {
			t.Fatal(err)
		}
	}
}
