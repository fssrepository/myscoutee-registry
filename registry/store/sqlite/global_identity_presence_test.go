package sqlite

import (
	"database/sql/driver"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestGlobalIdentityCompletedCommitmentsIncludesInflightFinalChunk(
	t *testing.T,
) {
	const staged = "LEFT JOIN global_identity_presence_chunk_items"
	valid := sqlStep{match: staged, rows: [][]driver.Value{{0, 2, 0, 7, "sha256:a"}, {0, 2, 1, 7, "sha256:b"}}}
	valid.check = func(t *testing.T, args []driver.NamedValue) {
		if len(args) != 1 || args[0].Value != "gipsub_test" {
			t.Fatal(args)
		}
	}
	transaction := scriptedTx(t, valid)
	input := store.GlobalIdentityPresenceInput{
		SubmissionID: "gipsub_test",
		KeyVersion:   7,
		ChunkIndex:   1,
		ChunkCount:   2,
		Commitments:  []string{"sha256:c"},
	}
	got, err := globalIdentityCompletedCommitments(t.Context(), transaction, input)
	if err != nil {
		t.Fatalf("assemble completed commitments: %v", err)
	}
	want := []string{"sha256:a", "sha256:b", "sha256:c"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("completed commitments = %#v, want %#v", got, want)
	}

	for _, tc := range []struct {
		name string
		step sqlStep
		want error
	}{
		{"missing chunk", readSQL(staged), store.ErrGlobalIdentityPresenceConflict},
		{"negative index", readSQL(staged, -1, 1, 0, 7, "a"), store.ErrInconsistentState},
		{"index past end", readSQL(staged, 2, 1, 0, 7, "a"), store.ErrInconsistentState},
		{"duplicate final chunk", readSQL(staged, 1, 1, 0, 7, "a"), store.ErrInconsistentState},
		{"empty staged chunk", readSQL(staged, 0, 0, nil, nil, nil), store.ErrInconsistentState},
		{"missing all items", readSQL(staged, 0, 2, nil, nil, nil), store.ErrInconsistentState},
		{"short chunk", readSQL(staged, 0, 2, 0, 7, "a"), store.ErrGlobalIdentityPresenceConflict},
		{"noncontiguous", readSQL(staged, 0, 1, 1, 7, "b"), store.ErrInconsistentState},
		{"wrong version", readSQL(staged, 0, 1, 0, 6, "a"), store.ErrInconsistentState},
		{"extra item", readSQL(staged, 0, 0, 0, 7, "a"), store.ErrInconsistentState},
		{"missing version", readSQL(staged, 0, 1, 0, nil, "a"), store.ErrInconsistentState},
		{"missing commitment", readSQL(staged, 0, 1, 0, 7, nil), store.ErrInconsistentState},
		{"interrupted read", sqlStep{match: staged, rows: valid.rows, iterationErr: sqlFailure}, sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := globalIdentityCompletedCommitments(t.Context(), scriptedTx(t, tc.step), input)
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatal(got, err)
			}
		})
	}
	if _, err := globalIdentityCompletedCommitments(t.Context(), scriptedTx(t, readSQL(staged, "invalid", 1, 0, 7, "a")), input); err == nil ||
		!strings.Contains(err.Error(), "scan staged") {
		t.Fatal(err)
	}
}

const (
	presenceSubmission = "FROM global_identity_presence_submissions"
	presenceBatch      = "FROM global_identity_presence_batches"
	presenceChunks     = "FROM global_identity_presence_chunks"
)

func presenceManifest(in store.GlobalIdentityPresenceInput) sqlStep {
	return readSQL(presenceSubmission, in.SubmissionID, in.DeploymentID, in.RegistryScope, in.Period,
		in.Revision, in.SupersedesBatchID, in.ReportedQMAUCount, in.KeyVersion, in.Suite, in.ChunkCount,
		in.TotalCommitmentCount, in.CommitmentSetHash)
}

func TestStagedPresenceRequiresConsistentManifest(t *testing.T) {
	ctx := t.Context()
	input := store.GlobalIdentityPresenceInput{
		SubmissionID: "gipsub_" + strings.Repeat("a", 32), DeploymentID: "dep_presence_capacity", RegistryScope: "test:presence-capacity",
		Period: "2026-07", Revision: 2, ReportedQMAUCount: 3, ChunkCount: 2, TotalCommitmentCount: 2,
		KeyVersion: 1, Suite: protocol.GlobalIdentityVOPRFSuite, CommitmentSetHash: protocol.ZeroHash, AcceptedAt: "2026-07-29T00:00:00Z",
	}
	manifest := presenceManifest(input)
	insert := writeSQL("INSERT INTO global_identity_presence_submissions")
	insert.check = func(t *testing.T, args []driver.NamedValue) {
		want := append(slices.Clone(manifest.rows[0]), input.AcceptedAt)
		if len(args) != len(want) {
			t.Fatal(args)
		}
		for i, arg := range args {
			if arg.Value != want[i] {
				t.Errorf("column %d got %v want %v", i, arg.Value, want[i])
			}
		}
	}
	tx := scriptedTx(t, readSQL(presenceBatch), readSQL(presenceSubmission), readSQL(presenceSubmission), insert, manifest)
	if err := verifyPresenceRevision(ctx, tx, input); err != nil {
		t.Fatal(err)
	}
	if found, err := ensureGlobalIdentityPresenceSubmission(ctx, tx, input); err != nil || found {
		t.Fatal(found, err)
	}
	if err := insertGlobalIdentityPresenceSubmission(ctx, tx, input); err != nil {
		t.Fatal(err)
	}
	if found, err := ensureGlobalIdentityPresenceSubmission(ctx, tx, input); err != nil || !found {
		t.Fatal(found, err)
	}
	for name, change := range map[string]func(*store.GlobalIdentityPresenceInput){
		"SubmissionID":         func(r *store.GlobalIdentityPresenceInput) { r.SubmissionID += "x" },
		"DeploymentID":         func(r *store.GlobalIdentityPresenceInput) { r.DeploymentID += "x" },
		"RegistryScope":        func(r *store.GlobalIdentityPresenceInput) { r.RegistryScope += "x" },
		"Period":               func(r *store.GlobalIdentityPresenceInput) { r.Period += "x" },
		"SupersedesBatchID":    func(r *store.GlobalIdentityPresenceInput) { r.SupersedesBatchID += "x" },
		"Suite":                func(r *store.GlobalIdentityPresenceInput) { r.Suite += "x" },
		"CommitmentSetHash":    func(r *store.GlobalIdentityPresenceInput) { r.CommitmentSetHash += "x" },
		"Revision":             func(r *store.GlobalIdentityPresenceInput) { r.Revision++ },
		"ReportedQMAUCount":    func(r *store.GlobalIdentityPresenceInput) { r.ReportedQMAUCount++ },
		"KeyVersion":           func(r *store.GlobalIdentityPresenceInput) { r.KeyVersion++ },
		"ChunkCount":           func(r *store.GlobalIdentityPresenceInput) { r.ChunkCount++ },
		"TotalCommitmentCount": func(r *store.GlobalIdentityPresenceInput) { r.TotalCommitmentCount++ },
	} {
		other := input
		change(&other)
		steps := []sqlStep{manifest}
		if other.SubmissionID != input.SubmissionID {
			steps = []sqlStep{readSQL(presenceSubmission), readSQL(presenceSubmission, input.SubmissionID)}
		}
		tx := scriptedTx(t, steps...)
		if found, err := ensureGlobalIdentityPresenceSubmission(ctx, tx, other); found || !errors.Is(err, store.ErrGlobalIdentityPresenceConflict) {
			t.Errorf("%s: %v, found=%v", name, err, found)
		}
	}
}

func TestPresenceAuditRejectsInvalidManifest(t *testing.T) {
	s := scriptedStore(t, readSQL(identityKey))
	valid := globalIdentityPresenceSubmissionAudit{submissionID: "gipsub_" + strings.Repeat("a", 32), deploymentID: registryCaseRegressionDeployment,
		registryScope: registryCaseRegressionScope, period: "2026-06", revision: 2, reportedQMAUCount: 2, keyVersion: 1, suite: protocol.GlobalIdentityVOPRFSuite,
		chunkCount: 1, totalCommitmentCount: 2, commitmentSetHash: protocol.ZeroHash, createdAt: "2026-07-29T00:00:00Z"}
	check := func(t *testing.T, submission globalIdentityPresenceSubmissionAudit, want string) {
		t.Helper()
		err := s.verifyGlobalIdentityPresenceSubmission(t.Context(), submission, nil, "kid", registryCaseRegressionScope, nil)
		if !errors.Is(err, store.ErrInconsistentState) || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	check(t, valid, "VOPRF key")
	for name, change := range map[string]func(*globalIdentityPresenceSubmissionAudit){
		"submissionID":         func(r *globalIdentityPresenceSubmissionAudit) { r.submissionID = "bad" },
		"deploymentID":         func(r *globalIdentityPresenceSubmissionAudit) { r.deploymentID = "bad" },
		"registryScope":        func(r *globalIdentityPresenceSubmissionAudit) { r.registryScope = "bad" },
		"period":               func(r *globalIdentityPresenceSubmissionAudit) { r.period = "bad" },
		"supersedesBatchID":    func(r *globalIdentityPresenceSubmissionAudit) { r.supersedesBatchID = "bad" },
		"suite":                func(r *globalIdentityPresenceSubmissionAudit) { r.suite = "bad" },
		"commitmentSetHash":    func(r *globalIdentityPresenceSubmissionAudit) { r.commitmentSetHash = "bad" },
		"createdAt":            func(r *globalIdentityPresenceSubmissionAudit) { r.createdAt = "bad" },
		"revision":             func(r *globalIdentityPresenceSubmissionAudit) { r.revision = 0 },
		"chunkCount":           func(r *globalIdentityPresenceSubmissionAudit) { r.chunkCount = 0 },
		"keyVersion":           func(r *globalIdentityPresenceSubmissionAudit) { r.keyVersion = 0 },
		"reportedQMAUCount":    func(r *globalIdentityPresenceSubmissionAudit) { r.reportedQMAUCount = -1 },
		"totalCommitmentCount": func(r *globalIdentityPresenceSubmissionAudit) { r.totalCommitmentCount = -1 },

		"wrong month":            func(r *globalIdentityPresenceSubmissionAudit) { r.period = "2026-13" },
		"too many chunks":        func(r *globalIdentityPresenceSubmissionAudit) { r.chunkCount = 4097 },
		"exceeds reported count": func(r *globalIdentityPresenceSubmissionAudit) { r.totalCommitmentCount = 3 },
		"exceeds capacity": func(r *globalIdentityPresenceSubmissionAudit) {
			r.totalCommitmentCount = 4097
			r.reportedQMAUCount = 4097
		},
		"empty trailing chunk": func(r *globalIdentityPresenceSubmissionAudit) { r.chunkCount = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			other := valid
			change(&other)
			check(t, other, "invalid manifest fields")
		})
	}
}

func TestIdentitySQLPresence(t *testing.T) {
	const (
		source   = "FROM mau_batches"
		link     = "FROM global_identity_link_history h"
		staged   = "LEFT JOIN global_identity_presence_chunk_items"
		count    = "COUNT(*) + 1"
		position = "WHERE submission_id = ? AND chunk_index = ?"
	)
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	setHash := func(values ...string) string {
		return protocol.Digest(protocol.GlobalIdentityPresenceCommitmentSetMessage(values))
	}
	first := store.GlobalIdentityPresenceInput{
		DeploymentID: "actor", RegistryScope: "scope", Period: "2026-07", Revision: 1, ReportedQMAUCount: 3,
		SubmissionID: "submission", CandidateBatchID: "batch", CandidateEventID: "next", ChunkCount: 2,
		TotalCommitmentCount: 2, CommitmentSetHash: setHash("a", "b"), Commitments: []string{"a"},
		KeyVersion: 2, RequiredActiveKeyVersion: 2, Suite: "suite", AcceptedAt: operatorAt, RegistryKeyID: "kid",
		IdempotencyKey: "key", Nonce: "nonce", RequestHash: "request", PayloadHash: "payload",
	}
	last := first
	last.ChunkIndex = 1
	last.IdempotencyKey = "final"
	last.Nonce = "next"
	last.Commitments = []string{"b"}
	last.RequiredActiveKeyVersion = 3 // An accepted manifest pins the key for all remaining chunks.
	prefix := []sqlStep{begin, readSQL(presenceChunks), readSQL(identityRequest, false, nil), readSQL(networkSQL),
		readSQL(identityKey, "suite", []byte("public")), readSQL(source, 3), readSQL(presenceBatch)}
	active := readSQL(link, 1)
	available := []sqlStep{readSQL(position), active, readSQL(identityLookup, issuedAt),
		identityEventRow(identityHead, protocol.GlobalIdentityActionLink, "link", issuedAt)}
	initial := slices.Concat(prefix, []sqlStep{readSQL(presenceSubmission), readSQL(presenceSubmission)}, available, []sqlStep{readSQL(count, 1)})
	completing := slices.Concat(prefix, []sqlStep{presenceManifest(first)}, available, []sqlStep{readSQL(count, 2), readSQL(staged, 0, 1, 0, 2, "a"), active, active,
		readSQL(snapshotTotals, "other", 2, 1, 1), readSQL(snapshotIdentities, "shared"),
		readSQL(identityAlias, "shared"), readSQL(identityAlias, "second"), readSQL(snapshotRevision, 2)})
	chunk := []sqlStep{writeSQL("INSERT INTO global_identity_presence_chunks"), writeSQL("INSERT INTO global_identity_presence_chunk_items")}
	start := slices.Concat(initial, []sqlStep{writeSQL("INSERT INTO global_identity_presence_submissions")}, chunk, []sqlStep{commit})
	finish := slices.Concat(completing, chunk, []sqlStep{
		writeSQL("INSERT INTO global_identity_events"),
		writeSQL("INSERT INTO global_identity_presence_batches"),
		writeSQL("INSERT INTO global_identity_presence_items"), writeSQL("INSERT INTO global_identity_presence_items"), writeSQL("INSERT INTO global_identity_dedup_snapshots"),
		writeSQL("INSERT INTO global_identity_presence_completions"), commit})
	sign := func(view protocol.GlobalIdentityPresenceBatchResponse) ([]byte, error) { return []byte("receipt"), nil }
	for _, tc := range []struct {
		name     string
		input    store.GlobalIdentityPresenceInput
		steps    []sqlStep
		complete bool
	}{
		{"stage", first, start, false}, {"complete after rotation", last, finish, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, dup, err := scriptedStore(t, tc.steps...).AcceptGlobalIdentityPresenceBatch(t.Context(), tc.input, signIdentityEvent, sign)
			if err != nil || dup || r.Complete != tc.complete || r.ReceivedChunkCount != tc.input.ChunkIndex+1 ||
				string(r.ReceiptSignature) != "receipt" || r.ReceiptHash == "" {
				t.Fatal(r, dup, err)
			}
			if tc.complete {
				if r.BatchID != "batch" || r.LinkedObservationCount != 2 || r.UnlinkedQMAUCount != 1 ||
					r.Snapshot.ReportedQMAUCount != 5 || r.Snapshot.DeduplicatedNetworkQMAU != 4 ||
					r.Snapshot.DuplicateReduction != 1 || r.Snapshot.CoveredDeploymentCount != 2 || r.Event.EventIndex != 2 ||
					r.Event.SubjectID != "batch" || r.Event.EventHash != r.Snapshot.ThroughEventHash {
					t.Fatal(r)
				}
			} else if r.BatchID != "" || r.Event.EventID != "" || r.Snapshot.Revision != 0 {
				t.Fatal("staging published a batch", r)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
				got, duplicate, err := s.AcceptGlobalIdentityPresenceBatch(t.Context(), tc.input, signIdentityEvent, sign)
				if got.SubmissionID != "" || duplicate {
					t.Fatal("receipt issued on failed transaction")
				}
				return err
			})
		})
	}
	before := func(steps []sqlStep, match string) []sqlStep {
		i := slices.IndexFunc(steps, func(s sqlStep) bool { return s.match == match })
		if i < 0 {
			t.Fatal("missing SQL step", match)
		}
		return slices.Clone(steps[:i])
	}
	refuse := func(t *testing.T, input store.GlobalIdentityPresenceInput, steps []sqlStep, want error, eventSigner store.GlobalIdentityEventSigner) {
		t.Helper()
		reject := func(protocol.GlobalIdentityPresenceBatchResponse) ([]byte, error) { return nil, sqlFailure }
		r, dup, err := scriptedStore(t, append(slices.Clone(steps), rollback)...).AcceptGlobalIdentityPresenceBatch(t.Context(), input, eventSigner, reject)
		if !errors.Is(err, want) || dup || r.SubmissionID != "" {
			t.Fatal(r, dup, err)
		}
	}
	conflict := store.ErrGlobalIdentityPresenceConflict
	for _, tc := range []struct {
		name string
		step sqlStep
		want error
	}{
		{"used key", readSQL(identityRequest, true, nil), store.ErrIdempotencyConflict},
		{"inactive", operatorStateRead("actor", "", "", 1, false), store.ErrDeploymentInactive},
		{"unknown key", readSQL(identityKey), store.ErrNotFound},
		{"missing source", readSQL(source), store.ErrNotFound},
		{"incorrect count", readSQL(source, 4), conflict},
		{"revision taken", readSQL(presenceBatch, "old", 1), conflict},
		{"duplicate index", readSQL(position, 1), conflict},
		{"inactive link", readSQL(link, 0), store.ErrGlobalIdentityLinkConflict},
		{"predates registry", readSQL(identityLookup, expiresAt), store.ErrAcceptedAtBeforeIdentity},
		{"predates head", identityEventRow(identityHead, protocol.GlobalIdentityActionLink, "link", expiresAt), store.ErrAcceptedAtBeforeHead},
		{"too many", readSQL(count, 3), conflict},
		{"out of order", readSQL(count, 2), conflict},
	} {
		t.Run(tc.name, func(t *testing.T) { refuse(t, first, append(before(initial, tc.step.match), tc.step), tc.want, nil) })
	}
	for _, v := range []int64{0, 3} {
		input := first
		input.RequiredActiveKeyVersion = v
		refuse(t, input, before(initial, position), store.ErrGlobalIdentityKeyMismatch, nil)
	}
	refuse(t, first, initial, sqlFailure, nil)
	refuse(t, last, completing, sqlFailure, func(store.GlobalIdentityEvent) ([]byte, error) { return nil, sqlFailure })
	refuse(t, last, completing, sqlFailure, signIdentityEvent)
	refuse(t, last, append(before(completing, staged), readSQL(staged)), conflict, nil)
	refuse(t, last, append(before(completing, staged), readSQL(staged, 0, 1, 0, 2, "a"), readSQL(link,
		0)), store.ErrGlobalIdentityLinkConflict, nil)
	for _, tc := range []struct {
		name, hash string
		total      int64
		previous   string
	}{
		{"incorrect total", setHash("a", "b"), 3, "a"}, {"changed set", setHash("a", "c"), 2, "a"}, {"unsorted across chunks", setHash("c", "b"), 2, "c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := last
			input.TotalCommitmentCount = tc.total
			input.CommitmentSetHash = tc.hash
			steps := append(before(completing, staged), readSQL(staged, 0, 1, 0, 2, tc.previous))
			steps[len(prefix)] = presenceManifest(input)
			if tc.previous == "c" {
				steps = append(steps, active)
			}
			refuse(t, input, steps, conflict, nil)
		})
	}
}

func TestIdentitySQLPresenceReplay(t *testing.T) {
	input := store.GlobalIdentityPresenceInput{DeploymentID: "actor", IdempotencyKey: "key", PayloadHash: "payload"}
	begin, commit, rollback := sqlStep{match: "BEGIN"}, sqlStep{match: "COMMIT"}, sqlStep{match: "ROLLBACK"}
	chunk := func(complete int, batch string, index driver.Value) sqlStep {
		return readSQL(presenceChunks, "submission", "actor", "scope", "2026-07", 1, "", 3, 2, 2, "set",
			complete, complete+1, complete, batch, "request", "payload", operatorAt, "kid", "digest",
			[]byte("receipt"), index)
	}
	completed := chunk(1, "batch", 1)
	batch := func(id, actor, period string, revision int) sqlStep {
		return readSQL(presenceBatch, id, actor, period, revision, "", 3, 2, 1, "aggregate", operatorAt)
	}
	original := batch("batch", "actor", "2026-07", 1)
	event := identityEventRow(identityEvents, protocol.GlobalIdentityActionPresence, "batch", operatorAt)
	snapshot := readSQL(snapshotRevision, "2026-07", 1, 3, 2, 1, 1, 2, 1, 1, "aggregate", 1, "hash", operatorAt)
	for _, tc := range []struct {
		name     string
		steps    []sqlStep
		complete bool
	}{
		{"staged", []sqlStep{begin, chunk(0, "", nil), commit}, false},
		{"published", []sqlStep{begin, completed, original, event, snapshot, commit}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, dup, err := scriptedStore(t, tc.steps...).AcceptGlobalIdentityPresenceBatch(t.Context(), input, nil, nil)
			if err != nil || !dup || r.Complete != tc.complete || r.ReceiptHash != "digest" || string(r.ReceiptSignature) != "receipt" {
				t.Fatal(r, dup, err)
			}
			if tc.complete && (r.LinkedObservationCount != 2 || r.UnlinkedQMAUCount != 1 || r.BatchID != "batch" ||
				r.Event.EventHash != "hash" || r.Snapshot.ThroughEventHash != "hash") {
				t.Fatal(r)
			}
			checkTransactionFailures(t, tc.steps, func(t *testing.T, s *Store) error {
				_, _, err := s.AcceptGlobalIdentityPresenceBatch(t.Context(), input, nil, nil)
				return err
			})
		})
	}
	for _, tc := range []struct {
		name  string
		steps []sqlStep
		want  error
	}{
		{"changed payload", []sqlStep{completed, original, event, snapshot}, store.ErrIdempotencyConflict},
		{"staged with batch", []sqlStep{chunk(0, "batch", nil)}, store.ErrInconsistentState},
		{"staged with event", []sqlStep{chunk(0, "", 1)}, store.ErrInconsistentState},
		{"completed without batch ID", []sqlStep{chunk(1, "", 1)}, store.ErrInconsistentState},
		{"completed without event index", []sqlStep{chunk(1, "batch", nil)}, store.ErrInconsistentState},
		{"missing batch", []sqlStep{completed, readSQL(presenceBatch)}, store.ErrInconsistentState},
		{"missing event", []sqlStep{completed, original, readSQL(identityEvents)}, store.ErrInconsistentState},
		{"missing snapshot", []sqlStep{completed, original, event, readSQL(snapshotRevision)}, store.ErrInconsistentState},
		{"foreign batch", []sqlStep{completed, batch("other", "actor", "2026-07", 1), event, snapshot}, store.ErrInconsistentState},
		{"foreign deployment", []sqlStep{completed, batch("batch", "other", "2026-07", 1), event, snapshot}, store.ErrInconsistentState},
		{"wrong month", []sqlStep{completed, batch("batch", "actor", "2026-08", 1), event, snapshot}, store.ErrInconsistentState},
		{"wrong revision", []sqlStep{completed, batch("batch", "actor", "2026-07", 2), event, snapshot}, store.ErrInconsistentState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := input
			if tc.name == "changed payload" {
				in.PayloadHash = "other"
			}
			steps := slices.Concat([]sqlStep{begin}, tc.steps, []sqlStep{rollback})
			r, dup, err := scriptedStore(t, steps...).AcceptGlobalIdentityPresenceBatch(t.Context(), in, nil, nil)
			if !errors.Is(err, tc.want) || dup || r.SubmissionID != "" {
				t.Fatal(r, dup, err)
			}
		})
	}
}

func TestIdentitySQLSnapshotReadFailure(t *testing.T) {
	total := readSQL(snapshotTotals, "actor", 1, 1, 0)
	for _, tc := range []struct {
		name     string
		steps    []sqlStep
		want     error
		contains string
	}{
		{"malformed count", []sqlStep{readSQL(snapshotTotals, "actor", "bad", 1, 0)}, nil, "scan global identity presence totals"},
		{"interrupted count", []sqlStep{{match: snapshotTotals, rows: total.rows, iterationErr: sqlFailure}}, sqlFailure, ""},
		{"missing ID", []sqlStep{total, readSQL(snapshotIdentities, nil)}, nil, "scan unique global identity"},
		{"interrupted IDs", []sqlStep{total, {match: snapshotIdentities, iterationErr: sqlFailure}}, sqlFailure, ""},
		{"more identities than observations", []sqlStep{readSQL(snapshotTotals),
			readSQL(snapshotIdentities, "extra")}, store.ErrInconsistentState, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := calculateGlobalIdentitySnapshot(t.Context(), scriptedTx(t, tc.steps...), "2026-07", 1, "private", nil)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.contains) || got.Revision != 0 {
				t.Fatal(got, err)
			}
		})
	}
}

func TestIdentitySQLPresenceRevision(t *testing.T) {
	for _, tc := range []struct {
		name       string
		prev       sqlStep
		revision   int64
		supersedes string
		want       error
	}{
		{"first source replaced", readSQL(presenceBatch), 3, "", nil},
		{"invalid source", readSQL(presenceBatch), 0, "", store.ErrGlobalIdentityPresenceConflict},
		{"unknown predecessor", readSQL(presenceBatch), 2, "old", store.ErrGlobalIdentityPresenceConflict},
		{"supersede", readSQL(presenceBatch, "old", 2), 3, "old", nil},
		{"gap", readSQL(presenceBatch, "old", 2), 4, "old", store.ErrGlobalIdentityPresenceConflict},
		{"wrong predecessor", readSQL(presenceBatch, "old", 2), 3, "other", store.ErrGlobalIdentityPresenceConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := store.GlobalIdentityPresenceInput{Revision: tc.revision, SupersedesBatchID: tc.supersedes}
			if err := verifyPresenceRevision(t.Context(), scriptedTx(t, tc.prev), in); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
}
