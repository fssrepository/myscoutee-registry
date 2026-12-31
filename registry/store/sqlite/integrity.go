package sqlite

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type sqlQueryer interface {
	queryRower
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Materialize the ordered records before dependent reads so a single
// connection can serve the entire audit, including read-only transactions.
func readAuditRows[T any](ctx context.Context, source sqlQueryer, name, query string, scan func(rowScanner) (T, error)) ([]T, error) {
	rows, err := source.QueryContext(ctx, query)
	if err != nil {
		return nil, inconsistent("read "+name, err)
	}
	defer rows.Close()
	result := make([]T, 0, 2)
	for rows.Next() {
		record, err := scan(rows)
		if err != nil {
			return nil, inconsistent("scan "+name, err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, inconsistent("iterate "+name, err)
	}
	return result, nil
}

// The event verifier requires a gap-free sequence starting at one. Compare
// its states in order so an extra or repeated row cannot cover a missing one.
func verifyEventStates[T comparable](ctx context.Context, source sqlQueryer, name, query string, scan func(rowScanner) (T, error), expected []T) error {
	rows, err := source.QueryContext(ctx, query+" ORDER BY event_index")
	if err != nil {
		return inconsistent("read "+name+" query rows", err)
	}
	defer rows.Close()
	count, firstMismatch := 0, 0
	for rows.Next() {
		actual, err := scan(rows)
		if err != nil {
			return inconsistent("scan "+name+" query row", err)
		}
		if firstMismatch == 0 && count < len(expected) && actual != expected[count] {
			firstMismatch = count + 1
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return inconsistent("iterate "+name+" query rows", err)
	}
	if count != len(expected) {
		return inconsistentMessage("%s query row count is %d, expected %d", name, count, len(expected))
	}
	if firstMismatch != 0 {
		return inconsistentMessage("%s query row %d does not match its event", name, firstMismatch)
	}
	return nil
}

type verifiedDeployment struct {
	record    store.Deployment
	publicKey ed25519.PublicKey
}

type verifiedBatch struct {
	record           store.BatchRecord
	requestTimestamp string
	requestNonce     string
	requestSignature []byte
}

type verifiedRevenueBatch struct {
	record           store.RevenueBatchRecord
	requestTimestamp string
	requestNonce     string
	requestSignature []byte
}

func (sqliteStore *Store) VerifyRecords(
	ctx context.Context,
	registryPublicKey ed25519.PublicKey,
	registryKeyID string,
	registryScope string,
) error {
	if len(registryPublicKey) != ed25519.PublicKeySize {
		return inconsistentMessage("record verification has an invalid registry public key")
	}
	deployments, err := sqliteStore.verifyDeployments(
		ctx,
		registryPublicKey,
		registryKeyID,
		registryScope,
	)
	if err != nil {
		return err
	}
	batches, err := sqliteStore.verifyBatches(
		ctx,
		deployments,
		registryPublicKey,
		registryKeyID,
		registryScope,
	)
	if err != nil {
		return err
	}
	revenueBatches, err := sqliteStore.verifyRevenueBatches(
		ctx,
		deployments,
		registryPublicKey,
		registryKeyID,
		registryScope,
	)
	if err != nil {
		return err
	}
	requests, err := sqliteStore.verifiedRequests(ctx, deployments, batches, revenueBatches)
	if err != nil {
		return err
	}
	return sqliteStore.verifyNonceRecords(ctx, requests, registryScope)
}

func (sqliteStore *Store) verifyDeployments(
	ctx context.Context,
	registryPublicKey ed25519.PublicKey,
	registryKeyID string,
	registryScope string,
) (map[string]verifiedDeployment, error) {
	rows, err := sqliteStore.db.QueryContext(ctx, `
		SELECT
			deployment_id,
			public_key_der,
			public_key_fingerprint,
			key_algorithm,
			software_version,
			registration_timestamp,
			registration_nonce,
			registration_idempotency_key,
			registration_signature,
			registered_at,
			registration_payload_hash,
			registration_receipt_signature
		FROM deployments
		ORDER BY deployment_id`)
	if err != nil {
		return nil, inconsistent("read deployments for verification", err)
	}
	records := make([]store.Deployment, 0)
	for rows.Next() {
		var deployment store.Deployment
		if err := rows.Scan(
			&deployment.DeploymentID,
			&deployment.PublicKeyDER,
			&deployment.PublicKeyFingerprint,
			&deployment.KeyAlgorithm,
			&deployment.SoftwareVersion,
			&deployment.RegistrationTimestamp,
			&deployment.RegistrationNonce,
			&deployment.RegistrationIdempotencyKey,
			&deployment.RegistrationSignature,
			&deployment.RegisteredAt,
			&deployment.PayloadHash,
			&deployment.ReceiptSignature,
		); err != nil {
			rows.Close()
			return nil, inconsistent("scan deployment for verification", err)
		}
		records = append(records, deployment)
	}
	if err := rows.Err(); err != nil {
		return nil, inconsistent("iterate deployments for verification", err)
	}

	verified := make(map[string]verifiedDeployment, len(records))
	for _, deployment := range records {
		if !validHexID(deployment.DeploymentID, "dep_", 32) {
			return nil, inconsistentMessage("deployment has malformed ID %q", deployment.DeploymentID)
		}
		encodedKey := base64.StdEncoding.EncodeToString(deployment.PublicKeyDER)
		publicKey, _, err := protocol.ParsePublicKey(encodedKey)
		if err != nil {
			return nil, inconsistentMessage("deployment %s has an invalid public key", deployment.DeploymentID)
		}
		fingerprint := protocol.PublicKeyFingerprint(deployment.PublicKeyDER)
		if fingerprint != deployment.PublicKeyFingerprint {
			return nil, inconsistentMessage("deployment %s has an invalid public-key fingerprint", deployment.DeploymentID)
		}
		if deployment.KeyAlgorithm != protocol.KeyAlgorithmEd25519 {
			return nil, inconsistentMessage("deployment %s has an invalid key algorithm", deployment.DeploymentID)
		}
		expectedPayloadHash := protocol.Digest(protocol.RegistrationPayload(
			deployment.KeyAlgorithm,
			encodedKey,
			deployment.SoftwareVersion,
		))
		if deployment.PayloadHash != expectedPayloadHash {
			return nil, inconsistentMessage("deployment %s registration payload hash verification failed", deployment.DeploymentID)
		}
		if !validPersistedTimestamp(deployment.RegistrationTimestamp) ||
			!validPersistedTimestamp(deployment.RegisteredAt) {
			return nil, inconsistentMessage("deployment %s has an invalid timestamp", deployment.DeploymentID)
		}
		requestMessage := protocol.CanonicalRequest(
			"POST",
			protocol.RegistrationPath,
			protocol.Version,
			registryScope,
			deployment.PublicKeyFingerprint,
			deployment.RegistrationTimestamp,
			deployment.RegistrationNonce,
			deployment.RegistrationIdempotencyKey,
			deployment.PayloadHash,
		)
		if !ed25519.Verify(publicKey, requestMessage, deployment.RegistrationSignature) {
			return nil, inconsistentMessage("deployment %s registration proof verification failed", deployment.DeploymentID)
		}
		receiptMessage := protocol.RegistrationReceipt(
			protocol.Version,
			registryScope,
			deployment.DeploymentID,
			deployment.PublicKeyFingerprint,
			deployment.RegisteredAt,
			registryKeyID,
		)
		if !ed25519.Verify(registryPublicKey, receiptMessage, deployment.ReceiptSignature) {
			return nil, inconsistentMessage("deployment %s central receipt verification failed", deployment.DeploymentID)
		}
		verified[deployment.DeploymentID] = verifiedDeployment{
			record:    deployment,
			publicKey: publicKey,
		}
	}
	return verified, nil
}

func (sqliteStore *Store) verifyBatches(
	ctx context.Context,
	deployments map[string]verifiedDeployment,
	registryPublicKey ed25519.PublicKey,
	registryKeyID string,
	registryScope string,
) (map[string]verifiedBatch, error) {
	rows, err := sqliteStore.db.QueryContext(ctx, `
		SELECT
			b.batch_id,
			b.deployment_id,
			b.idempotency_key,
			b.request_timestamp,
			b.request_nonce,
			b.deployment_signature,
			b.kind,
			b.period,
			b.ruleset_version,
			b.qualified_mau_count,
			b.commitment_hash,
			b.revision,
			b.supersedes_batch_id,
			b.payload_hash,
			b.accepted_at,
			b.receipt_signature,
			l.protocol_version,
			l.registry_scope,
			l.ledger_index,
			l.entry_type,
			l.deployment_id,
			l.batch_id,
			l.kind,
			l.period,
			l.ruleset_version,
			l.qualified_mau_count,
			l.batch_hash,
			l.previous_entry_hash,
			l.entry_hash,
			l.accepted_at
		FROM mau_batches b
		-- An orphan must reach the audit so a missing ledger row fails the scan.
		LEFT JOIN ledger_entries l ON l.ledger_index = b.ledger_index
		ORDER BY b.ledger_index`)
	if err != nil {
		return nil, inconsistent("read batches for verification", err)
	}
	verified := make(map[string]verifiedBatch)
	for rows.Next() {
		var batch verifiedBatch
		var ledgerDeploymentID, ledgerBatchID, ledgerKind, ledgerPeriod string
		var ledgerRuleset, ledgerAcceptedAt string
		entry := protocol.LedgerEntry{}
		if err := rows.Scan(
			&batch.record.BatchID,
			&batch.record.DeploymentID,
			&batch.record.IdempotencyKey,
			&batch.requestTimestamp,
			&batch.requestNonce,
			&batch.requestSignature,
			&batch.record.Kind,
			&batch.record.Period,
			&batch.record.RulesetVersion,
			&batch.record.QualifiedMAUCount,
			&batch.record.CommitmentHash,
			&batch.record.Revision,
			&batch.record.SupersedesBatchID,
			&batch.record.PayloadHash,
			&batch.record.AcceptedAt,
			&batch.record.ReceiptSignature,
			&entry.ProtocolVersion,
			&entry.RegistryScope,
			&entry.LedgerIndex,
			&entry.EntryType,
			&ledgerDeploymentID,
			&ledgerBatchID,
			&ledgerKind,
			&ledgerPeriod,
			&ledgerRuleset,
			&entry.QualifiedMAUCount,
			&entry.BatchHash,
			&entry.PreviousEntryHash,
			&entry.EntryHash,
			&ledgerAcceptedAt,
		); err != nil {
			rows.Close()
			return nil, inconsistent("scan batch for verification", err)
		}
		entry.DeploymentID = ledgerDeploymentID
		entry.BatchID = ledgerBatchID
		entry.Kind = ledgerKind
		entry.Period = ledgerPeriod
		entry.RulesetVersion = ledgerRuleset
		entry.AcceptedAt = ledgerAcceptedAt
		batch.record.LedgerEntry = entry
		verified[batch.record.BatchID] = batch
	}
	if err := rows.Err(); err != nil {
		return nil, inconsistent("iterate batches for verification", err)
	}

	var ledgerCount int
	if err := sqliteStore.db.QueryRowContext(
		ctx,
		"SELECT COUNT(*) FROM ledger_entries WHERE entry_type IN (?, ?)",
		protocol.InstallationEntryType,
		protocol.QualifiedMAUEntryType,
	).Scan(&ledgerCount); err != nil {
		return nil, inconsistent("count ledger entries for batch verification", err)
	}
	if ledgerCount != len(verified) {
		return nil, inconsistentMessage(
			"ledger/batch cardinality mismatch: %d ledger entries and %d batches",
			ledgerCount,
			len(verified),
		)
	}

	for batchID, batch := range verified {
		record := batch.record
		entry := record.LedgerEntry
		deployment, ok := deployments[record.DeploymentID]
		if !ok {
			return nil, inconsistentMessage("batch %s references an unknown deployment", batchID)
		}
		if !validHexID(batchID, "batch_", 32) ||
			entry.ProtocolVersion != protocol.Version ||
			entry.RegistryScope != registryScope ||
			(entry.EntryType != protocol.InstallationEntryType &&
				entry.EntryType != protocol.QualifiedMAUEntryType) ||
			entry.DeploymentID != record.DeploymentID ||
			entry.BatchID != record.BatchID ||
			entry.Kind != record.Kind ||
			entry.Period != record.Period ||
			entry.RulesetVersion != record.RulesetVersion ||
			entry.QualifiedMAUCount != record.QualifiedMAUCount ||
			entry.BatchHash != record.PayloadHash ||
			entry.AcceptedAt != record.AcceptedAt {
			return nil, inconsistentMessage("batch %s does not match its ledger entry", batchID)
		}
		var expectedPayload string
		switch record.Kind {
		case protocol.InstallationTestKind:
			expectedCommitment := protocol.Digest(protocol.InstallationTestCommitment(
				record.DeploymentID,
				record.IdempotencyKey,
			))
			if record.CommitmentHash != expectedCommitment ||
				record.Revision != 0 ||
				record.SupersedesBatchID != "" ||
				entry.EntryType != protocol.InstallationEntryType {
				return nil, inconsistentMessage("batch %s installation commitment verification failed", batchID)
			}
			expectedPayload = protocol.Digest(protocol.BatchPayload(
				record.Kind,
				record.Period,
				record.RulesetVersion,
				record.QualifiedMAUCount,
				record.CommitmentHash,
			))
		case protocol.QualifiedMAUKind:
			if record.RulesetVersion != protocol.QualifiedMAURuleset ||
				record.Revision < 1 ||
				entry.EntryType != protocol.QualifiedMAUEntryType {
				return nil, inconsistentMessage("batch %s has invalid QMAU metadata", batchID)
			}
			expectedPayload = protocol.Digest(protocol.QualifiedMAUPayload(
				record.Period,
				record.RulesetVersion,
				record.QualifiedMAUCount,
				record.CommitmentHash,
				record.Revision,
				record.SupersedesBatchID,
			))
		default:
			return nil, inconsistentMessage("batch %s has unsupported kind %q", batchID, record.Kind)
		}
		if record.PayloadHash != expectedPayload {
			return nil, inconsistentMessage("batch %s payload hash verification failed", batchID)
		}
		if !validPersistedTimestamp(batch.requestTimestamp) ||
			!validPersistedTimestamp(record.AcceptedAt) {
			return nil, inconsistentMessage("batch %s has an invalid timestamp", batchID)
		}
		requestMessage := protocol.CanonicalRequest(
			"POST",
			protocol.BatchPath,
			protocol.Version,
			registryScope,
			record.DeploymentID,
			batch.requestTimestamp,
			batch.requestNonce,
			record.IdempotencyKey,
			record.PayloadHash,
		)
		if !ed25519.Verify(deployment.publicKey, requestMessage, batch.requestSignature) {
			return nil, inconsistentMessage("batch %s deployment proof verification failed", batchID)
		}
		var receiptMessage []byte
		if record.Kind == protocol.QualifiedMAUKind {
			receiptMessage = protocol.QualifiedMAUReceiptMessage(
				protocol.Version,
				registryScope,
				record.BatchID,
				record.DeploymentID,
				entry.LedgerIndex,
				entry.EntryHash,
				entry.PreviousEntryHash,
				entry.BatchHash,
				record.Period,
				record.RulesetVersion,
				record.QualifiedMAUCount,
				record.CommitmentHash,
				record.Revision,
				record.SupersedesBatchID,
				record.AcceptedAt,
				record.AcceptedAt[:len("2006-01-02")],
				registryKeyID,
			)
		} else {
			receiptMessage = protocol.MAUReceiptMessage(
				protocol.Version,
				registryScope,
				record.BatchID,
				record.DeploymentID,
				entry.LedgerIndex,
				entry.EntryHash,
				entry.PreviousEntryHash,
				entry.BatchHash,
				record.Kind,
				record.Period,
				record.RulesetVersion,
				record.QualifiedMAUCount,
				record.AcceptedAt,
				record.AcceptedAt[:len("2006-01-02")],
				registryKeyID,
			)
		}
		if !ed25519.Verify(registryPublicKey, receiptMessage, record.ReceiptSignature) {
			return nil, inconsistentMessage("batch %s central receipt verification failed", batchID)
		}
	}
	if err := sqliteStore.verifyQualifiedMAURevisions(ctx); err != nil {
		return nil, err
	}
	return verified, nil
}

func (sqliteStore *Store) verifyQualifiedMAURevisions(ctx context.Context) error {
	rows, err := sqliteStore.db.QueryContext(ctx, `
		SELECT deployment_id, period, batch_id, revision, supersedes_batch_id
		FROM mau_batches
		WHERE kind = ?
		ORDER BY deployment_id, period, revision`,
		protocol.QualifiedMAUKind,
	)
	if err != nil {
		return inconsistent("read QMAU revisions", err)
	}
	defer rows.Close()
	var previousDeployment, previousPeriod, previousBatch string
	var previousRevision int64
	for rows.Next() {
		var deploymentID, period, batchID, supersedes string
		var revision int64
		if err := rows.Scan(
			&deploymentID,
			&period,
			&batchID,
			&revision,
			&supersedes,
		); err != nil {
			return inconsistent("scan QMAU revision", err)
		}
		if deploymentID != previousDeployment || period != previousPeriod {
			if revision != 1 || supersedes != "" {
				return inconsistentMessage("QMAU revision chain for %s/%s has no canonical root", deploymentID, period)
			}
		} else if revision != previousRevision+1 || supersedes != previousBatch {
			return inconsistentMessage("QMAU revision chain for %s/%s branches at revision %d", deploymentID, period, revision)
		}
		previousDeployment = deploymentID
		previousPeriod = period
		previousBatch = batchID
		previousRevision = revision
	}
	if err := rows.Err(); err != nil {
		return inconsistent("iterate QMAU revisions", err)
	}
	return nil
}

type requestKey struct {
	signer, idempotencyKey string
}

type acceptedRequest struct {
	payloadHash, resultType, resultID string
	path                              string
	publicKey                         ed25519.PublicKey
	initialNonce, initialTimestamp    string
	seen, initialSatisfied            bool
}

// Associate each accepted key with the exact result already verified above.
// Additional registrations of the same public key may use new retry keys.
func (s *Store) verifiedRequests(ctx context.Context, deployments map[string]verifiedDeployment,
	batches map[string]verifiedBatch, revenue map[string]verifiedRevenueBatch,
) (map[requestKey]*acceptedRequest, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT signer, idempotency_key, payload_hash, result_type, result_id
		FROM idempotency_records`)
	if err != nil {
		return nil, inconsistent("read idempotency records for verification", err)
	}
	defer rows.Close()
	requests := make(map[requestKey]*acceptedRequest, len(deployments)+len(batches)+len(revenue))
	for rows.Next() {
		var k requestKey
		var r acceptedRequest
		if err := rows.Scan(&k.signer, &k.idempotencyKey, &r.payloadHash, &r.resultType, &r.resultID); err != nil {
			return nil, inconsistent("scan idempotency record for verification", err)
		}
		if !protocol.IsDigest(r.payloadHash) {
			return nil, inconsistentMessage("idempotency record %q has an invalid payload hash", k.idempotencyKey)
		}
		if requests[k] != nil {
			return nil, inconsistentMessage("duplicate idempotency record %q", k.idempotencyKey)
		}
		switch r.resultType {
		case "deployment":
			d, ok := deployments[r.resultID]
			if !ok || d.record.PublicKeyFingerprint != k.signer {
				return nil, inconsistentMessage("idempotency record %q has an invalid deployment result", k.idempotencyKey)
			}
			r.publicKey, r.path = d.publicKey, protocol.RegistrationPath
			if k.idempotencyKey == d.record.RegistrationIdempotencyKey {
				if d.record.PayloadHash != r.payloadHash {
					return nil, inconsistentMessage("initial deployment idempotency record %q has an invalid payload", k.idempotencyKey)
				}
				r.initialNonce, r.initialTimestamp = d.record.RegistrationNonce, d.record.RegistrationTimestamp
			} else {
				r.initialSatisfied = true
			}
		case "batch":
			d, ok := deployments[k.signer]
			if !ok {
				return nil, inconsistentMessage("idempotency record %q has an invalid batch result", k.idempotencyKey)
			}
			r.publicKey = d.publicKey
			if b, ok := batches[r.resultID]; ok {
				if b.record.DeploymentID != k.signer || b.record.IdempotencyKey != k.idempotencyKey || b.record.PayloadHash != r.payloadHash {
					return nil, inconsistentMessage("idempotency record %q has an invalid batch result", k.idempotencyKey)
				}
				r.path, r.initialNonce, r.initialTimestamp = protocol.BatchPath, b.requestNonce, b.requestTimestamp
			} else if b, ok := revenue[r.resultID]; ok {
				if b.record.DeploymentID != k.signer || b.record.IdempotencyKey != k.idempotencyKey || b.record.PayloadHash != r.payloadHash {
					return nil, inconsistentMessage("idempotency record %q has an invalid revenue batch result", k.idempotencyKey)
				}
				r.path, r.initialNonce, r.initialTimestamp = protocol.RevenueBatchPath, b.requestNonce, b.requestTimestamp
			} else {
				return nil, inconsistentMessage("idempotency record %q has an invalid batch result", k.idempotencyKey)
			}
		default:
			return nil, inconsistentMessage("idempotency record %q has an invalid result type", k.idempotencyKey)
		}
		requests[k] = &r
	}
	if err := rows.Err(); err != nil {
		return nil, inconsistent("iterate idempotency records for verification", err)
	}
	for id, d := range deployments {
		r := requests[requestKey{d.record.PublicKeyFingerprint, d.record.RegistrationIdempotencyKey}]
		if !r.matchesResult(id, protocol.RegistrationPath) {
			return nil, inconsistentMessage("deployment %s is missing its initial idempotency record", id)
		}
	}
	for id, b := range batches {
		r := requests[requestKey{b.record.DeploymentID, b.record.IdempotencyKey}]
		if !r.matchesResult(id, protocol.BatchPath) {
			return nil, inconsistentMessage("batch %s is missing its idempotency record", id)
		}
	}
	for id, b := range revenue {
		r := requests[requestKey{b.record.DeploymentID, b.record.IdempotencyKey}]
		if !r.matchesResult(id, protocol.RevenueBatchPath) {
			return nil, inconsistentMessage("revenue batch %s is missing its idempotency record", id)
		}
	}
	return requests, nil
}

func (r *acceptedRequest) matchesResult(id, path string) bool {
	return r != nil && r.resultID == id && r.path == path
}

// Verify every signature as the nonce rows arrive. A valid retry does not
// substitute for the original signed request that created the result.
func (s *Store) verifyNonceRecords(ctx context.Context, requests map[requestKey]*acceptedRequest, scope string) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT signer, nonce, request_hash, idempotency_key, payload_hash,
		       request_timestamp, request_signature, result_type, result_id, accepted_at
		FROM used_nonces`)
	if err != nil {
		return inconsistent("read nonces for verification", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k requestKey
		var nonce, hash, payload, stamp, kind, id, accepted string
		var signature []byte
		if err := rows.Scan(&k.signer, &nonce, &hash, &k.idempotencyKey, &payload, &stamp, &signature, &kind, &id, &accepted); err != nil {
			return inconsistent("scan nonce for verification", err)
		}
		if !protocol.IsDigest(hash) || !protocol.IsDigest(payload) || !validPersistedTimestamp(stamp) || !validPersistedTimestamp(accepted) {
			return inconsistentMessage("nonce %q has invalid persisted metadata", nonce)
		}
		r := requests[k]
		if r == nil || r.payloadHash != payload || r.resultType != kind || r.resultID != id {
			return inconsistentMessage("nonce %q has an invalid idempotency link", nonce)
		}
		message := protocol.CanonicalRequest("POST", r.path, protocol.Version, scope, k.signer, stamp, nonce, k.idempotencyKey, payload)
		if hash != protocol.Digest(message) || !ed25519.Verify(r.publicKey, message, signature) {
			return inconsistentMessage("nonce %q signed request proof verification failed", nonce)
		}
		r.seen = true
		if nonce == r.initialNonce && stamp == r.initialTimestamp {
			r.initialSatisfied = true
		}
	}
	if err := rows.Err(); err != nil {
		return inconsistent("iterate nonces for verification", err)
	}
	for k, r := range requests {
		if !r.seen {
			return inconsistentMessage("idempotency record %q has no accepted nonce proof", k.idempotencyKey)
		}
		if !r.initialSatisfied {
			return inconsistentMessage("%s %s is missing its initial nonce proof", r.resultType, r.resultID)
		}
	}
	return nil
}

func validPersistedTimestamp(value string) bool {
	if !strings.HasSuffix(value, "Z") {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func validHexID(value, prefix string, hexLength int) bool {
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+hexLength {
		return false
	}
	for _, character := range value[len(prefix):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func inconsistent(operation string, cause error) error {
	return fmt.Errorf("%w: %s: %v", store.ErrInconsistentState, operation, cause)
}

func inconsistentMessage(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", store.ErrInconsistentState, fmt.Sprintf(format, arguments...))
}
