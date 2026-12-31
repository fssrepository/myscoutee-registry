package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/store"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

// Leave room for a lookahead row without preallocating arbitrarily
// large slices for direct store calls. The service pages at most 200 rows.
func pageCapacity(limit int) (int, error) {
	if limit < 1 || limit == math.MaxInt {
		return 0, fmt.Errorf("invalid page size %d", limit)
	}
	return min(limit, 200), nil
}

type databaseFiles struct {
	resolve    func(string) (string, error)
	connect    func(string, string) (*sql.DB, error)
	migrations fs.FS
}

func localDatabase() databaseFiles {
	return databaseFiles{resolve: filepath.Abs, connect: sql.Open, migrations: migrationFiles}
}

func Open(path string) (*Store, error) {
	return localDatabase().open(path, true, nil)
}

func (files databaseFiles) open(path string, create bool, expected *store.RegistryIdentity) (*Store, error) {
	absolutePath, err := files.resolve(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite database path: %w", err)
	}
	dsnURL := url.URL{Scheme: "file", Path: absolutePath}
	query := dsnURL.Query()
	if create {
		if err := os.MkdirAll(filepath.Dir(absolutePath), 0o700); err != nil {
			return nil, fmt.Errorf("create SQLite database directory: %w", err)
		}
	} else {
		current, err := files.inspect(absolutePath)
		if err != nil {
			return nil, err
		}
		if expected != nil && !current.Matches(*expected) {
			return nil, fmt.Errorf("%w: configured database, scope, and signing key identity do not match", store.ErrInconsistentState)
		}
		// If the file disappears after preflight, never create a replacement.
		query.Set("mode", "rw")
	}
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(FULL)")
	dsnURL.RawQuery = query.Encode()

	db, err := files.connect("sqlite", dsnURL.String())
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping SQLite database: %w", err)
	}
	if err := migrate(ctx, db, files.migrations); err != nil {
		db.Close()
		return nil, err
	}
	if err := reconcileMerkleTree(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	if err := verifyPragmas(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// OpenExisting refuses to create or initialize a registry database. It checks
// for an existing initialized identity using a read-only connection before the
// ordinary migration/open path is allowed to make any changes.
func OpenExisting(path string) (*Store, error) {
	return localDatabase().open(path, false, nil)
}

// OpenMatching checks the configured identity on the read-only connection
// before any migrations or journal changes are allowed.
func OpenMatching(path string, expected store.RegistryIdentity) (*Store, error) {
	return localDatabase().open(path, false, &expected)
}

// InspectExistingRegistryIdentity reads the existing identity without running
// migrations or changing SQLite pragmas. Operational callers use it to verify
// the configured key/scope before allowing OpenExisting to mutate schema.
func InspectExistingRegistryIdentity(path string) (store.RegistryIdentity, error) {
	return localDatabase().inspectPath(path)
}

func (files databaseFiles) inspectPath(path string) (store.RegistryIdentity, error) {
	absolutePath, err := files.resolve(path)
	if err != nil {
		return store.RegistryIdentity{}, fmt.Errorf("resolve SQLite database path: %w", err)
	}
	return files.inspect(absolutePath)
}

func (files databaseFiles) inspect(absolutePath string) (store.RegistryIdentity, error) {
	info, err := os.Lstat(absolutePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store.RegistryIdentity{}, fmt.Errorf(
				"registry database does not exist: %s",
				absolutePath,
			)
		}
		return store.RegistryIdentity{}, fmt.Errorf("inspect registry database: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return store.RegistryIdentity{}, fmt.Errorf(
			"registry database must be an existing regular non-symlink file: %s",
			absolutePath,
		)
	}

	dsnURL := url.URL{Scheme: "file", Path: absolutePath}
	query := dsnURL.Query()
	query.Add("mode", "ro")
	dsnURL.RawQuery = query.Encode()
	preflight, err := files.connect("sqlite", dsnURL.String())
	if err != nil {
		return store.RegistryIdentity{}, fmt.Errorf(
			"inspect existing SQLite database: %w",
			err,
		)
	}
	persisted, inspectErr := readExistingIdentity(preflight, absolutePath)
	if err := preflight.Close(); err != nil {
		return store.RegistryIdentity{}, fmt.Errorf("close registry database preflight: %w", err)
	}
	return persisted, inspectErr
}

func readExistingIdentity(preflight *sql.DB, absolutePath string) (store.RegistryIdentity, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var identityTableCount int
	if err := preflight.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table' AND name = 'registry_identity'`).Scan(
		&identityTableCount,
	); err != nil {
		return store.RegistryIdentity{}, fmt.Errorf(
			"inspect initialized registry identity: %w",
			err,
		)
	}
	if identityTableCount != 1 {
		return store.RegistryIdentity{}, fmt.Errorf(
			"registry database is not initialized with exactly one identity: %s",
			absolutePath,
		)
	}
	var persisted store.RegistryIdentity
	if err := preflight.QueryRowContext(ctx, `
		SELECT
			protocol_version,
			registry_scope,
			registry_key_id,
			public_key_der,
			created_at
		FROM registry_identity
		WHERE singleton = 1`).Scan(
		&persisted.ProtocolVersion,
		&persisted.RegistryScope,
		&persisted.RegistryKeyID,
		&persisted.PublicKeyDER,
		&persisted.CreatedAt,
	); err != nil {
		return store.RegistryIdentity{}, fmt.Errorf(
			"inspect initialized registry identity: %w",
			err,
		)
	}
	var identityCount int
	if err := preflight.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM registry_identity`,
	).Scan(&identityCount); err != nil || identityCount != 1 {
		return store.RegistryIdentity{}, fmt.Errorf(
			"registry database is not initialized with exactly one identity: %s",
			absolutePath,
		)
	}
	return persisted, nil
}

func (sqliteStore *Store) Close() error {
	return sqliteStore.db.Close()
}

func (sqliteStore *Store) Ping(ctx context.Context) error {
	return sqliteStore.db.PingContext(ctx)
}

func (sqliteStore *Store) PersistentStateIsPristine(ctx context.Context) (bool, error) {
	var hasRecords bool
	if err := sqliteStore.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM registry_identity
			UNION ALL SELECT 1 FROM deployments
			UNION ALL SELECT 1 FROM used_nonces
			UNION ALL SELECT 1 FROM idempotency_records
			UNION ALL SELECT 1 FROM ledger_entries
			UNION ALL SELECT 1 FROM ledger_merkle_nodes
			UNION ALL SELECT 1 FROM ledger_weight_rows
			UNION ALL SELECT 1 FROM mau_batches
			UNION ALL SELECT 1 FROM revenue_batches
			UNION ALL SELECT 1 FROM revenue_query_rows
			UNION ALL SELECT 1 FROM settlements
			UNION ALL SELECT 1 FROM settlement_revenue_sources
			UNION ALL SELECT 1 FROM settlement_ttm_months
			UNION ALL SELECT 1 FROM settlement_weight_sources
			UNION ALL SELECT 1 FROM settlement_beneficiary_deployments
			UNION ALL SELECT 1 FROM settlement_allocations
			UNION ALL SELECT 1 FROM checkpoints
			UNION ALL SELECT 1 FROM operator_audit_events
			UNION ALL SELECT 1 FROM operator_action_nonces
			UNION ALL SELECT 1 FROM operator_network_state_rows
			UNION ALL SELECT 1 FROM operator_claim_verification_submissions
			UNION ALL SELECT 1 FROM operator_claim_reviews
			UNION ALL SELECT 1 FROM operator_claim_status
			UNION ALL SELECT 1 FROM operator_claim_eligibility_events
			UNION ALL SELECT 1 FROM operator_claim_eligibility_current
			UNION ALL SELECT 1 FROM announcements
			UNION ALL SELECT 1 FROM registry_case_events
			UNION ALL SELECT 1 FROM registry_cases
			UNION ALL SELECT 1 FROM exit_reviews
			UNION ALL SELECT 1 FROM exit_review_deployments
			UNION ALL SELECT 1 FROM exit_review_settlement_boundaries
			UNION ALL SELECT 1 FROM exit_review_events
			UNION ALL SELECT 1 FROM exit_review_state_rows
			UNION ALL SELECT 1 FROM ownership_transfers
			UNION ALL SELECT 1 FROM ownership_transfer_events
			UNION ALL SELECT 1 FROM ownership_transfer_state_rows
			UNION ALL SELECT 1 FROM ownership_transfer_memberships
			UNION ALL SELECT 1 FROM exit_allocations
			UNION ALL SELECT 1 FROM exit_allocation_settlement_sources
			UNION ALL SELECT 1 FROM exit_allocation_currency_allocations
			UNION ALL SELECT 1 FROM exit_allocation_events
			UNION ALL SELECT 1 FROM exit_allocation_state_rows
			UNION ALL SELECT 1 FROM global_identity_voprf_keys
			UNION ALL SELECT 1 FROM global_identity_evaluations
			UNION ALL SELECT 1 FROM global_identities
			UNION ALL SELECT 1 FROM global_identity_aliases
			UNION ALL SELECT 1 FROM global_identity_events
			UNION ALL SELECT 1 FROM global_identity_links
			UNION ALL SELECT 1 FROM global_identity_link_history
			UNION ALL SELECT 1 FROM global_identity_presence_batches
			UNION ALL SELECT 1 FROM global_identity_presence_items
			UNION ALL SELECT 1 FROM global_identity_presence_submissions
			UNION ALL SELECT 1 FROM global_identity_presence_chunks
			UNION ALL SELECT 1 FROM global_identity_presence_chunk_items
			UNION ALL SELECT 1 FROM global_identity_presence_completions
			UNION ALL SELECT 1 FROM global_identity_dedup_snapshots
			UNION ALL SELECT 1 FROM demo_seed_metadata
		)`).Scan(&hasRecords); err != nil {
		return false, fmt.Errorf("inspect registry persistent state: %w", err)
	}
	return !hasRecords, nil
}

func (sqliteStore *Store) RegistryIdentity(ctx context.Context) (*store.RegistryIdentity, error) {
	row := sqliteStore.db.QueryRowContext(ctx, `
		SELECT protocol_version, registry_scope, registry_key_id, public_key_der, created_at
		FROM registry_identity
		WHERE singleton = 1`)
	var identity store.RegistryIdentity
	if err := row.Scan(
		&identity.ProtocolVersion,
		&identity.RegistryScope,
		&identity.RegistryKeyID,
		&identity.PublicKeyDER,
		&identity.CreatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("read registry identity: %w", err)
	}
	return &identity, nil
}

func (sqliteStore *Store) EnsureRegistryIdentity(ctx context.Context, expected store.RegistryIdentity) error {
	current, err := sqliteStore.RegistryIdentity(ctx)
	if err != nil {
		return err
	}
	if current != nil {
		if !current.Matches(expected) {
			return store.ErrRegistryKeyMismatch
		}
		return nil
	}
	_, err = sqliteStore.db.ExecContext(ctx, `
		INSERT INTO registry_identity (
			singleton, protocol_version, registry_scope, registry_key_id, public_key_der, created_at
		) VALUES (1, ?, ?, ?, ?, ?)`,
		expected.ProtocolVersion,
		expected.RegistryScope,
		expected.RegistryKeyID,
		expected.PublicKeyDER,
		expected.CreatedAt,
	)
	if err != nil {
		// A concurrent first start may have inserted it. Re-read before failing.
		current, readErr := sqliteStore.RegistryIdentity(ctx)
		if readErr == nil && current != nil && current.Matches(expected) {
			return nil
		}
		return fmt.Errorf("persist registry identity: %w", err)
	}
	return nil
}

func verifyPragmas(ctx context.Context, db *sql.DB) error {
	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return fmt.Errorf("read SQLite journal mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("SQLite journal mode is %q, expected WAL", journalMode)
	}
	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("read SQLite foreign-key mode: %w", err)
	}
	if foreignKeys != 1 {
		return errors.New("SQLite foreign keys are not enabled")
	}
	return nil
}

type idempotencyRecord struct {
	PayloadHash string
	ResultType  string
	ResultID    string
}

type acceptedNonce struct {
	Signer           string
	Nonce            string
	RequestHash      string
	IdempotencyKey   string
	PayloadHash      string
	RequestTimestamp string
	RequestSignature []byte
	ResultType       string
	ResultID         string
	AcceptedAt       string
}

func nonceState(ctx context.Context, tx *sql.Tx, signer, nonce, requestHash string) (bool, error) {
	var storedRequestHash string
	err := tx.QueryRowContext(ctx, `
		SELECT request_hash
		FROM used_nonces
		WHERE signer = ? AND nonce = ?`,
		signer,
		nonce,
	).Scan(&storedRequestHash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read nonce state: %w", err)
	}
	if storedRequestHash != requestHash {
		return true, store.ErrReplayConflict
	}
	return true, nil
}

func insertNonce(ctx context.Context, tx *sql.Tx, nonce acceptedNonce) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO used_nonces (
			signer,
			nonce,
			request_hash,
			idempotency_key,
			payload_hash,
			request_timestamp,
			request_signature,
			result_type,
			result_id,
			accepted_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nonce.Signer,
		nonce.Nonce,
		nonce.RequestHash,
		nonce.IdempotencyKey,
		nonce.PayloadHash,
		nonce.RequestTimestamp,
		nonce.RequestSignature,
		nonce.ResultType,
		nonce.ResultID,
		nonce.AcceptedAt,
	)
	if err != nil {
		return fmt.Errorf("persist used nonce: %w", err)
	}
	return nil
}

func readIdempotency(
	ctx context.Context,
	tx *sql.Tx,
	signer string,
	idempotencyKey string,
) (*idempotencyRecord, error) {
	var record idempotencyRecord
	err := tx.QueryRowContext(ctx, `
		SELECT payload_hash, result_type, result_id
		FROM idempotency_records
		WHERE signer = ? AND idempotency_key = ?`,
		signer,
		idempotencyKey,
	).Scan(&record.PayloadHash, &record.ResultType, &record.ResultID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read idempotency record: %w", err)
	}
	return &record, nil
}

func insertIdempotency(
	ctx context.Context,
	tx *sql.Tx,
	signer string,
	idempotencyKey string,
	payloadHash string,
	resultType string,
	resultID string,
	acceptedAt string,
) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO idempotency_records (
			signer, idempotency_key, payload_hash, result_type, result_id, accepted_at
		) VALUES (?, ?, ?, ?, ?, ?)`,
		signer,
		idempotencyKey,
		payloadHash,
		resultType,
		resultID,
		acceptedAt,
	)
	if err != nil {
		return fmt.Errorf("persist idempotency record: %w", err)
	}
	return nil
}
