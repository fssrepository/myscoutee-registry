package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

var (
	ErrNotFound                         = errors.New("record not found")
	ErrIdempotencyConflict              = errors.New("idempotency key was already used with a different payload")
	ErrReplayConflict                   = errors.New("nonce was already used by a different request")
	ErrInconsistentState                = errors.New("registry database contains inconsistent state")
	ErrRegistryKeyMismatch              = errors.New("configured registry signing key does not match persisted registry identity")
	ErrAcceptedAtFinalized              = errors.New("accepted_at would alter an already finalized checkpoint")
	ErrAcceptedAtBeforeHead             = errors.New("accepted_at is before the current ledger head")
	ErrAcceptedAtBeforeIdentity         = errors.New("accepted_at is before registry identity creation")
	ErrOperatorActionConflict           = errors.New("operator action conflicts with current state")
	ErrOperatorClaimRequired            = errors.New("an active operator claim is required")
	ErrOperatorClaimStale               = errors.New("operator claim approval target is not the current pending claim")
	ErrOperatorClaimAlreadyReviewed     = errors.New("operator claim is not pending review")
	ErrOperatorClaimEligibilityStale    = errors.New("operator claim eligibility target is not the current approved claim")
	ErrOperatorClaimNotEligible         = errors.New("operator claim is not active and eligible")
	ErrOperatorClaimNotSuspended        = errors.New("operator claim is not suspended")
	ErrClientTokenExpired               = errors.New("operator client token is expired")
	ErrClientTokenRevoked               = errors.New("operator client token is revoked")
	ErrClientTokenUsed                  = errors.New("operator client token is already used")
	ErrDeploymentInactive               = errors.New("deployment is inactive")
	ErrAnnouncementConflict             = errors.New("announcement publication ID was already used with different contents")
	ErrAnnouncementClockBeforeHead      = errors.New("accepted_at is before the current announcement head")
	ErrRegistryCaseAlreadyCleared       = errors.New("registry case is already cleared")
	ErrRegistryCaseClockBeforeHead      = errors.New("accepted_at is before the current registry case head")
	ErrExitReviewAlreadyFrozen          = errors.New("the claim generation already has a frozen exit review")
	ErrExitReviewClaimBoundary          = errors.New("the claim generation is not active and eligible at the record-date boundary")
	ErrExitReviewTransition             = errors.New("exit review transition is not allowed from the current status")
	ErrExitReviewClockBeforeHead        = errors.New("accepted_at is before the current exit-review head")
	ErrOwnershipTransferClaimBoundary   = errors.New("ownership transfer claim generation is not current, approved, active, and eligible")
	ErrOwnershipTransferExitBoundary    = errors.New("ownership transfer requires the exact current verified exit-review event")
	ErrOwnershipTransferTargetGroup     = errors.New("ownership transfer target group has no current active approved eligible claim")
	ErrOwnershipTransferConflict        = errors.New("ownership transfer conflicts with another active transfer")
	ErrOwnershipTransferTransition      = errors.New("ownership transfer transition is not allowed from the current status")
	ErrOwnershipTransferClockBeforeHead = errors.New("accepted_at is before the current ownership-transfer head")
	ErrExitAllocationAlreadyExists      = errors.New("the exit review already has a final allocation")
	ErrExitAllocationExitBoundary       = errors.New("final allocation requires the exact current verified exit-review event")
	ErrExitAllocationTransferBoundary   = errors.New("final allocation ownership-transfer decision is not at an allowed exact boundary")
	ErrExitAllocationConservation       = errors.New("final allocation does not exactly conserve distributable minor units")
	ErrExitAllocationTransition         = errors.New("final allocation transition is not allowed from the current status")
	ErrExitAllocationClockBeforeHead    = errors.New("accepted_at is before the current final-allocation head")
	ErrRevenueRevisionConflict          = errors.New("revenue revision does not extend the current active batch")
	ErrQualifiedMAURevisionConflict     = errors.New("QMAU revision does not extend the current active snapshot")
	ErrRevenueAggregateOverflow         = errors.New("revenue aggregate exceeds the supported signed integer range")
	ErrGlobalIdentityRateLimited        = errors.New("global identity evaluation rate limit exceeded")
	ErrGlobalIdentityKeyMismatch        = errors.New("global identity VOPRF key metadata mismatch")
	ErrGlobalIdentityLinkConflict       = errors.New("global identity link conflicts with current state")
	ErrGlobalIdentityPresenceConflict   = errors.New("global identity presence revision conflicts with current state")
)

type RegistryIdentity struct {
	ProtocolVersion string
	RegistryScope   string
	RegistryKeyID   string
	PublicKeyDER    []byte
	CreatedAt       string
}

// Matches compares the immutable binding. A second first-run attempt can
// observe a different creation time even when it uses the same signing key.
func (id RegistryIdentity) Matches(other RegistryIdentity) bool {
	return id.ProtocolVersion == other.ProtocolVersion &&
		id.RegistryScope == other.RegistryScope &&
		id.RegistryKeyID == other.RegistryKeyID &&
		bytes.Equal(id.PublicKeyDER, other.PublicKeyDER)
}

type Deployment struct {
	DeploymentID               string
	PublicKeyDER               []byte
	PublicKeyFingerprint       string
	KeyAlgorithm               string
	SoftwareVersion            string
	RegistrationTimestamp      string
	RegistrationNonce          string
	RegistrationIdempotencyKey string
	RegistrationSignature      []byte
	RegisteredAt               string
	PayloadHash                string
	ReceiptSignature           []byte
}

type RegistrationInput struct {
	SignerFingerprint         string
	Nonce                     string
	IdempotencyKey            string
	PayloadHash               string
	RequestHash               string
	RequestTimestamp          string
	RequestSignature          []byte
	PublicKeyDER              []byte
	KeyAlgorithm              string
	SoftwareVersion           string
	CandidateDeploymentID     string
	CandidateRegisteredAt     string
	CandidateReceiptSignature []byte
}

type BatchInput struct {
	RegistryScope       string
	Signer              string
	Nonce               string
	IdempotencyKey      string
	PayloadHash         string
	RequestHash         string
	DeploymentID        string
	RequestTimestamp    string
	DeploymentSignature []byte
	CandidateBatchID    string
	Kind                string
	Period              string
	RulesetVersion      string
	QualifiedMAUCount   int64
	CommitmentHash      string
	Revision            int64
	SupersedesBatchID   string
	AcceptedAt          string
	CheckpointDate      string
}

type BatchRecord struct {
	BatchID           string
	DeploymentID      string
	IdempotencyKey    string
	Kind              string
	Period            string
	RulesetVersion    string
	QualifiedMAUCount int64
	CommitmentHash    string
	Revision          int64
	SupersedesBatchID string
	PayloadHash       string
	AcceptedAt        string
	LedgerEntry       protocol.LedgerEntry
	ReceiptSignature  []byte
}

type LedgerHead struct {
	LedgerIndex int64
	EntryCount  int64
	EntryHash   string
	AcceptedAt  string
}

type CheckpointRecord struct {
	Checkpoint protocol.Checkpoint
	Signature  []byte
}

type MerkleInclusionRecord struct {
	LedgerIndex     int64
	TreeSize        int64
	LedgerEntryHash string
	LeafHash        string
	RootHash        string
	AuditPath       []string
}

type MerkleConsistencyRecord struct {
	OldTreeSize int64
	NewTreeSize int64
	OldRootHash string
	NewRootHash string
	AuditPath   []string
}

// OperationalRevision is a connection-local view of SQLite's data_version.
// It changes when another database connection commits. The service uses it to
// keep the fully audited startup state on the fast path while still requiring
// a bounded cryptographic head check before accepting externally committed
// CLI changes.
type OperationalRevision int64

type BatchReceiptSigner func(entry protocol.LedgerEntry, checkpointDate string) ([]byte, error)
type CheckpointSigner func(checkpoint protocol.Checkpoint) ([]byte, error)

type RevenueBatchInput struct {
	RegistryScope             string
	Signer                    string
	Nonce                     string
	IdempotencyKey            string
	PayloadHash               string
	RequestHash               string
	DeploymentID              string
	RequestTimestamp          string
	DeploymentSignature       []byte
	CandidateBatchID          string
	Kind                      string
	Period                    string
	Revision                  int64
	SupersedesBatchID         string
	RulesetVersion            string
	CommissionRateBasisPoints int64
	Currencies                []protocol.RevenueCurrency
	AcceptedAt                string
	CheckpointDate            string
}

type RevenueBatchRecord struct {
	BatchID                   string
	DeploymentID              string
	IdempotencyKey            string
	Kind                      string
	Period                    string
	Revision                  int64
	SupersedesBatchID         string
	RulesetVersion            string
	CommissionRateBasisPoints int64
	CurrencyCount             int64
	Currencies                []protocol.RevenueCurrency
	PayloadHash               string
	AcceptedAt                string
	LedgerEntry               protocol.LedgerEntry
	ReceiptSignature          []byte
}

type RevenueReceiptSigner func(
	entry protocol.LedgerEntry,
	input RevenueBatchInput,
	currencyCount int64,
	checkpointDate string,
) ([]byte, error)

type RevenueQuery struct {
	Period         string
	CurrencyCode   string
	FractionDigits int64
	DeploymentID   string
	GroupID        string
}

type Store interface {
	Close() error
	Ping(context.Context) error

	RegistryIdentity(context.Context) (*RegistryIdentity, error)
	EnsureRegistryIdentity(context.Context, RegistryIdentity) error

	RegisterDeployment(context.Context, RegistrationInput) (Deployment, bool, error)
	Deployment(context.Context, string) (Deployment, error)

	AcceptInstallationBatch(context.Context, BatchInput, BatchReceiptSigner) (BatchRecord, bool, error)
	BatchReceipt(context.Context, string) (BatchRecord, error)
	AcceptRevenueBatch(context.Context, RevenueBatchInput, RevenueReceiptSigner) (RevenueBatchRecord, bool, error)
	RevenueBatchReceipt(context.Context, string) (RevenueBatchRecord, error)
	RevenueSummary(context.Context, RevenueQuery) (protocol.RevenueSummary, error)

	LedgerHead(context.Context) (LedgerHead, error)
	OperationalRevision(context.Context) (OperationalRevision, error)
	VerifyOperationalBoundary(context.Context, ed25519.PublicKey, string, string) error
	VerifyLedger(context.Context) error
	VerifyMerkleTree(context.Context) error
	MerkleInclusionProof(context.Context, int64, int64) (MerkleInclusionRecord, error)
	MerkleConsistencyProof(context.Context, int64, int64) (MerkleConsistencyRecord, error)
	VerifyLedgerWeightRows(context.Context) error
	VerifyRecords(context.Context, ed25519.PublicKey, string, string) error
	FinalizeCompletedCheckpoints(context.Context, time.Time, string, string, CheckpointSigner) ([]CheckpointRecord, error)
	Checkpoint(context.Context, string) (CheckpointRecord, error)
	VerifyCheckpoints(context.Context, ed25519.PublicKey, string, string) error

	OperatorNetworkStore
	AnnouncementStore
	RegistryCaseStore
	SettlementStore
	ExitReviewStore
	OwnershipTransferStore
	ExitAllocationStore
	GlobalIdentityStore
}
