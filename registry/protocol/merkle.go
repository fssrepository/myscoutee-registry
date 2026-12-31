package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
)

// MerkleTreeHead is a registry-signed commitment to one immutable ledger
// prefix. Hashing follows the domain-separated Merkle Tree Hash construction
// in RFC 9162 section 2.1; the signed-head envelope is registry-specific.
type MerkleTreeHead struct {
	ProtocolVersion   string `json:"protocol_version"`
	RegistryScope     string `json:"registry_scope"`
	TreeSize          int64  `json:"tree_size"`
	RootHash          string `json:"root_hash"`
	GeneratedAt       string `json:"generated_at"`
	RegistryKeyID     string `json:"registry_key_id"`
	RegistryPublicKey string `json:"registry_public_key"`
	Signature         string `json:"signature"`
}

type MerkleInclusionProof struct {
	LedgerIndex     int64          `json:"ledger_index"`
	LedgerEntryHash string         `json:"ledger_entry_hash"`
	LeafHash        string         `json:"leaf_hash"`
	AuditPath       []string       `json:"audit_path"`
	TreeHead        MerkleTreeHead `json:"tree_head"`
}

type MerkleConsistencyProof struct {
	OldTreeSize int64          `json:"old_tree_size"`
	OldRootHash string         `json:"old_root_hash"`
	AuditPath   []string       `json:"audit_path"`
	TreeHead    MerkleTreeHead `json:"tree_head"`
}

func MerkleLeafHash(ledgerEntryHash string) (string, error) {
	leaf, err := MerkleLeafBytes(ledgerEntryHash)
	if err != nil {
		return "", err
	}
	return encodeDigest(leaf), nil
}

// MerkleLeafBytes returns the binary RFC 9162 leaf hash for a canonical ledger digest.
func MerkleLeafBytes(ledgerEntryHash string) ([]byte, error) {
	entryHash, err := decodeDigest(ledgerEntryHash)
	if err != nil {
		return nil, fmt.Errorf("decode ledger entry hash: %w", err)
	}
	message := make([]byte, 1+len(entryHash))
	message[0] = 0
	copy(message[1:], entryHash)
	sum := sha256.Sum256(message)
	return sum[:], nil
}

func MerkleNodeHash(leftHash, rightHash string) (string, error) {
	left, err := decodeDigest(leftHash)
	if err != nil {
		return "", fmt.Errorf("decode left Merkle hash: %w", err)
	}
	right, err := decodeDigest(rightHash)
	if err != nil {
		return "", fmt.Errorf("decode right Merkle hash: %w", err)
	}
	return encodeDigest(merkleNode(left, right)), nil
}

func merkleNode(left, right []byte) []byte {
	message := make([]byte, 1+sha256.Size*2)
	message[0] = 1
	copy(message[1:1+sha256.Size], left)
	copy(message[1+sha256.Size:], right)
	sum := sha256.Sum256(message)
	return sum[:]
}

func MerkleEmptyRoot() string {
	sum := sha256.Sum256(nil)
	return encodeDigest(sum[:])
}

func MerkleTreeHeadMessage(head MerkleTreeHead) []byte {
	return canonical(
		"myscoutee-registry-merkle-tree-head-v1",
		head.ProtocolVersion,
		head.RegistryScope,
		strconv.FormatInt(head.TreeSize, 10),
		head.RootHash,
		head.GeneratedAt,
		head.RegistryKeyID,
	)
}

func VerifyMerkleTreeHead(head MerkleTreeHead) error {
	if head.ProtocolVersion != Version ||
		!IsRegistryScope(head.RegistryScope) ||
		head.TreeSize < 0 ||
		!IsDigest(head.RootHash) {
		return errors.New("Merkle tree head contains invalid fields")
	}
	publicKey, publicKeyDER, err := ParsePublicKey(head.RegistryPublicKey)
	if err != nil {
		return err
	}
	if RegistryKeyID(publicKeyDER) != head.RegistryKeyID {
		return errors.New("Merkle tree head key ID does not match its public key")
	}
	signature, err := ParseSignature(head.Signature)
	if err != nil {
		return err
	}
	if !Verify(publicKey, MerkleTreeHeadMessage(head), signature) {
		return errors.New("Merkle tree head signature verification failed")
	}
	return nil
}

func VerifyMerkleInclusionProof(proof MerkleInclusionProof) error {
	if err := VerifyMerkleTreeHead(proof.TreeHead); err != nil {
		return err
	}
	if proof.LedgerIndex < 1 || proof.LedgerIndex > proof.TreeHead.TreeSize {
		return errors.New("ledger index is outside the signed Merkle tree")
	}
	leafHash, err := MerkleLeafBytes(proof.LedgerEntryHash)
	if err != nil {
		return err
	}
	if encodeDigest(leafHash) != proof.LeafHash {
		return errors.New("Merkle leaf hash does not commit to the ledger entry hash")
	}
	position := 0
	root, err := rebuildInclusionRoot(
		0,
		proof.TreeHead.TreeSize,
		proof.LedgerIndex-1,
		leafHash,
		proof.AuditPath,
		&position,
	)
	if err != nil {
		return err
	}
	if position != len(proof.AuditPath) {
		return errors.New("Merkle inclusion proof contains extra audit nodes")
	}
	if encodeDigest(root) != proof.TreeHead.RootHash {
		return errors.New("Merkle inclusion proof root does not match the signed tree head")
	}
	return nil
}

func VerifyMerkleConsistencyProof(proof MerkleConsistencyProof) error {
	if err := VerifyMerkleTreeHead(proof.TreeHead); err != nil {
		return err
	}
	knownRoot, err := decodeDigest(proof.OldRootHash)
	if proof.OldTreeSize < 0 ||
		proof.OldTreeSize > proof.TreeHead.TreeSize ||
		err != nil {
		return errors.New("Merkle consistency proof contains invalid tree sizes or root")
	}
	if proof.OldTreeSize == 0 {
		if proof.OldRootHash != MerkleEmptyRoot() || len(proof.AuditPath) != 0 {
			return errors.New("empty-tree consistency proof must use the RFC 9162 empty root and no audit path")
		}
		return nil
	}
	if proof.OldTreeSize == proof.TreeHead.TreeSize {
		if proof.OldRootHash != proof.TreeHead.RootHash || len(proof.AuditPath) != 0 {
			return errors.New("equal-size consistency proof must have equal roots and no audit path")
		}
		return nil
	}
	position := 0
	oldRoot, newRoot, err := rebuildConsistencyRoots(
		proof.OldTreeSize,
		proof.TreeHead.TreeSize,
		true,
		knownRoot,
		proof.AuditPath,
		&position,
	)
	if err != nil {
		return err
	}
	if position != len(proof.AuditPath) {
		return errors.New("Merkle consistency proof contains extra audit nodes")
	}
	if encodeDigest(oldRoot) != proof.OldRootHash || encodeDigest(newRoot) != proof.TreeHead.RootHash {
		return errors.New("Merkle consistency proof does not match the supplied roots")
	}
	return nil
}

func rebuildInclusionRoot(
	start int64,
	size int64,
	target int64,
	leafHash []byte,
	path []string,
	position *int,
) ([]byte, error) {
	if size == 1 {
		return leafHash, nil
	}
	split := MerkleSplitPoint(size)
	if target < start+split {
		left, err := rebuildInclusionRoot(start, split, target, leafHash, path, position)
		if err != nil {
			return nil, err
		}
		right, err := nextAuditHash(path, position)
		if err != nil {
			return nil, err
		}
		return merkleNode(left, right), nil
	}
	right, err := rebuildInclusionRoot(start+split, size-split, target, leafHash, path, position)
	if err != nil {
		return nil, err
	}
	left, err := nextAuditHash(path, position)
	if err != nil {
		return nil, err
	}
	return merkleNode(left, right), nil
}

func rebuildConsistencyRoots(
	oldSize int64,
	newSize int64,
	useKnownOldRoot bool,
	knownOldRoot []byte,
	path []string,
	position *int,
) ([]byte, []byte, error) {
	if oldSize == newSize {
		if useKnownOldRoot {
			return knownOldRoot, knownOldRoot, nil
		}
		root, err := nextAuditHash(path, position)
		return root, root, err
	}
	split := MerkleSplitPoint(newSize)
	if oldSize <= split {
		oldLeft, newLeft, err := rebuildConsistencyRoots(
			oldSize,
			split,
			useKnownOldRoot,
			knownOldRoot,
			path,
			position,
		)
		if err != nil {
			return nil, nil, err
		}
		right, err := nextAuditHash(path, position)
		if err != nil {
			return nil, nil, err
		}
		return oldLeft, merkleNode(newLeft, right), nil
	}
	oldRight, newRight, err := rebuildConsistencyRoots(
		oldSize-split,
		newSize-split,
		false,
		knownOldRoot,
		path,
		position,
	)
	if err != nil {
		return nil, nil, err
	}
	left, err := nextAuditHash(path, position)
	if err != nil {
		return nil, nil, err
	}
	return merkleNode(left, oldRight), merkleNode(left, newRight), nil
}

func nextAuditHash(path []string, position *int) ([]byte, error) {
	if *position >= len(path) {
		return nil, errors.New("Merkle proof audit path is truncated")
	}
	value, err := decodeDigest(path[*position])
	*position++
	if err != nil {
		return nil, errors.New("Merkle proof contains a malformed audit hash")
	}
	return value, nil
}

// MerkleSplitPoint returns the number of leaves in the left subtree.
// For a nontrivial tree this is the largest power of two strictly below
// size. Finding the top bit of size-1 avoids overflowing a signed shift.
func MerkleSplitPoint(size int64) int64 {
	if size < 2 {
		return 0
	}
	return int64(1) << (bits.Len64(uint64(size-1)) - 1)
}

func decodeDigest(value string) ([]byte, error) {
	if !IsDigest(value) {
		return nil, errors.New("digest must be canonical lowercase SHA-256")
	}
	return hex.DecodeString(value[len("sha256:"):])
}

func encodeDigest(value []byte) string {
	return "sha256:" + hex.EncodeToString(value)
}
