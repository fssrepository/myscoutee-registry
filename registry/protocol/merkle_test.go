package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
)

func TestRFC9162StyleMerkleInclusionAndConsistencyProofs(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey, publicKeyDER, err := EncodePublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	entryHashes := make([]string, 17)
	for index := range entryHashes {
		entryHashes[index] = Digest([]byte(fmt.Sprintf("ledger-entry-%d", index+1)))
	}
	for treeSize := 1; treeSize <= len(entryHashes); treeSize++ {
		root := testMerkleRoot(t, entryHashes[:treeSize])
		head := MerkleTreeHead{
			ProtocolVersion:   Version,
			RegistryScope:     "example:merkle-test",
			TreeSize:          int64(treeSize),
			RootHash:          root,
			GeneratedAt:       "2026-07-29T03:00:00Z",
			RegistryKeyID:     RegistryKeyID(publicKeyDER),
			RegistryPublicKey: encodedPublicKey,
		}
		head.Signature = EncodeSignature(ed25519.Sign(privateKey, MerkleTreeHeadMessage(head)))
		for ledgerIndex := 1; ledgerIndex <= treeSize; ledgerIndex++ {
			path := make([]string, 0)
			testInclusionPath(t, entryHashes[:treeSize], ledgerIndex-1, &path)
			leaf, err := MerkleLeafHash(entryHashes[ledgerIndex-1])
			if err != nil {
				t.Fatal(err)
			}
			proof := MerkleInclusionProof{
				LedgerIndex:     int64(ledgerIndex),
				LedgerEntryHash: entryHashes[ledgerIndex-1],
				LeafHash:        leaf,
				AuditPath:       path,
				TreeHead:        head,
			}
			if err := VerifyMerkleInclusionProof(proof); err != nil {
				t.Fatalf("verify inclusion tree=%d leaf=%d: %v", treeSize, ledgerIndex, err)
			}
		}
		for oldSize := 0; oldSize <= treeSize; oldSize++ {
			oldRoot := MerkleEmptyRoot()
			path := make([]string, 0)
			if oldSize > 0 {
				oldRoot = testMerkleRoot(t, entryHashes[:oldSize])
				if oldSize != treeSize {
					testConsistencyPath(t, entryHashes[:treeSize], oldSize, true, &path)
				}
			}
			proof := MerkleConsistencyProof{
				OldTreeSize: int64(oldSize),
				OldRootHash: oldRoot,
				AuditPath:   path,
				TreeHead:    head,
			}
			if err := VerifyMerkleConsistencyProof(proof); err != nil {
				t.Fatalf("verify consistency old=%d new=%d: %v", oldSize, treeSize, err)
			}
		}
	}
}

func TestMerkleProofTamperingFails(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey, publicKeyDER, err := EncodePublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	entries := []string{Digest([]byte("a")), Digest([]byte("b")), Digest([]byte("c"))}
	head := MerkleTreeHead{
		ProtocolVersion:   Version,
		RegistryScope:     "example:merkle-test",
		TreeSize:          3,
		RootHash:          testMerkleRoot(t, entries),
		GeneratedAt:       "2026-07-29T03:00:00Z",
		RegistryKeyID:     RegistryKeyID(publicKeyDER),
		RegistryPublicKey: encodedPublicKey,
	}
	head.Signature = EncodeSignature(ed25519.Sign(privateKey, MerkleTreeHeadMessage(head)))
	path := make([]string, 0)
	testInclusionPath(t, entries, 1, &path)
	leaf, _ := MerkleLeafHash(entries[1])
	proof := MerkleInclusionProof{
		LedgerIndex:     2,
		LedgerEntryHash: entries[1],
		LeafHash:        leaf,
		AuditPath:       path,
		TreeHead:        head,
	}
	proof.AuditPath[0] = Digest([]byte("tampered"))
	if err := VerifyMerkleInclusionProof(proof); err == nil {
		t.Fatal("tampered inclusion proof unexpectedly verified")
	}
}

func testMerkleRoot(t *testing.T, entries []string) string {
	t.Helper()
	if len(entries) == 0 {
		return MerkleEmptyRoot()
	}
	if len(entries) == 1 {
		result, err := MerkleLeafHash(entries[0])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	split := 1
	for split<<1 < len(entries) {
		split <<= 1
	}
	result, err := MerkleNodeHash(
		testMerkleRoot(t, entries[:split]),
		testMerkleRoot(t, entries[split:]),
	)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func testInclusionPath(t *testing.T, entries []string, target int, path *[]string) {
	t.Helper()
	if len(entries) == 1 {
		return
	}
	split := 1
	for split<<1 < len(entries) {
		split <<= 1
	}
	if target < split {
		testInclusionPath(t, entries[:split], target, path)
		*path = append(*path, testMerkleRoot(t, entries[split:]))
		return
	}
	testInclusionPath(t, entries[split:], target-split, path)
	*path = append(*path, testMerkleRoot(t, entries[:split]))
}

func testConsistencyPath(
	t *testing.T,
	entries []string,
	oldSize int,
	completeOld bool,
	path *[]string,
) {
	t.Helper()
	if oldSize == len(entries) {
		if !completeOld {
			*path = append(*path, testMerkleRoot(t, entries))
		}
		return
	}
	split := 1
	for split<<1 < len(entries) {
		split <<= 1
	}
	if oldSize <= split {
		testConsistencyPath(t, entries[:split], oldSize, completeOld, path)
		*path = append(*path, testMerkleRoot(t, entries[split:]))
		return
	}
	testConsistencyPath(t, entries[split:], oldSize-split, false, path)
	*path = append(*path, testMerkleRoot(t, entries[:split]))
}

func TestMerkleSplitPoint(t *testing.T) {
	for _, tc := range []struct{ size, want int64 }{
		{0, 0}, {1, 0}, {2, 1}, {3, 2}, {4, 2}, {5, 4}, {1 << 62, 1 << 61}, {1<<62 + 1, 1 << 62}, {1<<63 - 1, 1 << 62},
	} {
		if got := MerkleSplitPoint(tc.size); got != tc.want {
			t.Fatalf("split of %d: got %d, want %d", tc.size, got, tc.want)
		}
	}
}

func TestMerkleProofInputValidation(t *testing.T) {
	if leaf, err := MerkleLeafHash("sha256:invalid"); err == nil || leaf != "" {
		t.Fatal(leaf, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, der, err := EncodePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	entries := []string{Digest([]byte("a")), Digest([]byte("b")), Digest([]byte("c")), Digest([]byte("d"))}
	head := MerkleTreeHead{ProtocolVersion: Version, RegistryScope: "example:ledger", RegistryKeyID: RegistryKeyID(der), RegistryPublicKey: encoded, GeneratedAt: "2026-07-29T03:00:00Z", TreeSize: 4, RootHash: testMerkleRoot(t, entries)}
	head.Signature = EncodeSignature(ed25519.Sign(priv, MerkleTreeHeadMessage(head)))
	for name, change := range map[string]func(*MerkleTreeHead){
		"protocol":         func(h *MerkleTreeHead) { h.ProtocolVersion = "unsupported" },
		"scope":            func(h *MerkleTreeHead) { h.RegistryScope = ".bad" },
		"size":             func(h *MerkleTreeHead) { h.TreeSize = -1 },
		"root":             func(h *MerkleTreeHead) { h.RootHash = "bad" },
		"key":              func(h *MerkleTreeHead) { h.RegistryPublicKey = "invalid" },
		"key id":           func(h *MerkleTreeHead) { h.RegistryKeyID = "other" },
		"signature format": func(h *MerkleTreeHead) { h.Signature = "invalid" },
		"signed timestamp": func(h *MerkleTreeHead) { h.GeneratedAt = "2026-07-30T00:00:00Z" },
	} {
		t.Run(name, func(t *testing.T) {
			h := head
			change(&h)
			if VerifyMerkleInclusionProof(MerkleInclusionProof{TreeHead: h}) == nil || VerifyMerkleConsistencyProof(MerkleConsistencyProof{TreeHead: h, OldRootHash: MerkleEmptyRoot()}) == nil {
				t.Fatal("invalid tree head accepted")
			}
			if err := VerifyMerkleTreeHead(h); err == nil {
				t.Fatal("invalid tree head accepted")
			}
		})
	}
	for _, args := range [][2]string{{"bad", head.RootHash}, {head.RootHash, "bad"}} {
		if _, err := MerkleNodeHash(args[0], args[1]); err == nil {
			t.Fatal("invalid node accepted")
		}
	}
	for _, i := range []int{0, 3} {
		p := MerkleInclusionProof{TreeHead: head, LedgerIndex: int64(i + 1), LedgerEntryHash: entries[i], LeafHash: testMerkleRoot(t, entries[i:i+1])}
		testInclusionPath(t, entries, i, &p.AuditPath)
		if err := VerifyMerkleInclusionProof(p); err != nil {
			t.Fatal(err)
		}
		for _, path := range [][]string{nil, p.AuditPath[:1], {"malformed"}, append(p.AuditPath, head.RootHash)} {
			changed := p
			changed.AuditPath = path
			if VerifyMerkleInclusionProof(changed) == nil {
				t.Fatal("invalid inclusion path accepted", path)
			}
		}
		for _, index := range []int64{0, 5} {
			changed := p
			changed.LedgerIndex = index
			if VerifyMerkleInclusionProof(changed) == nil {
				t.Fatal(index)
			}
		}
		p.LeafHash = head.RootHash
		if VerifyMerkleInclusionProof(p) == nil {
			t.Fatal("wrong leaf accepted")
		}
		p.LedgerEntryHash = "bad"
		if VerifyMerkleInclusionProof(p) == nil {
			t.Fatal("invalid entry hash accepted")
		}
	}
	for _, old := range []int{1, 3} {
		p := MerkleConsistencyProof{TreeHead: head, OldTreeSize: int64(old), OldRootHash: testMerkleRoot(t, entries[:old])}
		testConsistencyPath(t, entries, old, true, &p.AuditPath)
		if err := VerifyMerkleConsistencyProof(p); err != nil {
			t.Fatal(err)
		}
		for i := range p.AuditPath {
			q := p
			q.AuditPath = p.AuditPath[:i]
			if VerifyMerkleConsistencyProof(q) == nil {
				t.Fatal("partial consistency path accepted", old, i)
			}
		}
		q := p
		q.AuditPath = append(q.AuditPath, head.RootHash)
		if VerifyMerkleConsistencyProof(q) == nil {
			t.Fatal("extra node accepted")
		}
		p.OldRootHash = head.RootHash
		if VerifyMerkleConsistencyProof(p) == nil {
			t.Fatal("wrong previous root accepted")
		}
	}
	for _, tc := range []struct {
		size int64
		root string
		path []string
	}{
		{-1, head.RootHash, nil}, {5, head.RootHash, nil}, {1, "bad", nil},
		{0, head.RootHash, nil}, {0, MerkleEmptyRoot(), entries}, {4, MerkleEmptyRoot(), nil}, {4, head.RootHash, entries},
	} {
		if err := VerifyMerkleConsistencyProof(MerkleConsistencyProof{OldTreeSize: tc.size, OldRootHash: tc.root, AuditPath: tc.path, TreeHead: head}); err == nil {
			t.Fatal(tc)
		}
	}
}
