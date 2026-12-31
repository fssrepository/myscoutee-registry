package sqlite

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/store"
)

func TestVerificationRejectsInvalidRegistryKey(t *testing.T) {
	s := scriptedStore(t)
	for name, verify := range map[string]func(context.Context, ed25519.PublicKey, string, string) error{
		"settlements":   s.VerifySettlements,
		"checkpoints":   s.VerifyCheckpoints,
		"records":       s.VerifyRecords,
		"transfers":     s.VerifyOwnershipTransfers,
		"allocations":   s.VerifyExitAllocations,
		"reviews":       s.VerifyExitReviews,
		"announcements": s.VerifyAnnouncements,
		"identities":    s.VerifyGlobalIdentities,
	} {
		t.Run(name, func(t *testing.T) {
			for _, key := range []ed25519.PublicKey{nil, make(ed25519.PublicKey, ed25519.PublicKeySize-1), make(ed25519.PublicKey, ed25519.PublicKeySize+1)} {
				if err := verify(t.Context(), key, "kid", registryCaseRegressionScope); !errors.Is(err, store.ErrInconsistentState) {
					t.Errorf("key size %d: %v", len(key), err)
				}
			}
		})
	}
}
