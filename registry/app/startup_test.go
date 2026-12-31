package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/config"
	"github.com/fssrepository/myscoutee-registry/registry/globalidentity"
	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type startupMock struct {
	RuntimeStore
	bound                       *store.RegistryIdentity
	metadata                    []store.GlobalIdentityVOPRFKey
	syncErr, auditErr, closeErr error
	closed, revisions           int
}

func (s *startupMock) RegistryIdentity(context.Context) (*store.RegistryIdentity, error) {
	return s.bound, nil
}
func (s *startupMock) PersistentStateIsPristine(context.Context) (bool, error) {
	return s.bound == nil, nil
}
func (s *startupMock) EnsureRegistryIdentity(_ context.Context, id store.RegistryIdentity) error {
	s.bound = &id
	return nil
}
func (s *startupMock) EnsureGlobalIdentityVOPRFKeys(_ context.Context, keys []store.GlobalIdentityVOPRFKey) error {
	s.metadata = keys
	return s.syncErr
}
func (s *startupMock) Close() error { s.closed++; return s.closeErr }
func (s *startupMock) OperationalRevision(context.Context) (store.OperationalRevision, error) {
	s.revisions++
	return 1, nil
}
func (s *startupMock) VerifyLedger(context.Context) error           { return nil }
func (s *startupMock) VerifyLedgerWeightRows(context.Context) error { return nil }
func (s *startupMock) VerifyMerkleTree(context.Context) error       { return s.auditErr }
func (s *startupMock) check(id, scope string) error {
	if s.bound == nil || s.bound.RegistryScope != scope || s.bound.RegistryKeyID != id {
		return errors.New("audit used a different identity")
	}
	return nil
}
func (s *startupMock) VerifyRecords(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifySettlements(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyCheckpoints(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyAnnouncements(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyExitReviews(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyOwnershipTransfers(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyExitAllocations(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyGlobalIdentities(_ context.Context, _ ed25519.PublicKey, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyOperatorNetwork(_ context.Context, _ []byte, id, scope string) error {
	return s.check(id, scope)
}
func (s *startupMock) VerifyRegistryCases(_ context.Context, _ []byte, id, scope string) error {
	return s.check(id, scope)
}

func TestConfigure(t *testing.T) {
	fault, closeFault := errors.New("startup fault"), errors.New("close fault")
	now := func() time.Time { return time.Unix(1700000000, 0) }
	ring, _, err := globalidentity.LoadOrGenerate(filepath.Join(t.TempDir(), "keys"), true, now)
	if err != nil {
		t.Fatal(err)
	}
	key := new(identity.SigningKey)
	for _, tc := range []struct {
		name                                          string
		mode                                          startupMode
		explicit, allow, enable, quiet                bool
		signErr, ringErr, syncErr, auditErr, closeErr error
	}{
		{name: "automatic", allow: true},
		{name: "explicit", explicit: true, allow: true, enable: true, quiet: true},
		{name: "no generation", explicit: true, mode: existing, enable: true},
		{name: "implicit existing", mode: existing},
		{name: "disabled", explicit: true, ringErr: fault},
		{name: "provision only", mode: provision},
		{name: "signing key failure", signErr: fault, closeErr: closeFault},
		{name: "metadata sync failure", allow: true, syncErr: fault},
		{name: "audit failure", allow: true, auditErr: fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			opts := Options{Now: now}
			if !tc.quiet {
				opts.Logger = slog.New(slog.NewTextHandler(&out, nil))
			} else {
				opts.Now = nil
			}
			cfg := config.Config{DatabasePath: "data/registry.db", RegistryScope: "example:test", SigningKeyPath: "signing", GenerateSigningKey: true, GenerateGlobalIdentityVOPRFKey: tc.enable}
			path := filepath.Join("data", "registry-global-identity-voprf-keyring.json")
			if tc.explicit {
				cfg.GlobalIdentityVOPRFKeyRingPath = "custom"
				path = "custom"
			}
			db := &startupMock{syncErr: tc.syncErr, auditErr: tc.auditErr, closeErr: tc.closeErr}
			if tc.mode == existing {
				db.bound = &store.RegistryIdentity{}
			}
			sign := func(path string, allow bool) (*identity.SigningKey, bool, error) {
				if path != "signing" || allow != (tc.mode == firstOrRestart) {
					t.Fatal(path, allow)
				}
				return key, allow, tc.signErr
			}
			load := func(got string, allow bool, clock func() time.Time) (*globalidentity.KeyRing, bool, error) {
				if got != path || allow != tc.allow || clock == nil || tc.mode == provision {
					t.Fatal(got, allow)
				}
				return ring, allow, tc.ringErr
			}
			got, err := configure(t.Context(), db, cfg, opts, tc.mode, sign, load)
			if tc.signErr != nil || tc.ringErr != nil || tc.syncErr != nil || tc.auditErr != nil {
				if !errors.Is(err, fault) || got != nil || db.closed != 1 || out.Len() != 0 || errors.Is(err, closeFault) != (tc.closeErr != nil) {
					t.Fatal(got, err, db.closed, out.String())
				}
				return
			}
			if err != nil || got.SigningKey != key || db.revisions != 2 || db.closed != 0 || got.Service.FullVerificationRuns() != 1 {
				t.Fatal(err, db.revisions, db.closed)
			}
			if tc.mode == provision {
				if got.GlobalIdentityKeys != nil || db.metadata != nil {
					t.Fatal("provisioned unrelated keys")
				}
			} else if got.GlobalIdentityKeys != ring || len(db.metadata) != 1 || !bytes.Equal(db.metadata[0].PublicKey, ring.ActivePublicKey().PublicKey) {
				t.Fatal(db.metadata)
			}
			if strings.Contains(out.String(), "generated first-run") != (tc.mode == firstOrRestart && !tc.quiet) || strings.Contains(out.String(), "generated first global") != (tc.allow && !tc.quiet) {
				t.Fatal(out.String())
			}
		})
	}
}

func TestBootstrapRefusesInvalidConfiguration(t *testing.T) {
	ctx := t.Context()
	if _, err := Bootstrap(ctx, config.Config{}, Options{}); err == nil {
		t.Fatal("missing scope")
	}
	if _, err := InitializeProvisioned(ctx, config.Config{}, Options{}); err == nil {
		t.Fatal("missing scope")
	}
	cfg := config.Config{RegistryScope: "example:test", SigningKeyPath: t.TempDir()}
	if _, err := BootstrapExisting(ctx, cfg, Options{}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatal(err)
	}
}

func TestProvisionedStoreLifecycle(t *testing.T) {
	ctx := t.Context()
	cfg := config.Config{RegistryScope: "example:test", SigningKeyPath: filepath.Join(t.TempDir(), "key.pem"), DatabasePath: "registry.db"}
	fault := errors.New("store offline")
	db := &startupMock{}
	open := func(path string, expected *store.RegistryIdentity) (RuntimeStore, error) {
		if path != cfg.DatabasePath || expected != nil {
			t.Fatal(path, expected)
		}
		return db, nil
	}
	if _, err := initializeProvisioned(ctx, cfg, Options{}, open); err == nil || db.closed != 1 {
		t.Fatal(err, db.closed)
	}
	key, _, err := identity.LoadOrGenerate(cfg.SigningKeyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	db.closeErr = fault
	if id, err := initializeProvisioned(ctx, cfg, Options{}, open); !errors.Is(err, fault) || id != "" || db.closed != 2 {
		t.Fatal(id, err, db.closed)
	}
	db.closeErr = nil
	if id, err := initializeProvisioned(ctx, cfg, Options{}, open); err != nil || id != key.KeyID() || db.closed != 3 {
		t.Fatal(id, err, db.closed)
	}
	_, err = bootstrap(ctx, cfg, Options{}, existing, func(path string, expected *store.RegistryIdentity) (RuntimeStore, error) {
		if expected == nil || !expected.Matches(*db.bound) {
			t.Fatal(expected)
		}
		return nil, fault
	})
	if !errors.Is(err, fault) {
		t.Fatal(err)
	}
	cfg.DatabasePath = filepath.Join(cfg.SigningKeyPath, "unavailable")
	if _, err := BootstrapExisting(ctx, cfg, Options{}); err == nil {
		t.Fatal("opened missing database")
	}
	if _, err := Bootstrap(ctx, cfg, Options{}); err == nil {
		t.Fatal("created database inside key file")
	}
}
