package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/config"
	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/store"
)

type stubIdentityStore struct {
	persisted                   *store.RegistryIdentity
	pristine                    bool
	readErr, stateErr, writeErr error
	written                     *store.RegistryIdentity
}

func (s *stubIdentityStore) RegistryIdentity(context.Context) (*store.RegistryIdentity, error) {
	return s.persisted, s.readErr
}
func (s *stubIdentityStore) PersistentStateIsPristine(context.Context) (bool, error) {
	return s.pristine, s.stateErr
}
func (s *stubIdentityStore) EnsureRegistryIdentity(_ context.Context, id store.RegistryIdentity) error {
	s.written = &id
	return s.writeErr
}

func TestBindIdentity(t *testing.T) {
	fault := errors.New("unavailable")
	existing := &store.RegistryIdentity{}
	for _, tc := range []struct {
		name                                                     string
		db                                                       stubIdentityStore
		requireExisting, provisioned, disabled, allow, generated bool
		loadErr, wantErr                                         error
		fail, skipLoad, write                                    bool
	}{
		{name: "first start", db: stubIdentityStore{pristine: true}, allow: true, generated: true, write: true},
		{name: "generation disabled", db: stubIdentityStore{pristine: true}, disabled: true, loadErr: fault, wantErr: fault},
		{name: "restart", db: stubIdentityStore{persisted: existing, stateErr: fault}, write: true},
		{name: "missing key", db: stubIdentityStore{persisted: existing}, loadErr: fault, wantErr: fault},
		{name: "replacement", db: stubIdentityStore{persisted: existing}, write: true, wantErr: store.ErrRegistryKeyMismatch},
		{name: "lost database", db: stubIdentityStore{pristine: true}, allow: true, fail: true},
		{name: "lost database without generation", db: stubIdentityStore{pristine: true}, disabled: true, fail: true},
		{name: "explicit initialization", db: stubIdentityStore{pristine: true}, provisioned: true, disabled: true, write: true},
		{name: "generated during provisioning", db: stubIdentityStore{pristine: true}, provisioned: true, disabled: true, generated: true, fail: true},
		{name: "uninitialized operational command", db: stubIdentityStore{pristine: true}, requireExisting: true, fail: true, skipLoad: true},
		{name: "orphan records", wantErr: store.ErrInconsistentState, skipLoad: true},
		{name: "cannot read identity", db: stubIdentityStore{readErr: fault}, wantErr: fault, skipLoad: true},
		{name: "cannot check state", db: stubIdentityStore{stateErr: fault}, wantErr: fault, skipLoad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{RegistryScope: "example:test-primary", SigningKeyPath: "key", GenerateSigningKey: !tc.disabled}
			if tc.write {
				tc.db.writeErr = tc.wantErr
			}
			key := new(identity.SigningKey)
			calls := 0
			load := func(path string, allow bool) (*identity.SigningKey, bool, error) {
				calls++
				if path != "key" || allow != tc.allow {
					t.Fatalf("load(%q, %t)", path, allow)
				}
				return key, tc.generated, tc.loadErr
			}
			now := func() time.Time { return time.Unix(1, 123) }
			got, generated, err := bindIdentity(t.Context(), &tc.db, cfg, now, tc.requireExisting, tc.provisioned, load)
			if tc.fail && err == nil || !tc.fail && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error %v, want %v", err, tc.wantErr)
			}
			if calls > 1 || (calls == 0) != tc.skipLoad || (tc.db.written != nil) != tc.write {
				t.Fatalf("loads %d, write %+v", calls, tc.db.written)
			}
			if w := tc.db.written; w != nil && (w.RegistryScope != cfg.RegistryScope || w.CreatedAt != "1970-01-01T00:00:01Z") {
				t.Fatalf("identity %+v", w)
			}
			if err == nil && (got != key || generated != tc.generated) {
				t.Fatal("unexpected key or generation status")
			}
			if err != nil && (got != nil || generated) {
				t.Fatal("failed startup returned a key")
			}
		})
	}
}
