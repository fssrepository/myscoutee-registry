package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/config"
	"github.com/fssrepository/myscoutee-registry/registry/globalidentity"
	"github.com/fssrepository/myscoutee-registry/registry/identity"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
	"github.com/fssrepository/myscoutee-registry/registry/service"
	"github.com/fssrepository/myscoutee-registry/registry/store"
	"github.com/fssrepository/myscoutee-registry/registry/store/sqlite"
)

type Options struct {
	Now    func() time.Time
	NewID  func(prefix string) (string, error)
	Logger *slog.Logger
}

type Runtime struct {
	Store              RuntimeStore
	Service            *service.Service
	SigningKey         *identity.SigningKey
	GlobalIdentityKeys *globalidentity.KeyRing
}

type startupMode int

const (
	firstOrRestart startupMode = iota
	existing
	provision
)

func Bootstrap(ctx context.Context, cfg config.Config, options Options) (*Runtime, error) {
	return bootstrap(ctx, cfg, options, firstOrRestart, openStore)
}

// BootstrapExisting is the only bootstrap path used by operational CLI
// commands. It refuses to create a database, directory, signing key, or
// registry identity when a path is missing or points at pristine state.
func BootstrapExisting(ctx context.Context, cfg config.Config, options Options) (*Runtime, error) {
	return bootstrap(ctx, cfg, options, existing, openStore)
}

func InitializeProvisioned(ctx context.Context, cfg config.Config, options Options) (string, error) {
	return initializeProvisioned(ctx, cfg, options, openStore)
}

func initializeProvisioned(ctx context.Context, cfg config.Config, options Options, open storeOpener) (string, error) {
	if cfg.GenerateSigningKey {
		return "", errors.New("one-shot provisioned-key initialization requires REGISTRY_GENERATE_SIGNING_KEY=false")
	}
	runtime, err := bootstrap(ctx, cfg, options, provision, open)
	if err != nil {
		return "", err
	}
	if err := runtime.Close(); err != nil {
		return "", fmt.Errorf("close provisioned registry: %w", err)
	}
	return runtime.SigningKey.KeyID(), nil
}

func binding(scope string, key *identity.SigningKey) store.RegistryIdentity {
	return store.RegistryIdentity{ProtocolVersion: protocol.Version, RegistryScope: scope,
		RegistryKeyID: key.KeyID(), PublicKeyDER: key.PublicKeyDER()}
}

type identityStore interface {
	RegistryIdentity(context.Context) (*store.RegistryIdentity, error)
	PersistentStateIsPristine(context.Context) (bool, error)
	EnsureRegistryIdentity(context.Context, store.RegistryIdentity) error
}

type keyLoader func(string, bool) (*identity.SigningKey, bool, error)

func bindIdentity(ctx context.Context, db identityStore, cfg config.Config, now func() time.Time,
	requireExisting, provisioned bool, load keyLoader,
) (*identity.SigningKey, bool, error) {
	persisted, err := db.RegistryIdentity(ctx)
	if err != nil {
		return nil, false, err
	}
	if persisted == nil {
		pristine, err := db.PersistentStateIsPristine(ctx)
		if err != nil {
			return nil, false, err
		}
		if !pristine {
			return nil, false, fmt.Errorf("%w: durable records exist without a registry identity", store.ErrInconsistentState)
		}
		if requireExisting {
			return nil, false, errors.New("registry database has no initialized identity; run the explicit initialize command")
		}
	}
	// Only a pristine first start may create a signing key. An existing key
	// requires explicit provisioning if the database has been lost.
	key, generated, err := load(cfg.SigningKeyPath, cfg.GenerateSigningKey && persisted == nil && !provisioned)
	if err != nil {
		return nil, false, err
	}
	if provisioned && generated {
		return nil, false, errors.New("provisioned-key initialization must never generate a signing key")
	}
	if persisted == nil && !generated && !provisioned {
		return nil, false, errors.New("an existing registry signing key cannot initialize a pristine database during ordinary server startup; restore the database or run the explicit one-shot initialize command")
	}
	expected := binding(cfg.RegistryScope, key)
	expected.CreatedAt = now().UTC().Truncate(time.Second).Format(time.RFC3339)
	if err := db.EnsureRegistryIdentity(ctx, expected); err != nil {
		return nil, false, err
	}
	return key, generated, nil
}

type storeOpener func(string, *store.RegistryIdentity) (RuntimeStore, error)

func openStore(path string, expected *store.RegistryIdentity) (RuntimeStore, error) {
	if expected != nil {
		return sqlite.OpenMatching(path, *expected)
	}
	return sqlite.Open(path)
}

func bootstrap(ctx context.Context, cfg config.Config, options Options, mode startupMode, open storeOpener) (*Runtime, error) {
	if !protocol.IsRegistryScope(cfg.RegistryScope) {
		return nil, errors.New("REGISTRY_SCOPE is required and must contain a valid explicit registry scope")
	}
	var expected *store.RegistryIdentity
	if mode == existing {
		key, loadErr := identity.Load(cfg.SigningKeyPath)
		if errors.Is(loadErr, os.ErrNotExist) {
			return nil, fmt.Errorf("registry signing key does not exist: %s", cfg.SigningKeyPath)
		}
		if loadErr != nil {
			return nil, fmt.Errorf("load existing registry signing key: %w", loadErr)
		}
		id := binding(cfg.RegistryScope, key)
		expected = &id
		cfg.GenerateSigningKey = false
	}
	db, err := open(cfg.DatabasePath, expected)
	if err != nil {
		return nil, err
	}
	return configure(ctx, db, cfg, options, mode, identity.LoadOrGenerate, globalidentity.LoadOrGenerate)
}

// RuntimeStore supports registry startup, request handling and the optional demo seed.
type RuntimeStore interface {
	DemoStore
	store.Store
	PersistentStateIsPristine(context.Context) (bool, error)
	EnsureGlobalIdentityVOPRFKeys(context.Context, []store.GlobalIdentityVOPRFKey) error
}

// DemoStore supplies the durable seed marker and its verification reads.
type DemoStore interface {
	LedgerHead(context.Context) (store.LedgerHead, error)
	BeginDemoSeed(context.Context, string, string, string, string) (bool, error)
	CompleteDemoSeed(context.Context, string, string, string, string, sqlite.DemoSeedExpectedState) error
	HasQualifiedMAU(context.Context, string, string) (bool, error)
}

type ringLoader func(string, bool, func() time.Time) (*globalidentity.KeyRing, bool, error)

func configure(ctx context.Context, registryStore RuntimeStore, cfg config.Config, options Options,
	mode startupMode, load keyLoader, loadRing ringLoader,
) (_ *Runtime, err error) {
	defer func() {
		if err != nil {
			if closeErr := registryStore.Close(); closeErr != nil {
				err = fmt.Errorf("%w (also close registry database: %w)", err, closeErr)
			}
		}
	}()
	now := options.Now
	if now == nil {
		now = time.Now
	}
	signingKey, generated, err := bindIdentity(ctx, registryStore, cfg, now, mode == existing, mode == provision, load)
	if err != nil {
		return nil, err
	}

	var globalIdentityKeys *globalidentity.KeyRing
	var globalIdentityKeyGenerated bool
	globalIdentityKeyPath := cfg.GlobalIdentityVOPRFKeyRingPath
	if mode != provision {
		implicit := globalIdentityKeyPath == ""
		if implicit {
			globalIdentityKeyPath = filepath.Join(filepath.Dir(cfg.DatabasePath), "registry-global-identity-voprf-keyring.json")
		}
		globalIdentityKeys, globalIdentityKeyGenerated, err = loadRing(globalIdentityKeyPath,
			mode != existing && (implicit || cfg.GenerateGlobalIdentityVOPRFKey), now)
		if err != nil {
			return nil, err
		}
		keys := globalIdentityKeys.PublicKeys()
		metadata := make([]store.GlobalIdentityVOPRFKey, len(keys))
		for i, key := range keys {
			metadata[i] = store.GlobalIdentityVOPRFKey{KeyVersion: key.Version, Suite: key.Suite, PublicKey: key.PublicKey, ActivatedAt: key.ActivatedAt}
		}
		if err := registryStore.EnsureGlobalIdentityVOPRFKeys(ctx, metadata); err != nil {
			return nil, err
		}
	}

	registryService := service.New(registryStore, signingKey, service.Options{
		TimestampSkew:                  cfg.TimestampSkew,
		RegistryScope:                  cfg.RegistryScope,
		ValuationMultiplierBasisPoints: cfg.ValuationMultiplierBasisPoints,
		GlobalIdentityKeys:             globalIdentityKeys,
		Now:                            now,
		NewID:                          options.NewID,
		Logger:                         options.Logger,
	})
	if err := registryService.VerifyState(ctx); err != nil {
		return nil, err
	}
	if generated && options.Logger != nil {
		options.Logger.Info(
			"generated first-run registry signing key",
			"registry_key_id", signingKey.KeyID(),
			"path", cfg.SigningKeyPath,
		)
	}
	if globalIdentityKeyGenerated && options.Logger != nil {
		options.Logger.Info(
			"generated first global identity VOPRF key",
			"path", globalIdentityKeyPath,
			"key_version",
			globalIdentityKeys.ActivePublicKey().Version,
		)
	}

	return &Runtime{
		Store:              registryStore,
		Service:            registryService,
		SigningKey:         signingKey,
		GlobalIdentityKeys: globalIdentityKeys,
	}, nil
}

func (runtime *Runtime) Close() error {
	return runtime.Store.Close()
}
