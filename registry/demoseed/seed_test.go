package demoseed

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fssrepository/myscoutee-registry/registry/app"
	"github.com/fssrepository/myscoutee-registry/registry/config"
)

func TestSeedFailsClosedWithoutDedicatedDemoConfiguration(t *testing.T) {
	t.Parallel()

	cfg := demoConfig(t)
	cfg.DemoSeedEnabled = false
	if _, err := Seed(context.Background(), cfg, nil); err == nil {
		t.Fatal("seed unexpectedly accepted a disabled demo guard")
	}

	cfg = demoConfig(t)
	cfg.RegistryScope = "production:myscoutee"
	if _, err := Seed(context.Background(), cfg, nil); err == nil {
		t.Fatal("seed unexpectedly accepted a production scope")
	}

	cfg = demoConfig(t)
	cfg.DatabasePath = filepath.Join(t.TempDir(), "registry.db")
	if _, err := Seed(context.Background(), cfg, nil); err == nil {
		t.Fatal("seed unexpectedly accepted a non-demo database path")
	}
}

func demoConfig(t *testing.T) config.Config {
	t.Helper()
	directory := t.TempDir()
	return config.Config{
		ListenAddress:      "127.0.0.1:0",
		RegistryScope:      "demo:myscoutee",
		DatabasePath:       filepath.Join(directory, "registry-demo.db"),
		SigningKeyPath:     filepath.Join(directory, "registry-demo-signing-key.pem"),
		GenerateSigningKey: true,
		GlobalIdentityVOPRFKeyRingPath: filepath.Join(
			directory,
			"registry-demo-global-identity-voprf-keyring.json",
		),
		GenerateGlobalIdentityVOPRFKey: true,
		DemoSeedEnabled:                true,
		TimestampSkew:                  5 * time.Minute,
		MaxRequestBodyBytes:            64 * 1024,
		CheckpointInterval:             time.Minute,
		ShutdownTimeout:                5 * time.Second,
		HealthcheckURL:                 "http://127.0.0.1/healthz",
	}
}

type seedOpenMock struct {
	app.RuntimeStore
	closed bool
}

func (m *seedOpenMock) BeginDemoSeed(context.Context, string, string, string, string) (bool, error) {
	return false, errUnavailable
}
func (m *seedOpenMock) Close() error { m.closed = true; return nil }

func TestSeedAndRefreshLifecycle(t *testing.T) {
	ctx, cfg := t.Context(), demoConfig(t)
	now := time.Date(2026, 1, 1, 0, 15, 0, 123, time.FixedZone("local", 3600))
	cfg.SigningKeyPath = "production.pem"
	if _, err := RefreshQualifiedMAU(ctx, cfg, nil, now); err == nil {
		t.Fatal("non-demo signing key accepted")
	}
	cfg = demoConfig(t)
	for _, refreshOnly := range []bool{false, true} {
		for _, unavailable := range []bool{false, true} {
			db := &seedOpenMock{}
			open := func(_ context.Context, got config.Config, o app.Options) (*app.Runtime, error) {
				if got.RegistryScope != cfg.RegistryScope {
					t.Fatal(got)
				}
				if refreshOnly {
					if o.NewID != nil || o.Now() != now.UTC().Truncate(time.Second) {
						t.Fatal(o.Now())
					}
				} else {
					if o.Now() != seedTime {
						t.Fatal(o.Now())
					}
					for i, prefix := range []string{"dep_", "opa_", "dep_"} {
						id, err := o.NewID(prefix)
						if err != nil || id != deterministicID(prefix, int64(1+i/2)) {
							t.Fatal(id, err)
						}
					}
				}
				if unavailable {
					return nil, errUnavailable
				}
				return &app.Runtime{Store: db}, nil
			}
			var err error
			if refreshOnly {
				_, err = refresh(ctx, cfg, nil, now, open)
			} else {
				_, err = seed(ctx, cfg, nil, open)
			}
			if !errors.Is(err, errUnavailable) || db.closed == unavailable {
				t.Fatal(refreshOnly, unavailable, db.closed, err)
			}
		}
	}
}
