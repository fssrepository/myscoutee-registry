package config

import (
	"strings"
	"testing"
	"time"
)

func TestRegistryScopeIsExplicitAndValidated(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "")
	if _, err := Load(); err == nil {
		t.Fatalf("configuration must reject a missing registry scope")
	}

	t.Setenv("REGISTRY_SCOPE", "Example:Region")
	if _, err := Load(); err == nil {
		t.Fatalf("configuration must reject a non-canonical registry scope")
	}

	t.Setenv("REGISTRY_SCOPE", "example:region-a")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load explicit registry scope: %v", err)
	}
	if cfg.RegistryScope != "example:region-a" {
		t.Fatalf("registry scope = %q", cfg.RegistryScope)
	}
}

func TestValuationMultiplierIsExplicitlyBounded(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "example:region-a")
	t.Setenv("REGISTRY_VALUATION_MULTIPLIER_BASIS_POINTS", "37500")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load valuation multiplier: %v", err)
	}
	if cfg.ValuationMultiplierBasisPoints != 37_500 {
		t.Fatalf(
			"valuation multiplier = %d, want 37500",
			cfg.ValuationMultiplierBasisPoints,
		)
	}

	t.Setenv("REGISTRY_VALUATION_MULTIPLIER_BASIS_POINTS", "100001")
	if _, err := Load(); err == nil {
		t.Fatal("configuration accepted an unbounded valuation multiplier")
	}
}

func TestLoadRejectsInvalidRuntimeSettings(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "test:scope")
	for name, values := range map[string][]string{
		"SCOPE":       {".aa", "ab!", "a{z", strings.Repeat("a", 129)},
		"LISTEN_ADDR": {" "}, "DATABASE_PATH": {" "}, "SIGNING_KEY_PATH": {" "}, "GLOBAL_IDENTITY_VOPRF_KEYRING_PATH": {" "},
		"GENERATE_SIGNING_KEY": {"maybe"}, "GENERATE_GLOBAL_IDENTITY_VOPRF_KEY": {"nope"}, "DEMO_SEED": {"invalid"},
		"TIMESTAMP_SKEW": {"1", "0s"}, "CHECKPOINT_INTERVAL": {"bad", "-1s"}, "SHUTDOWN_TIMEOUT": {"bad", "0s"},
		"MAX_REQUEST_BODY_BYTES": {"many", "1023", "1048577"}, "VALUATION_MULTIPLIER_BASIS_POINTS": {"1.5", "999"},
	} {
		key := "REGISTRY_" + name
		for _, value := range values {
			t.Run(name+"/"+value, func(t *testing.T) {
				t.Setenv(key, value)
				if cfg, err := Load(); err == nil || !strings.Contains(err.Error(), key) || cfg != (Config{}) {
					t.Fatalf("invalid %s returned %v", key, err)
				}
			})
		}
	}
}

func TestRuntimeSettingsBoundariesAndDefaults(t *testing.T) {
	scope := "9z0.a_b-c:" + strings.Repeat("x", 118)
	t.Setenv("REGISTRY_SCOPE", " "+scope+" ")
	t.Setenv("REGISTRY_GENERATE_SIGNING_KEY", " false ")
	t.Setenv("REGISTRY_GENERATE_GLOBAL_IDENTITY_VOPRF_KEY", " ")
	t.Setenv("REGISTRY_DEMO_SEED", "true")
	t.Setenv("REGISTRY_TIMESTAMP_SKEW", " 90s ")
	t.Setenv("REGISTRY_CHECKPOINT_INTERVAL", " ")
	t.Setenv("REGISTRY_SHUTDOWN_TIMEOUT", "1s")
	t.Setenv("REGISTRY_VALUATION_MULTIPLIER_BASIS_POINTS", " ")
	for raw, want := range map[string]int64{"1024": 1024, " 1048576 ": 1048576, " ": 65536} {
		t.Setenv("REGISTRY_MAX_REQUEST_BODY_BYTES", raw)
		cfg, err := Load()
		if err != nil || cfg.RegistryScope != scope || cfg.GenerateSigningKey || !cfg.GenerateGlobalIdentityVOPRFKey || !cfg.DemoSeedEnabled ||
			cfg.TimestampSkew != 90*time.Second || cfg.CheckpointInterval != time.Minute || cfg.ShutdownTimeout != time.Second || cfg.MaxRequestBodyBytes != want {
			t.Fatalf("settings for %q: %+v, %v", raw, cfg, err)
		}
	}
}
