package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

func TestLoadRejectsSymlinkAndBroadPermissions(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	target := filepath.Join(directory, "target.pem")
	if _, generated, err := LoadOrGenerate(target, true); err != nil {
		t.Fatalf("generate target signing key: %v", err)
	} else if !generated {
		t.Fatalf("first key load should generate a key")
	}

	link := filepath.Join(directory, "link.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create signing-key symlink: %v", err)
	}
	if _, err := Load(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatalf("broaden signing-key permissions: %v", err)
	}
	if _, err := Load(target); err == nil || !strings.Contains(err.Error(), "group or other") {
		t.Fatalf("expected broad-permission rejection, got %v", err)
	}
}

func TestLoadOrGenerateIsStableAndGenerationCanBeDisabled(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "registry.pem")
	first, generated, err := LoadOrGenerate(path, true)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if !generated {
		t.Fatalf("first load must report generation")
	}
	second, generated, err := LoadOrGenerate(path, true)
	if err != nil {
		t.Fatalf("reload signing key: %v", err)
	}
	if generated {
		t.Fatalf("reload must not generate a replacement key")
	}
	if first.KeyID() != second.KeyID() {
		t.Fatalf("key ID changed across reload: %s != %s", first.KeyID(), second.KeyID())
	}

	missingPath := filepath.Join(t.TempDir(), "absent.pem")
	if _, _, err := LoadOrGenerate(missingPath, false); err == nil {
		t.Fatalf("disabled first-run generation must reject a missing key")
	}
}

func TestSigningKeyEncodingAndOwnership(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	other, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	encode := func(key any) []byte {
		data, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data})
	}
	valid := encode(private)
	for name, contents := range map[string][]byte{
		"empty": nil, "public": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("bad")}),
		"multiple blocks": append(encode(private), valid...), "damaged": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("bad")}),
		"wrong type": encode(other),
	} {
		t.Run(name, func(t *testing.T) {
			if key, err := parseSigningKey(contents); key != nil || err == nil {
				t.Fatal("invalid signing key accepted")
			}
		})
	}
	key, err := parseSigningKey(valid)
	if err != nil {
		t.Fatal(err)
	}
	public, der, err := protocol.ParsePublicKey(key.EncodedPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	key.PublicKey()[0] ^= 1
	key.PublicKeyDER()[0] ^= 1
	if !key.PublicKey().Equal(public) || key.Fingerprint() != protocol.PublicKeyFingerprint(der) ||
		key.KeyID() != protocol.RegistryKeyID(key.PublicKeyDER()) {
		t.Fatal("public key metadata changed through an exported slice")
	}
	message := []byte("test")
	if !ed25519.Verify(public, message, key.Sign(message)) {
		t.Fatal("signature failed verification")
	}
}

func TestSigningKeyGenerationErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.pem")
	if key, err := fromPrivateKey(nil); err == nil || key != nil {
		t.Fatal("missing private key accepted")
	}
	if key, err := generate(path, iotest.ErrReader(io.ErrUnexpectedEOF)); key != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if key, err := generate(path, strings.NewReader(strings.Repeat("x", ed25519.SeedSize))); key != nil || !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if key, created, err := LoadOrGenerate(path, true); key != nil || created || err == nil {
		t.Fatal(created, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "existing" {
		t.Fatal("replaced existing key", err)
	}
}

func TestInvalidGeneratedPairIsNeverPublished(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.pem")
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	if key, err := saveGeneratedKey(path, private.Public().(ed25519.PublicKey), private, func(any) ([]byte, error) { return nil, io.ErrUnexpectedEOF }); key != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	for _, public := range []ed25519.PublicKey{nil, make(ed25519.PublicKey, ed25519.PublicKeySize)} {
		if key, err := saveGeneratedKey(path, public, private, x509.MarshalPKCS8PrivateKey); key != nil || err == nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
