package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/fssrepository/myscoutee-registry/registry/internal/keyfile"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

type SigningKey struct {
	privateKey       ed25519.PrivateKey
	publicKey        ed25519.PublicKey
	publicKeyDER     []byte
	encodedPublicKey string
	fingerprint      string
	keyID            string
}

func Load(path string) (*SigningKey, error) {
	contents, err := keyfile.Read(path, "registry signing key", 64*1024)
	if err != nil {
		return nil, err
	}
	return parseSigningKey(contents)
}

func parseSigningKey(contents []byte) (*SigningKey, error) {
	block, rest := pem.Decode(contents)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("registry signing key must be one PKCS#8 PRIVATE KEY PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse registry signing key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("registry signing key is not Ed25519")
	}
	return fromPrivateKey(privateKey)
}

func LoadOrGenerate(path string, allowGenerate bool) (*SigningKey, bool, error) {
	return keyfile.LoadOrGenerate(path, allowGenerate, "registry signing key is absent at %s and first-run generation is disabled", Load, func() (*SigningKey, error) {
		return generate(path, rand.Reader)
	})
}

func generate(path string, random io.Reader) (*SigningKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 registry signing key: %w", err)
	}
	return saveGeneratedKey(path, publicKey, privateKey, x509.MarshalPKCS8PrivateKey)
}

func saveGeneratedKey(path string, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey, marshal func(any) ([]byte, error)) (*SigningKey, error) {
	pkcs8, err := marshal(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal registry signing key: %w", err)
	}
	contents := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	key, err := signingKeyPair(publicKey, privateKey)
	if err != nil {
		return nil, err
	}
	if err := keyfile.Create(path, "registry signing key", ".registry-signing-key-*", contents); err != nil {
		return nil, err
	}
	return key, nil
}

func fromPrivateKey(privateKey ed25519.PrivateKey) (*SigningKey, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 signing key size")
	}
	return signingKeyPair(privateKey.Public().(ed25519.PublicKey), privateKey)
}

func signingKeyPair(publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) (*SigningKey, error) {
	encoded, der, err := protocol.EncodePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if !privateKey.Public().(ed25519.PublicKey).Equal(publicKey) {
		return nil, errors.New("generated registry public key mismatch")
	}
	return &SigningKey{
		privateKey:       append(ed25519.PrivateKey(nil), privateKey...),
		publicKey:        append(ed25519.PublicKey(nil), publicKey...),
		publicKeyDER:     append([]byte(nil), der...),
		encodedPublicKey: encoded,
		fingerprint:      protocol.PublicKeyFingerprint(der),
		keyID:            protocol.RegistryKeyID(der),
	}, nil
}

func (key *SigningKey) Sign(message []byte) []byte {
	return ed25519.Sign(key.privateKey, message)
}

func (key *SigningKey) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), key.publicKey...)
}

func (key *SigningKey) PublicKeyDER() []byte {
	return append([]byte(nil), key.publicKeyDER...)
}

func (key *SigningKey) EncodedPublicKey() string {
	return key.encodedPublicKey
}

func (key *SigningKey) Fingerprint() string {
	return key.fingerprint
}

func (key *SigningKey) KeyID() string {
	return key.keyID
}
