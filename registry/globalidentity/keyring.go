package globalidentity

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/cloudflare/circl/oprf"
	"github.com/fssrepository/myscoutee-registry/registry/internal/keyfile"
)

const (
	SuiteName = "P256-SHA256"
	ModeName  = "VOPRF"

	keySeedSize    = 32
	maxKeyRingSize = 64 * 1024
)

var deriveInfo = []byte("myscoutee-global-identity-v1")

type PublicKey struct {
	Version     int64
	Suite       string
	PublicKey   []byte
	ActivatedAt string
	Active      bool
}

type KeyRing struct {
	activeVersion int64
	keys          map[int64]*keyVersion
}

type keyVersion struct {
	public     PublicKey
	privateKey *oprf.PrivateKey
}

type persistedKeyRing struct {
	ActiveVersion int64          `json:"active_version"`
	Keys          []persistedKey `json:"keys"`
}

type persistedKey struct {
	Version     int64  `json:"version"`
	Seed        string `json:"seed"`
	ActivatedAt string `json:"activated_at"`
}

// MarshalText rejects years that the persisted RFC3339 reader cannot load.
func activationTime(now func() time.Time) (string, error) {
	if now == nil {
		now = time.Now
	}
	text, err := now().UTC().Truncate(time.Second).MarshalText()
	if err != nil {
		return "", fmt.Errorf("invalid global identity activation time: %w", err)
	}
	return string(text), nil
}

func LoadOrGenerate(
	path string,
	allowGenerate bool,
	now func() time.Time,
) (*KeyRing, bool, error) {
	return keyfile.LoadOrGenerate(path, allowGenerate,
		"global identity VOPRF keyring is absent at %s and generation is disabled", Load,
		func() (*KeyRing, error) {
			var persisted persistedKeyRing
			if err := persisted.appendVersion(now, rand.Reader); err != nil {
				return nil, err
			}
			if err := writeKeyRing(path, persisted, true); err != nil {
				return nil, err
			}
			return Load(path)
		})
}

func (persisted *persistedKeyRing) appendVersion(now func() time.Time, random io.Reader) error {
	activatedAt, err := activationTime(now)
	if err != nil {
		return err
	}
	seed := make([]byte, keySeedSize)
	defer clearBytes(seed)
	if _, err := io.ReadFull(random, seed); err != nil {
		return fmt.Errorf("generate global identity VOPRF seed: %w", err)
	}
	// parseKeyRing enforces consecutive versions starting at one.
	persisted.ActiveVersion = int64(len(persisted.Keys)) + 1
	persisted.Keys = append(persisted.Keys, persistedKey{Version: persisted.ActiveVersion, Seed: base64.StdEncoding.EncodeToString(seed), ActivatedAt: activatedAt})
	return nil
}

func Load(path string) (*KeyRing, error) {
	persisted, err := readPersistedKeyRing(path)
	if err != nil {
		return nil, err
	}
	return parseKeyRing(persisted)
}

func readPersistedKeyRing(path string) (persistedKeyRing, error) {
	contents, err := keyfile.Read(path, "global identity VOPRF keyring", maxKeyRingSize)
	if err != nil {
		return persistedKeyRing{}, err
	}
	var persisted persistedKeyRing
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&persisted); err != nil {
		return persistedKeyRing{},
			fmt.Errorf("decode global identity VOPRF keyring: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return persistedKeyRing{}, errors.New(
			"global identity VOPRF keyring must contain one JSON object",
		)
	}
	return persisted, nil
}

// Rotate appends a fresh key version and atomically changes the active
// version. Older key versions remain available so deployments can evaluate
// both old and new commitments during an explicit correction.
func Rotate(path string, now func() time.Time) (PublicKey, error) {
	persisted, err := readPersistedKeyRing(path)
	if err != nil {
		return PublicKey{}, err
	}
	if _, err := parseKeyRing(persisted); err != nil {
		return PublicKey{}, err
	}
	if err := persisted.appendVersion(now, rand.Reader); err != nil {
		return PublicKey{}, err
	}
	if err := writeKeyRing(path, persisted, false); err != nil {
		return PublicKey{}, err
	}
	return loadRotation(path, persisted.ActiveVersion)
}

func loadRotation(path string, nextVersion int64) (PublicKey, error) {
	rotated, err := Load(path)
	if err != nil {
		return PublicKey{}, err
	}
	key, ok := rotated.PublicKey(nextVersion)
	if !ok {
		return PublicKey{}, errors.New("rotated VOPRF key is unavailable")
	}
	return key, nil
}

func (ring *KeyRing) ActivePublicKey() PublicKey {
	key := ring.keys[ring.activeVersion]
	result := key.public
	result.PublicKey = append([]byte(nil), result.PublicKey...)
	return result
}

func (ring *KeyRing) PublicKey(version int64) (PublicKey, bool) {
	key, ok := ring.keys[version]
	if !ok {
		return PublicKey{}, false
	}
	result := key.public
	result.PublicKey = append([]byte(nil), result.PublicKey...)
	return result, true
}

func (ring *KeyRing) PublicKeys() []PublicKey {
	keys := make([]PublicKey, 0, len(ring.keys))
	for _, key := range ring.keys {
		public := key.public
		public.PublicKey = append([]byte(nil), public.PublicKey...)
		keys = append(keys, public)
	}
	sort.Slice(keys, func(left, right int) bool {
		return keys[left].Version < keys[right].Version
	})
	return keys
}

func (ring *KeyRing) Evaluate(
	version int64,
	blindedElement []byte,
) (publicKey []byte, evaluatedElement []byte, proof []byte, err error) {
	key, ok := ring.keys[version]
	if !ok {
		return nil, nil, nil, errors.New("global identity VOPRF key version is unavailable")
	}
	suite := oprf.SuiteP256
	element := suite.Group().NewElement()
	if err := element.UnmarshalBinary(blindedElement); err != nil ||
		element.IsIdentity() {
		return nil, nil, nil, errors.New("blinded VOPRF element is invalid")
	}
	server := oprf.NewVerifiableServer(suite, key.privateKey)
	return evaluateElement(key.public.PublicKey, element, server.Evaluate)
}

func evaluateElement(public []byte, element oprf.Blinded, evaluate func(*oprf.EvaluationRequest) (*oprf.Evaluation, error)) ([]byte, []byte, []byte, error) {
	evaluation, err := evaluate(&oprf.EvaluationRequest{
		Elements: []oprf.Blinded{element},
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("evaluate blinded VOPRF element: %w", err)
	}
	if evaluation == nil || len(evaluation.Elements) != 1 || evaluation.Elements[0] == nil || evaluation.Proof == nil {
		return nil, nil, nil, errors.New("VOPRF evaluation result is incomplete")
	}
	return encodeEvaluation(public, evaluation.Elements[0].MarshalBinaryCompress, evaluation.Proof.MarshalBinary)
}

func encodeEvaluation(public []byte, encodeElement, encodeProof func() ([]byte, error)) ([]byte, []byte, []byte, error) {
	evaluated, err := encodeElement()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode evaluated VOPRF element: %w", err)
	}
	encodedProof, err := encodeProof()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode VOPRF DLEQ proof: %w", err)
	}
	if len(public) != 33 ||
		len(evaluated) != 33 ||
		len(encodedProof) != 64 {
		return nil, nil, nil,
			errors.New("VOPRF evaluation has a non-canonical encoded length")
	}
	return append([]byte(nil), public...),
		evaluated,
		encodedProof,
		nil
}

func parseKeyRing(persisted persistedKeyRing) (*KeyRing, error) {
	return parseKeyRingWith(persisted, oprf.DeriveKey, (*oprf.PublicKey).MarshalBinary)
}

func parseKeyRingWith(persisted persistedKeyRing,
	derive func(oprf.Suite, oprf.Mode, []byte, []byte) (*oprf.PrivateKey, error),
	encode func(*oprf.PublicKey) ([]byte, error),
) (*KeyRing, error) {
	if persisted.ActiveVersion < 1 || len(persisted.Keys) == 0 {
		return nil, errors.New("global identity VOPRF keyring is empty")
	}
	ring := &KeyRing{
		activeVersion: persisted.ActiveVersion,
		keys:          make(map[int64]*keyVersion, len(persisted.Keys)),
	}
	for index, item := range persisted.Keys {
		if item.Version != int64(index+1) {
			return nil, errors.New(
				"global identity VOPRF key versions must be consecutive from one",
			)
		}
		if _, err := time.Parse(time.RFC3339, item.ActivatedAt); err != nil {
			return nil, errors.New(
				"global identity VOPRF key has an invalid activated_at",
			)
		}
		seed, err := base64.StdEncoding.Strict().DecodeString(item.Seed)
		if err != nil || len(seed) != keySeedSize ||
			base64.StdEncoding.EncodeToString(seed) != item.Seed {
			return nil, errors.New(
				"global identity VOPRF seed must be canonical padded base64",
			)
		}
		privateKey, err := derive(
			oprf.SuiteP256,
			oprf.VerifiableMode,
			seed,
			deriveInfo,
		)
		clearBytes(seed)
		if err != nil {
			return nil, fmt.Errorf("derive global identity VOPRF key %d: %w", item.Version, err)
		}
		publicKey, err := encode(privateKey.Public())
		if err != nil {
			return nil, fmt.Errorf("encode global identity VOPRF public key %d: %w", item.Version, err)
		}
		if len(publicKey) != 33 {
			return nil, errors.New(
				"global identity VOPRF public key is not compressed SEC1",
			)
		}
		ring.keys[item.Version] = &keyVersion{
			privateKey: privateKey,
			public: PublicKey{
				Version:     item.Version,
				Suite:       SuiteName,
				PublicKey:   publicKey,
				ActivatedAt: item.ActivatedAt,
				Active:      item.Version == persisted.ActiveVersion,
			},
		}
	}
	if _, ok := ring.keys[persisted.ActiveVersion]; !ok {
		return nil, errors.New("active global identity VOPRF key is missing")
	}
	return ring, nil
}

func writeKeyRing(path string, persisted persistedKeyRing, exclusive bool) error {
	return publishKeyRing(path, persisted, exclusive, json.MarshalIndent)
}

func publishKeyRing(path string, persisted persistedKeyRing, exclusive bool, marshal func(any, string, string) ([]byte, error)) error {
	contents, err := marshal(persisted, "", "  ")
	if err != nil {
		return fmt.Errorf("encode global identity VOPRF keyring: %w", err)
	}
	contents = append(contents, '\n')
	if len(contents) > maxKeyRingSize {
		return fmt.Errorf("global identity VOPRF keyring exceeds %d bytes", maxKeyRingSize)
	}
	const label = "global identity VOPRF keyring"
	const pattern = ".global-identity-voprf-*"
	if exclusive {
		return keyfile.Create(path, label, pattern, contents)
	}
	return keyfile.Replace(path, label, pattern, contents)
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
