package globalidentity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnreadableKeyRingNeverReplacesThePreviousFile(t *testing.T) {
	for _, tc := range []string{"oversize", "invalid activation date"} {
		t.Run(tc, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keys.json")
			if _, _, err := LoadOrGenerate(path, true, nil); err != nil {
				t.Fatal(err)
			}
			previous, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "oversize":
				ring, err := readPersistedKeyRing(path)
				if err != nil {
					t.Fatal(err)
				}
				for version := int64(2); version <= 600; version++ {
					item := ring.Keys[0]
					item.Version = version
					ring.Keys = append(ring.Keys, item)
				}
				ring.ActiveVersion = 600
				if err := writeKeyRing(path, ring, false); err == nil {
					t.Error("allowed a file larger than the reader accepts")
				}
			case "invalid activation date":
				if _, err := Rotate(path, func() time.Time { return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }); err == nil {
					t.Error("allowed a non-RFC3339 activation date")
				}
			}
			current, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(current, previous) {
				t.Error("rejected update replaced the original file", err)
			}
			if _, err := Load(path); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestKeyRingGenerationKeepsConcurrentWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "keys.json")
	if _, created, err := LoadOrGenerate(path, false, nil); err == nil || created {
		t.Fatal(created, err)
	}
	if _, err := Rotate(path, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var first PublicKey
	// Another initializer finishes between the existence check and publication.
	ring, created, err := LoadOrGenerate(path, true, func() time.Time {
		other, won, err := LoadOrGenerate(path, true, nil)
		if err != nil || !won {
			t.Fatal(won, err)
		}
		first = other.ActivePublicKey()
		return time.Now()
	})
	if err != nil || created || !bytes.Equal(first.PublicKey, ring.ActivePublicKey().PublicKey) {
		t.Fatal("did not load the first published file", err)
	}
	if next, err := Rotate(path, nil); err != nil || next.Version != 2 {
		t.Fatal(err)
	}
	if items, err := os.ReadDir(filepath.Dir(path)); err != nil || len(items) != 1 {
		t.Fatal("temporary files", err)
	}
}

func TestPersistedKeyRingRequiresPrivateRegularFile(t *testing.T) {
	for _, kind := range []string{"link", "directory", "public", "removed"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "keys")
			if _, _, err := LoadOrGenerate(path, true, nil); err != nil {
				t.Fatal(err)
			}
			_, err := Rotate(path, func() time.Time {
				switch kind {
				case "link":
					other := filepath.Join(dir, "other")
					if err := os.Rename(path, other); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(other, path); err != nil {
						t.Fatal(err)
					}
				case "directory", "removed":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if kind == "directory" {
						if err := os.Mkdir(path, 0700); err != nil {
							t.Fatal(err)
						}
					}
				case "public":
					if err := os.Chmod(path, 0644); err != nil {
						t.Fatal(err)
					}
				}
				return time.Now()
			})
			if err == nil {
				t.Fatal("rotation accepted changed destination")
			}
			if _, err := Load(path); err == nil {
				t.Fatal("loaded invalid destination")
			}
		})
	}
}

func TestInvalidPersistedKeyRingDoesNotTriggerGeneration(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"too large", strings.Repeat(" ", 64*1024+1)}, {"unknown field", `{"invalid":1}`}, {"second object", "{} {}"},
		{"no active version", "{}"}, {"empty keys", `{"active_version":1}`},
		{"skipped version", `{"active_version":1,"keys":[{"version":2}]}`},
		{"missing timestamp", `{"active_version":1,"keys":[{"version":1}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keys")
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, created, err := LoadOrGenerate(path, true, nil); err == nil || created {
				t.Fatal(created, err)
			}
			if _, err := Rotate(path, nil); err == nil {
				t.Fatal("rotated malformed input")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != tc.data {
				t.Fatal("replaced existing data", err)
			}
		})
	}
}

func TestBadClockDoesNotCreateInitialKeyRing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	if _, created, err := LoadOrGenerate(path, true, func() time.Time { return time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC) }); err == nil || created {
		t.Fatal(created, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestKeyRingRotationChecksPublishedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ring")
	if _, err := loadRotation(path, 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, created, err := LoadOrGenerate(path, true, nil); !created || err != nil {
		t.Fatal(created, err)
	}
	if _, created, err := LoadOrGenerate(path, true, nil); created || err != nil {
		t.Fatal(created, err)
	}
	if _, err := loadRotation(path, 2); err == nil {
		t.Fatal("accepted missing rotated version")
	}
	var persisted persistedKeyRing
	if err := persisted.appendVersion(nil, strings.NewReader("short")); err == nil || len(persisted.Keys) != 0 || persisted.ActiveVersion != 0 {
		t.Fatal("published incomplete seed")
	}
}
