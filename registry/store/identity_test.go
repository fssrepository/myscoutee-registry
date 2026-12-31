package store

import "testing"

func TestRegistryIdentityMatches(t *testing.T) {
	id := RegistryIdentity{ProtocolVersion: "1", RegistryScope: "example:test", RegistryKeyID: "key", PublicKeyDER: []byte("der"), CreatedAt: "2026-07-28T00:00:00Z"}
	other := id
	other.CreatedAt = "2026-07-28T00:00:01Z"
	other.PublicKeyDER = []byte("der")
	if !id.Matches(other) {
		t.Fatal("same binding at a different time")
	}
	for _, change := range []func(*RegistryIdentity){
		func(other *RegistryIdentity) { other.ProtocolVersion = "2" },
		func(other *RegistryIdentity) { other.RegistryScope = "example:other" },
		func(other *RegistryIdentity) { other.RegistryKeyID = "other" },
		func(other *RegistryIdentity) { other.PublicKeyDER = []byte("other") },
	} {
		different := id
		change(&different)
		if id.Matches(different) || different.Matches(id) {
			t.Fatal("unexpected match", different)
		}
	}
}
