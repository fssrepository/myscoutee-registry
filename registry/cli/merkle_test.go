package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

func TestProofVerifierInput(t *testing.T) {
	for name, run := range map[string]func([]string, io.Reader, io.Writer) error{
		"verify-merkle-proof":       runVerifyMerkleProof,
		"verify-merkle-consistency": runVerifyMerkleConsistency,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := run([]string{"--help"}, nil, &out); err != nil || !strings.HasPrefix(out.String(), "Usage: /registry "+name+" --file PATH|-\n") {
				t.Errorf("help %q, err=%v", out.String(), err)
			}
			missing := filepath.Join(t.TempDir(), "missing.json")
			for _, tc := range []struct {
				args         []string
				body, reason string
			}{
				{nil, "", "requires --file"},
				{[]string{"--bad"}, "", "flag provided but not defined"},
				{[]string{"--file", missing}, "", "open proof file"},
				{[]string{"--file", "-"}, "{", "decode proof JSON"},
				{[]string{"--file", "-"}, `{"unexpected":1}`, "unknown field"},
				{[]string{"--file", "-"}, "{} {}", "exactly one JSON object"},
				{[]string{"--file", "-"}, "{}", "verify Merkle"},
			} {
				if err := run(tc.args, strings.NewReader(tc.body), io.Discard); err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("%v want %q got %v", tc.args, tc.reason, err)
				}
			}
		})
	}
}

func BenchmarkProofVerifierHelp(b *testing.B) {
	args := []string{"--help"}
	b.ReportAllocs()
	for b.Loop() {
		if err := runVerifyMerkleProof(args, nil, io.Discard); err != nil {
			b.Fatal(err)
		}
		if err := runVerifyMerkleConsistency(args, nil, io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestProofFileLimitIncludesTrailingInput(t *testing.T) {
	const limit = 1 << 20
	padded := "{}" + strings.Repeat(" ", limit-2)
	for _, suffix := range []string{"", " ", "{}"} {
		var proof protocol.MerkleInclusionProof
		_, err := readMerkleJSONArgument("verify-merkle-proof", []string{"--file", "-"}, strings.NewReader(padded+suffix), io.Discard, &proof)
		if (err == nil) != (suffix == "") {
			t.Errorf("suffix %q: %v", suffix, err)
		}
	}
}

func BenchmarkProofInput(b *testing.B) {
	args := []string{"--file", "-"}
	data := `{"ledger_index":1,"audit_path":[]}`
	b.ReportAllocs()
	for b.Loop() {
		var proof protocol.MerkleInclusionProof
		if _, err := readMerkleJSONArgument("verify-merkle-proof", args, strings.NewReader(data), io.Discard, &proof); err != nil {
			b.Fatal(err)
		}
	}
}

func TestInvalidProofArguments(t *testing.T) {
	for _, tc := range []struct {
		run func([]string, io.Writer) error
		arg string
	}{
		{registryCommands(withRegistryService).runMerkleProof, "--ledger-index 0"}, {registryCommands(withRegistryService).runMerkleProof, "--ledger-index 1 --tree-size -1"},
		{registryCommands(withRegistryService).runMerkleConsistency, "--old-tree-size -1"}, {registryCommands(withRegistryService).runMerkleConsistency, "--old-tree-size 1 --new-tree-size -1"},
	} {
		if err := tc.run(strings.Fields(tc.arg), io.Discard); err == nil || !strings.Contains(err.Error(), "requires") {
			t.Error("accepted", tc.arg)
		}
	}
}
