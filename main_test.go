package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/fssrepository/myscoutee-registry/registry/buildinfo"
)

func TestVersionEntrypoint(t *testing.T) {
	t.Setenv("REGISTRY_SCOPE", "invalid scope")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	args, stdout := os.Args, os.Stdout
	defer func() { os.Args, os.Stdout = args, stdout }()
	os.Args, os.Stdout = []string{"registry", "version"}, writer
	main()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var result struct{ Service, Version string }
	if err := json.NewDecoder(reader).Decode(&result); err != nil || result.Service != buildinfo.Service || result.Version != buildinfo.Version {
		t.Fatal(result, err)
	}
}
