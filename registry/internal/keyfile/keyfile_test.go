package keyfile

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

type metadata struct {
	os.FileInfo
	mode os.FileMode
}

func (m metadata) Mode() os.FileMode { return m.mode }

var failure = errors.New("mock file failure")

type mockFile struct {
	bytes.Buffer
	name   string
	mode   os.FileMode
	fail   string
	closed int
}

func (f *mockFile) Name() string                 { return f.name }
func (f *mockFile) Stat() (os.FileInfo, error)   { return metadata{mode: f.mode}, f.check("stat") }
func (f *mockFile) Chmod(mode os.FileMode) error { f.mode = mode; return f.check("chmod") }
func (f *mockFile) Sync() error                  { return f.check("sync") }
func (f *mockFile) Close() error                 { f.closed++; return f.check("close") }
func (f *mockFile) check(operation string) error {
	if f.fail == operation {
		return failure
	}
	return nil
}
func (f *mockFile) Read(p []byte) (int, error) {
	if f.fail == "read" {
		return 0, failure
	}
	return f.Buffer.Read(p)
}
func (f *mockFile) Write(p []byte) (int, error) {
	if f.fail == "write" {
		return 0, failure
	}
	return f.Buffer.Write(p)
}

func TestBoundedRead(t *testing.T) {
	for _, tc := range []struct {
		name, fail         string
		pathMode, openMode os.FileMode
		reason             string
	}{
		{"exact limit", "", 0600, 0600, ""},
		{"missing", "lstat", 0600, 0600, "read"},
		{"symlink", "", os.ModeSymlink, 0600, "symbolic link"},
		{"directory", "", os.ModeDir, 0600, "regular"},
		{"initial permissions", "", 0640, 0640, "group"},
		{"open", "open", 0600, 0600, "open"},
		{"stat", "stat", 0600, 0600, "stat"},
		{"replacement", "changed", 0600, 0600, "replaced"},
		{"permissions changed on same file", "", 0600, 0604, "group"},
		{"read", "read", 0600, 0600, "read"},
		{"too large", "oversize", 0600, 0600, "large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &mockFile{mode: tc.openMode, fail: tc.fail}
			f.WriteString("abcd")
			if tc.fail == "oversize" {
				f.WriteString("ef")
			}
			opened := false
			fs := filesystem{
				lstat:    func(string) (os.FileInfo, error) { return metadata{mode: tc.pathMode}, f.check("lstat") },
				open:     func(string) (file, error) { opened = tc.fail != "open"; return f, f.check("open") },
				sameFile: func(os.FileInfo, os.FileInfo) bool { return tc.fail != "changed" },
			}
			data, err := fs.read("test", "private file", 4)
			if tc.reason == "" {
				if err != nil || string(data) != "abcd" {
					t.Fatal(string(data), err)
				}
			} else if data != nil || err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(data, err)
			}
			if opened != (f.closed == 1) {
				t.Fatalf("opened %t, close count %d", opened, f.closed)
			}
			if tc.reason != "" && tc.fail != "oversize" && f.Len() != 4 {
				t.Fatal("read an untrusted file")
			}
		})
	}
}

func TestPublicationFailureBoundaries(t *testing.T) {
	for _, tc := range []struct {
		stage             string
		rotate, published bool
	}{
		{"create", false, true}, {"rotate", true, true}, {"mkdir", false, false}, {"temp", false, false},
		{"chmod", false, false}, {"write", false, false}, {"sync", false, false}, {"close", false, false},
		{"inspect", true, false}, {"permissions", true, false}, {"rename", true, false}, {"link", false, false},
		{"directory open", false, true}, {"directory sync", true, true}, {"directory close", false, true},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			temp := &mockFile{name: "private/staged", fail: tc.stage}
			dir := &mockFile{fail: strings.TrimPrefix(tc.stage, "directory ")}
			removed, published := false, false
			publish := func(from, to string) error {
				if from != temp.name || to != "private/key" || temp.closed != 1 || temp.mode != 0600 || temp.String() != "data" {
					t.Fatal("wrong path or unprepared file")
				}
				if tc.stage == "link" || tc.stage == "rename" {
					return failure
				}
				published = true
				return nil
			}
			fs := filesystem{
				mkdirAll: func(path string, mode os.FileMode) error {
					if path != "private" || mode != 0700 {
						t.Fatal(path, mode)
					}
					return temp.check("mkdir")
				},
				createTemp: func(path, pattern string) (file, error) {
					if path != "private" || pattern != "pattern" {
						t.Fatal(path, pattern)
					}
					return temp, temp.check("temp")
				},
				lstat: func(string) (os.FileInfo, error) {
					mode := os.FileMode(0600)
					if tc.stage == "permissions" {
						mode = 0644
					}
					return metadata{mode: mode}, temp.check("inspect")
				},
				remove: func(path string) error { removed = path == temp.name; return nil },
				open: func(path string) (file, error) {
					if path != "private" || !published {
						t.Fatal("directory sync before publication")
					}
					return dir, dir.check("open")
				},
			}
			if tc.rotate {
				fs.rename = publish
			} else {
				fs.link = publish
			}
			err := fs.publish("private/key", "test", "pattern", []byte("data"), tc.rotate)
			switch tc.stage {
			case "create", "rotate":
				if err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err == nil || !strings.Contains(err.Error(), "group") {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, failure) {
					t.Fatal("lost file error", err)
				}
			}
			created := tc.stage != "mkdir" && tc.stage != "temp"
			if removed != created || created != (temp.closed == 1) || published != tc.published {
				t.Fatal(removed, temp.closed, published)
			}
			if (dir.closed == 1) != (published && tc.stage != "directory open") {
				t.Fatal("directory close", dir.closed)
			}
		})
	}
}
