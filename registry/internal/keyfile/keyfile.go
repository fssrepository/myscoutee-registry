// Package keyfile handles bounded reads and durable publication of private
// Registry files. The key owners retain their own encodings and validation.
package keyfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type file interface {
	io.ReadWriteCloser
	Stat() (os.FileInfo, error)
	Name() string
	Chmod(os.FileMode) error
	Sync() error
}

type filesystem struct {
	lstat        func(string) (os.FileInfo, error)
	open         func(string) (file, error)
	sameFile     func(os.FileInfo, os.FileInfo) bool
	mkdirAll     func(string, os.FileMode) error
	createTemp   func(string, string) (file, error)
	remove       func(string) error
	link, rename func(string, string) error
}

var disk = filesystem{
	lstat: os.Lstat, sameFile: os.SameFile, mkdirAll: os.MkdirAll,
	open:       func(path string) (file, error) { return os.Open(path) },
	createTemp: func(dir, pattern string) (file, error) { return os.CreateTemp(dir, pattern) },
	remove:     os.Remove, link: os.Link, rename: os.Rename,
}

func privateFile(info os.FileInfo, label string) error {
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("%s path must not be a symbolic link", label)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("%s path must be a regular file", label)
	}
	if mode.Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be accessible by group or other users", label)
	}
	return nil
}

// Read checks both the path and the opened descriptor before reading any data.
func Read(path, label string, limit int64) ([]byte, error) { return disk.read(path, label, limit) }

func (fs filesystem) read(path, label string, limit int64) ([]byte, error) {
	info, err := fs.lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if err := privateFile(info, label); err != nil {
		return nil, err
	}
	f, err := fs.open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened %s: %w", label, err)
	}
	if !fs.sameFile(info, opened) {
		return nil, fmt.Errorf("%s was replaced while being opened", label)
	}
	if err := privateFile(opened, label); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is unexpectedly large", label)
	}
	return data, nil
}

// Create never replaces a concurrent initializer's file.
func Create(path, label, pattern string, contents []byte) error {
	return disk.publish(path, label, pattern, contents, false)
}

// Replace is reserved for explicit rotation of an existing private file.
func Replace(path, label, pattern string, contents []byte) error {
	return disk.publish(path, label, pattern, contents, true)
}

func (fs filesystem) publish(path, label, pattern string, contents []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := fs.mkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s directory: %w", label, err)
	}
	temp, err := fs.createTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", label, err)
	}
	name := temp.Name()
	defer fs.remove(name)
	if err := writePrivate(temp, contents); err != nil {
		return fmt.Errorf("prepare temporary %s: %w", label, err)
	}
	if replace {
		info, err := fs.lstat(path)
		if err != nil {
			return fmt.Errorf("inspect %s before rotation: %w", label, err)
		}
		if err := privateFile(info, label); err != nil {
			return err
		}
		if err := fs.rename(name, path); err != nil {
			return fmt.Errorf("publish rotated %s: %w", label, err)
		}
	} else if err := fs.link(name, path); err != nil {
		return fmt.Errorf("publish %s atomically: %w", label, err)
	}
	handle, err := fs.open(dir)
	if err != nil {
		return fmt.Errorf("open %s directory for durability sync: %w", label, err)
	}
	if err := handle.Sync(); err != nil {
		handle.Close()
		return fmt.Errorf("sync %s directory: %w", label, err)
	}
	if err := handle.Close(); err != nil {
		return fmt.Errorf("close %s directory: %w", label, err)
	}
	return nil
}

func writePrivate(temp file, contents []byte) error {
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("restrict permissions: %w", err)
	}
	if _, err := temp.Write(contents); err != nil {
		temp.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync: %w", err)
	}
	return temp.Close()
}

// LoadOrGenerate never replaces unreadable files. A concurrent creator wins
// the exclusive publication race, so always use its persisted key in that case.
func LoadOrGenerate[T any](path string, allow bool, disabled string, load func(string) (*T, error), create func() (*T, error)) (*T, bool, error) {
	current, err := load(path)
	if !errors.Is(err, os.ErrNotExist) {
		return current, false, err
	}
	if !allow {
		return nil, false, fmt.Errorf(disabled, path)
	}
	generated, err := create()
	if errors.Is(err, os.ErrExist) {
		current, err = load(path)
		return current, false, err
	}
	return generated, err == nil, err
}
