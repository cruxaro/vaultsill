package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type Vault struct{ objects, snapshots *os.Root }

func initVault(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for _, child := range []string{"objects", "snapshots"} {
		if err := os.Mkdir(filepath.Join(dir, child), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func openVault(dir string) (Vault, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Vault{}, err
	}
	defer root.Close()
	open := func(name string) (*os.Root, error) {
		st, err := root.Lstat(name)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("vault %s must be a directory", name)
		}
		return root.OpenRoot(name)
	}
	objects, err := open("objects")
	if err != nil {
		return Vault{}, err
	}
	snapshots, err := open("snapshots")
	if err != nil {
		objects.Close()
		return Vault{}, err
	}
	return Vault{objects, snapshots}, nil
}

func (v Vault) close() { v.objects.Close(); v.snapshots.Close() }

func openRegular(root *os.Root, name string) (*os.File, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		f.Close()
		return nil, errors.New("file changed during open")
	}
	return f, nil
}

func put(root *os.Root, name string, source io.Reader) error {
	stage := ".stage-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	copyErr := func() error {
		if _, err := io.Copy(f, source); err != nil {
			return err
		}
		return f.Sync()
	}()
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return err
	}
	if err := root.Link(stage, name); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (v Vault) load(id string) (Snapshot, error) {
	if !snapID.MatchString(id) {
		return Snapshot{}, errors.New("invalid snapshot identifier")
	}
	f, err := openRegular(v.snapshots, id+".json")
	if err != nil {
		return Snapshot{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() > manifestLimit {
		return Snapshot{}, errors.New("manifest exceeds its size limit or cannot be measured")
	}
	return readSnapshot(f, id)
}

func checkFile(root *os.Root, name, digest string, size int64, dst io.Writer) error {
	f, err := openRegular(root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, dst), io.LimitReader(f, size+1))
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("size or SHA-256 mismatch")
	}
	return nil
}

func (v Vault) capture(source, location, id string) error {
	if !snapID.MatchString(id) {
		return errors.New("invalid snapshot identifier")
	}
	if _, err := v.snapshots.Lstat(id + ".json"); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("snapshot already exists or its name is inaccessible")
	}
	absolute := func(p string) (string, error) {
		p, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", err
		}
		return filepath.Abs(p)
	}
	src, err := absolute(source)
	if err != nil {
		return err
	}
	dst, err := absolute(location)
	if err != nil {
		return err
	}
	inside := func(a, b string) bool {
		rel, err := filepath.Rel(a, b)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
	}
	if inside(src, dst) || inside(dst, src) {
		return errors.New("source and vault must be disjoint directories")
	}
	root, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer root.Close()
	s := Snapshot{Version: 1, ID: id, Entries: []Entry{}}
	var bytes int64
	err = walkTree(root, ".", func(name string, item fs.DirEntry) error {
		if !safeName(name) || len(s.Entries) >= entryLimit {
			return fmt.Errorf("unsupported path or entry limit at %q", name)
		}
		info, err := item.Info()
		if err != nil {
			return err
		}
		mode := uint32(info.Mode().Perm())
		e := Entry{Path: name}
		switch {
		case info.Mode().IsDir():
			e.Kind, e.Mode = "dir", &mode
		case info.Mode().IsRegular():
			if info.Size() < 0 || info.Size() > snapshotLimit-bytes {
				return errors.New("snapshot exceeds its byte limit")
			}
			e.Kind, e.Mode, e.Size = "file", &mode, info.Size()
			if err := v.captureFile(root, e, &e.Digest); err != nil {
				return fmt.Errorf("capture %q: %w", name, err)
			}
			bytes += e.Size
		case info.Mode()&fs.ModeSymlink != 0:
			e.Kind = "link"
			e.Target, err = root.Readlink(name)
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported file type at %q", name)
		}
		if info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			return fmt.Errorf("unsupported special permission bits at %q", name)
		}
		s.Entries = append(s.Entries, e)
		return nil
	})
	if err != nil {
		return err
	}
	if _, err = validate(s); err != nil {
		return err
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Path < s.Entries[j].Path })
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if len(body)+1 > manifestLimit {
		return errors.New("manifest exceeds its size limit")
	}
	return put(v.snapshots, id+".json", strings.NewReader(string(body)+"\n"))
}

func (v Vault) captureFile(root *os.Root, e Entry, digest *string) error {
	src, err := openRegular(root, e.Path)
	if err != nil {
		return err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return err
	}
	stage := ".capture-" + rand.Text()
	file, err := v.objects.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer v.objects.Remove(stage)
	checksum := sha256.New()
	n, writeErr := io.Copy(io.MultiWriter(file, checksum), io.LimitReader(src, e.Size+1))
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	after, err := src.Stat()
	if err != nil {
		return err
	}
	if n != e.Size || before.Size() != e.Size || after.Size() != e.Size ||
		!before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() || uint32(after.Mode().Perm()) != *e.Mode {
		return errors.New("source changed during capture")
	}
	*digest = hex.EncodeToString(checksum.Sum(nil))
	if err := v.objects.Link(stage, *digest); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		return checkFile(v.objects, *digest, *digest, e.Size, io.Discard)
	}
	d, err := v.objects.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func walkTree(root *os.Root, directory string, visit func(string, fs.DirEntry) error) error {
	f, err := root.OpenFile(directory, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		children, readErr := f.ReadDir(64)
		for _, child := range children {
			name := path.Join(directory, child.Name())
			if err := visit(name, child); err != nil {
				return err
			}
			if child.IsDir() {
				if err := walkTree(root, name, visit); err != nil {
					return err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
