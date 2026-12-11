package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type Outcome struct {
	ID           string   `json:"id"`
	Status       string   `json:"status"`
	Files        int      `json:"files"`
	Bytes        int64    `json:"bytes"`
	Detail       string   `json:"detail,omitempty"`
	Dependencies []string `json:"failed_dependencies,omitempty"`
}

type ObjectIssue struct {
	Digest    string   `json:"sha256"`
	State     string   `json:"state"`
	Snapshots []string `json:"snapshots"`
}

type Report struct {
	Snapshots []Outcome     `json:"snapshots"`
	Issues    []ObjectIssue `json:"object_issues"`
}

func (v Vault) ids() ([]string, error) {
	dir, err := v.snapshots.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	files, err := dir.ReadDir(401)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(files) > 400 {
		return nil, errors.New("too many entries in snapshots directory")
	}
	var ids []string
	for _, file := range files {
		if strings.HasSuffix(file.Name(), ".json") {
			ids = append(ids, strings.TrimSuffix(file.Name(), ".json"))
		}
	}
	if len(ids) > 100 {
		return nil, errors.New("audit supports up to 100 snapshots")
	}
	sort.Strings(ids)
	return ids, nil
}

type objectKey struct {
	digest string
	size   int64
}

func (v Vault) audit(ids []string, rehearse bool, parent string) (Report, error) {
	r := Report{Snapshots: []Outcome{}, Issues: []ObjectIssue{}}
	loaded := make([]Snapshot, len(ids))
	checked := map[objectKey]string{}
	type issueKey struct{ digest, state string }
	problems := map[issueKey]map[string]bool{}
	var totalEntries int
	var checkedBytes, rehearsedBytes int64
	for i, id := range ids {
		item := Outcome{ID: id, Status: "plan-ready"}
		snapshot, err := v.load(id)
		if err != nil {
			item.Status, item.Detail = "blocked", err.Error()
			r.Snapshots = append(r.Snapshots, item)
			continue
		}
		totalEntries += len(snapshot.Entries)
		if totalEntries > 30000 {
			return r, errors.New("audit exceeds 30,000 manifest entries; select a snapshot")
		}
		loaded[i] = snapshot
		seen := map[objectKey]bool{}
		for _, e := range snapshot.Entries {
			if e.Kind != "file" {
				continue
			}
			item.Bytes += e.Size
			item.Files++
			key := objectKey{e.Digest, e.Size}
			if seen[key] {
				continue
			}
			seen[key] = true
			state, prior := checked[key]
			if !prior {
				if e.Size > auditLimit-checkedBytes {
					return r, errors.New("audit exceeds its 1 GiB read budget; select a snapshot")
				}
				checkedBytes += e.Size
				err := checkFile(v.objects, e.Digest, e.Digest, e.Size, io.Discard)
				switch {
				case errors.Is(err, fs.ErrNotExist):
					state = "missing"
				case err != nil:
					state = "corrupt-or-unreadable"
				}
				checked[key] = state
			}
			if state != "" {
				issue := issueKey{key.digest, state}
				if problems[issue] == nil {
					problems[issue] = make(map[string]bool)
				}
				problems[issue][id] = true
				item.Status = "blocked"
				item.Dependencies = append(item.Dependencies, e.Digest)
			}
		}
		r.Snapshots = append(r.Snapshots, item)
	}
	for key, affected := range problems {
		ids := make([]string, 0, len(affected))
		for id := range affected {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		r.Issues = append(r.Issues, ObjectIssue{key.digest, key.state, ids})
	}
	sort.Slice(r.Issues, func(i, j int) bool {
		a, b := r.Issues[i], r.Issues[j]
		if a.Digest == b.Digest {
			return a.State < b.State
		}
		return a.Digest < b.Digest
	})
	if rehearse {
		for i, item := range r.Snapshots {
			if item.Status != "plan-ready" {
				continue
			}
			if item.Bytes > auditLimit-rehearsedBytes {
				return r, errors.New("rehearsal exceeds its 1 GiB write budget; select a snapshot")
			}
			rehearsedBytes += item.Bytes
			if _, err := v.restore(loaded[i], parent, false); err != nil {
				r.Snapshots[i].Status, r.Snapshots[i].Detail = "blocked", err.Error()
			} else {
				r.Snapshots[i].Status = "restore-verified"
			}
		}
	}
	return r, nil
}

func (v Vault) restore(snapshot Snapshot, parent string, keep bool) (result string, finalErr error) {
	entries, err := validate(snapshot)
	if err != nil {
		return "", err
	}
	if parent == "" {
		parent = os.TempDir()
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return "", err
	}
	defer base.Close()
	parentInfo, err := base.Stat(".")
	if err != nil {
		return "", err
	}
	stat, ok := parentInfo.Sys().(*syscall.Stat_t)
	owned := ok && stat.Uid == uint32(os.Geteuid())
	sticky := parentInfo.Mode()&fs.ModeSticky != 0
	if (!owned || parentInfo.Mode().Perm()&0o022 != 0) && !(sticky && ok && (stat.Uid == 0 || owned)) {
		return "", errors.New("scratch parent must be private to its owner or a trusted sticky directory")
	}
	name := ".vaultsill-" + rand.Text()
	if err := base.Mkdir(name, 0o700); err != nil {
		return "", err
	}
	root, err := base.OpenRoot(name)
	if err != nil {
		return "", errors.Join(err, base.Remove(name))
	}
	identity, err := root.Stat(".")
	if err != nil {
		root.Close()
		return "", err
	}
	stillOwned := func() bool {
		current, err := base.Lstat(name)
		return err == nil && current.IsDir() && os.SameFile(identity, current)
	}
	var folders []Entry
	for _, e := range snapshot.Entries {
		if e.Kind == "dir" {
			folders = append(folders, e)
		}
	}
	sort.Slice(folders, func(i, j int) bool { return folders[i].Path < folders[j].Path })
	defer func() {
		if !keep || finalErr != nil {
			for _, e := range folders {
				_ = root.Chmod(e.Path, 0o700)
			}
			finalErr = errors.Join(finalErr, root.Close())
			if stillOwned() {
				finalErr = errors.Join(finalErr, base.RemoveAll(name))
			} else {
				finalErr = errors.Join(finalErr, errors.New("scratch directory changed before cleanup"))
			}
		} else {
			finalErr = errors.Join(finalErr, root.Close())
		}
	}()
	for _, e := range folders {
		if err := root.Mkdir(e.Path, 0o700); err != nil {
			return "", err
		}
	}
	for _, e := range snapshot.Entries {
		if e.Kind != "file" {
			continue
		}
		f, err := root.OpenFile(e.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", err
		}
		err = checkFile(v.objects, e.Digest, e.Digest, e.Size, f)
		if err == nil {
			err = f.Chmod(fs.FileMode(*e.Mode))
		}
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return "", fmt.Errorf("restore %q: %w", e.Path, err)
		}
	}
	for _, e := range snapshot.Entries {
		if e.Kind == "link" {
			if err := root.Symlink(e.Target, e.Path); err != nil {
				return "", err
			}
		}
	}
	for i := len(folders) - 1; i >= 0; i-- {
		e := folders[i]
		if err := root.Chmod(e.Path, fs.FileMode(*e.Mode)); err != nil {
			return "", err
		}
	}
	if err := verifyTree(root, entries); err != nil {
		return "", err
	}
	if !keep {
		return "", nil
	}
	dst, err := filepath.Abs(filepath.Join(parent, name))
	if err != nil {
		return "", err
	}
	actual, err := os.Lstat(dst)
	if err != nil || !actual.IsDir() || !os.SameFile(actual, identity) {
		return "", errors.New("scratch directory changed before verification completed")
	}
	return dst, nil
}

func verifyTree(root *os.Root, entries map[string]Entry) error {
	count := 0
	err := walkTree(root, ".", func(name string, d fs.DirEntry) error {
		e, ok := entries[name]
		if !ok {
			return fmt.Errorf("unexpected restored path %q", name)
		}
		count++
		info, err := d.Info()
		if err != nil {
			return err
		}
		if e.Kind == "link" {
			target, err := root.Readlink(name)
			if err != nil || target != e.Target || info.Mode()&fs.ModeSymlink == 0 {
				return fmt.Errorf("restored link differs at %q", name)
			}
			if _, err := root.Stat(name); err != nil {
				return fmt.Errorf("restored link cannot resolve at %q: %w", name, err)
			}
			return nil
		}
		if uint32(info.Mode().Perm()) != *e.Mode {
			return fmt.Errorf("restored mode differs at %q", name)
		}
		if e.Kind == "dir" {
			if !d.IsDir() {
				return fmt.Errorf("expected restored directory %q", name)
			}
			return nil
		}
		return checkFile(root, name, e.Digest, e.Size, io.Discard)
	})
	if err == nil && count != len(entries) {
		return errors.New("restored tree is incomplete")
	}
	return err
}
