package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const snapshotLimit int64 = 256 << 20
const auditLimit int64 = 1 << 30
const entryLimit = 4000
const manifestLimit = 2 << 20

var snapID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
var digestID = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Entry struct {
	Path   string  `json:"path"`
	Kind   string  `json:"kind"`
	Mode   *uint32 `json:"mode,omitempty"`
	Size   int64   `json:"size,omitempty"`
	Digest string  `json:"sha256,omitempty"`
	Target string  `json:"target,omitempty"`
}

type Snapshot struct {
	Version int     `json:"version"`
	ID      string  `json:"id"`
	Entries []Entry `json:"entries"`
}

func safeName(name string) bool {
	if name == "." || len(name) > 512 || !utf8.ValidString(name) || !fs.ValidPath(name) ||
		strings.ContainsAny(name, "\\:") || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if len(part) > 240 || strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

func validate(s Snapshot) (map[string]Entry, error) {
	if s.Version != 1 || !snapID.MatchString(s.ID) || s.Entries == nil || len(s.Entries) > entryLimit {
		return nil, errors.New("invalid snapshot version, identifier or entry count")
	}
	entries := make(map[string]Entry, len(s.Entries))
	folded := make(map[string]bool, len(s.Entries))
	var total int64
	for _, e := range s.Entries {
		lower := strings.ToLower(e.Path)
		if !safeName(e.Path) || folded[lower] {
			return nil, fmt.Errorf("invalid or duplicate path %q", e.Path)
		}
		folded[lower] = true
		entries[e.Path] = e
		switch e.Kind {
		case "dir", "file":
			required := uint32(0o400)
			if e.Kind == "dir" {
				required = 0o500
			}
			if e.Mode == nil || *e.Mode > 0o777 || *e.Mode&required != required || e.Target != "" {
				return nil, fmt.Errorf("unsupported permissions or metadata at %q", e.Path)
			}
			if e.Kind == "dir" && (e.Size != 0 || e.Digest != "") {
				return nil, fmt.Errorf("directory has content at %q", e.Path)
			}
			if e.Kind == "file" {
				if e.Size < 0 || e.Size > snapshotLimit-total || !digestID.MatchString(e.Digest) {
					return nil, fmt.Errorf("invalid file length or hash at %q", e.Path)
				}
				total += e.Size
			}
		case "link":
			if !safeName(e.Target) || e.Mode != nil || e.Size != 0 || e.Digest != "" {
				return nil, fmt.Errorf("invalid relative link at %q", e.Path)
			}
		default:
			return nil, fmt.Errorf("unsupported entry type at %q", e.Path)
		}
	}
	for _, e := range s.Entries {
		if parent := path.Dir(e.Path); parent != "." && entries[parent].Kind != "dir" {
			return nil, fmt.Errorf("parent of %q must be an explicit directory", e.Path)
		}
		if e.Kind == "link" && !resolve(entries, path.Join(path.Dir(e.Path), e.Target)) {
			return nil, fmt.Errorf("link %q must resolve within the manifest without cycles", e.Path)
		}
	}
	return entries, nil
}

func resolve(entries map[string]Entry, name string) bool {
	for hop := 0; hop <= 8; hop++ {
		parts := strings.Split(name, "/")
		replaced := false
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			entry, ok := entries[prefix]
			if !ok {
				return false
			}
			if entry.Kind == "link" {
				if hop == 8 {
					return false
				}
				name = path.Join(path.Dir(prefix), entry.Target, strings.Join(parts[i+1:], "/"))
				replaced = true
				break
			}
			if i < len(parts)-1 && entry.Kind != "dir" {
				return false
			}
		}
		if !replaced {
			return true
		}
	}
	return false
}

func readSnapshot(r io.Reader, id string) (Snapshot, error) {
	var s Snapshot
	payload, err := io.ReadAll(io.LimitReader(r, manifestLimit+1))
	if err != nil {
		return s, err
	}
	if len(payload) > manifestLimit || !utf8.Valid(payload) {
		return s, errors.New("expected a bounded UTF-8 manifest")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return s, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || decoder.InputOffset() > manifestLimit {
		return s, errors.New("expected one bounded manifest object")
	}
	if s.ID != id {
		return s, errors.New("manifest identifier does not match its filename")
	}
	_, err = validate(s)
	return s, err
}
