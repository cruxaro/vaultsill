package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureAuditSharedObjectAndRestore(t *testing.T) {
	base := t.TempDir()
	location := filepath.Join(base, "vault")
	source := filepath.Join(base, "source")
	scratch := filepath.Join(base, "scratch")
	if err := initVault(location); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{source, scratch, filepath.Join(source, "note")} {
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(source, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("manual", "the shared notes", 0o640)
	write("note/today", "one", 0o600)
	if err := os.Symlink("manual", filepath.Join(source, "latest")); err != nil {
		t.Fatal(err)
	}
	v, err := openVault(location)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	for _, id := range []string{"monday", "tuesday"} {
		if err := v.capture(source, location, id); err != nil {
			t.Fatal(err)
		}
		write("note/today", "two", 0o600)
	}
	if err := v.capture(source, location, "tuesday"); err == nil {
		t.Fatal("overwrote manifest")
	}
	if err := os.Remove(filepath.Join(source, "latest")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(source, "manual")); err != nil {
		t.Fatal(err)
	}
	if err := v.capture(source, location, "wednesday"); err != nil {
		t.Fatal(err)
	}
	ids, err := v.ids()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := v.audit(ids, false, scratch)
	if err != nil || plan.Snapshots[0].Status != "plan-ready" {
		t.Fatalf("%+v %v", plan, err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("the shared notes")))
	if err := v.objects.Remove(digest); err != nil {
		t.Fatal(err)
	}
	report, err := v.audit(ids, true, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Issues) != 1 || report.Issues[0].Digest != digest || report.Issues[0].State != "missing" ||
		strings.Join(report.Issues[0].Snapshots, ",") != "monday,tuesday" ||
		report.Snapshots[2].Status != "restore-verified" {
		t.Fatalf("%+v", report)
	}

	write("manual", "the shared notes", 0o640)
	if err := v.capture(source, location, "thursday"); err != nil {
		t.Fatal(err)
	}
	oldest, err := v.load("monday")
	if err != nil {
		t.Fatal(err)
	}
	restored, err := v.restore(oldest, scratch, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(restored, "manual"))
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode: %v %v", info, err)
	}
	link, err := os.Readlink(filepath.Join(restored, "latest"))
	if err != nil || link != "manual" {
		t.Fatalf("link: %v %v", link, err)
	}
	body, err := os.ReadFile(filepath.Join(restored, "note/today"))
	if err != nil || string(body) != "one" {
		t.Fatalf("body: %q %v", body, err)
	}
	if err := os.WriteFile(filepath.Join(location, "objects", digest), []byte("different bytes!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dst, err := v.restore(oldest, scratch, true); err == nil || dst != "" {
		t.Fatal("published corrupt restore")
	}
	remaining, err := os.ReadDir(scratch)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("scratch changed: %v %v", remaining, err)
	}
	got, err := os.ReadFile(filepath.Join(restored, "manual"))
	if err != nil || string(got) != "the shared notes" {
		t.Fatalf("existing restore changed: %q %v", got, err)
	}
}

func TestRejectsUnsafeManifest(t *testing.T) {
	for _, entry := range []string{
		`{"path":"../host","kind":"dir","mode":448}`,
		`{"path":"a","kind":"link","target":"../../host"}`,
		`{"path":"a","kind":"link","target":"/etc/passwd"}`,
		`{"path":"a","kind":"link","target":"a"}`,
		`{"path":"a/child","kind":"dir","mode":448}`,
	} {
		if _, err := readSnapshot(strings.NewReader(`{"version":1,"id":"test","entries":[`+entry+`]}`), "test"); err == nil {
			t.Errorf("accepted %s", entry)
		}
	}
}

func TestCLIRejectsExistingVault(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "owned-by-user")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"init", dir}, new(bytes.Buffer), new(bytes.Buffer)); code != 2 {
		t.Fatal(code)
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep" {
		t.Fatalf("marker changed: %q %v", got, err)
	}
}

func TestRejectsMissingAndNullEntries(t *testing.T) {
	for _, doc := range []string{`{"version":1,"id":"test"}`, `{"version":1,"id":"test","entries":null}`} {
		if _, err := readSnapshot(strings.NewReader(doc), "test"); err == nil {
			t.Fatal("accepted incomplete manifest")
		}
	}
	if _, err := readSnapshot(strings.NewReader(`{"version":1,"id":"test","entries":[]}`), "test"); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSharedScratchParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := (Vault{}).restore(Snapshot{Version: 1, ID: "test", Entries: []Entry{}}, dir, true); err == nil {
		t.Fatal("used replaceable scratch directory")
	}
}
