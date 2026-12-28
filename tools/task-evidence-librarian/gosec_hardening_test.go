package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadStableFilePathContainment(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "target.txt")
	content := []byte("clean content")
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := readStableFile(filePath, "test file", 1024)
	if err != nil {
		t.Fatalf("clean path rejected: %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("unexpected content: %q", string(got))
	}

	uncleaned := dir + "/sub/../target.txt"
	if _, err := readStableFile(uncleaned, "test file", 1024); err == nil ||
		!strings.Contains(err.Error(), "must be absolute and clean") {
		t.Fatalf("uncleaned path was accepted: %v", err)
	}

	if _, err := readStableFile("target.txt", "test file", 1024); err == nil ||
		!strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("relative path was accepted: %v", err)
	}

	redundantSlash := dir + "//target.txt"
	if _, err := readStableFile(redundantSlash, "test file", 1024); err == nil ||
		!strings.Contains(err.Error(), "must be absolute and clean") {
		t.Fatalf("redundant slash path was accepted: %v", err)
	}
}

func TestReadBoundedDirectoryEntriesPathContainment(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "evidence-pack")
	if err := os.Mkdir(subDir, 0o750); err != nil {
		t.Fatal(err)
	}

	entries, err := readBoundedDirectoryEntries(subDir, 10)
	if err != nil {
		t.Fatalf("clean directory rejected: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty directory, got %d", len(entries))
	}

	uncleaned := dir + "/foo/../evidence-pack"
	if _, err := readBoundedDirectoryEntries(uncleaned, 10); err == nil ||
		!strings.Contains(err.Error(), "must be absolute and clean") {
		t.Fatalf("uncleaned directory was accepted: %v", err)
	}

	if _, err := readBoundedDirectoryEntries(subDir, 0); err != nil {
		t.Fatalf("zero-bound clean directory rejected: %v", err)
	}
}

// TestDirectoryCreationModes checks that output, revocation state, and automatic review ledger
// roots are created with mode 0750.
func TestDirectoryCreationModes(t *testing.T) {
	requireMappedRoot(t)
	dir := t.TempDir()

	outRoot := filepath.Join(dir, "output-store")
	absRoot, root, _, err := openOutputStoreRoot(outRoot)
	if err != nil {
		t.Fatalf("openOutputStoreRoot failed: %v", err)
	}
	_ = root.Close()
	info, err := os.Lstat(absRoot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("openOutputStoreRoot perm = %o, want 0750", info.Mode().Perm())
	}

	revRoot := filepath.Join(dir, "revocation-state")
	err = withGlobalRevocationPointerLock(revRoot, func(*globalRevocationStateStore) error {
		return nil
	})
	if err != nil {
		t.Fatalf("withGlobalRevocationPointerLock failed: %v", err)
	}
	revInfo, err := os.Lstat(revRoot)
	if err != nil {
		t.Fatal(err)
	}
	if revInfo.Mode().Perm() != 0o750 {
		t.Fatalf("withGlobalRevocationPointerLock perm = %o, want 0750", revInfo.Mode().Perm())
	}

	autoRoot := filepath.Join(dir, "auto-ledger")
	err = withAutomaticReviewLedgerLock(autoRoot, func(*automaticReviewLedgerStore) error {
		return nil
	})
	if err != nil {
		t.Fatalf("withAutomaticReviewLedgerLock failed: %v", err)
	}
	autoInfo, err := os.Lstat(autoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if autoInfo.Mode().Perm() != 0o750 {
		t.Fatalf("withAutomaticReviewLedgerLock perm = %o, want 0750", autoInfo.Mode().Perm())
	}
}

// TestReadPrivateSignerKeyPathContainment checks that the key reader accepts a clean private file
// and rejects paths with traversal components, files inside the output store, and nonprivate
// permissions.
func TestReadPrivateSignerKeyPathContainment(t *testing.T) {
	requireMappedRoot(t)
	dir := t.TempDir()
	outRoot := filepath.Join(dir, "output-store")
	if err := os.Mkdir(outRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "signer.key")
	if err := os.WriteFile(keyPath, []byte("fake-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	data, _, err := readPrivateSignerKey(keyPath, outRoot)
	if err != nil {
		t.Fatalf("clean signer key rejected: %v", err)
	}
	if string(data) != "fake-private-key" {
		t.Fatalf("unexpected key content: %s", string(data))
	}

	uncleaned := dir + "/sub/../signer.key"
	if _, _, err := readPrivateSignerKey(uncleaned, outRoot); err == nil ||
		!strings.Contains(err.Error(), "must be absolute, clean, and outside the output store") {
		t.Fatalf("uncleaned signer key path accepted: %v", err)
	}

	insideKey := filepath.Join(outRoot, "signer.key")
	if err := os.WriteFile(insideKey, []byte("fake-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPrivateSignerKey(insideKey, outRoot); err == nil ||
		!strings.Contains(err.Error(), "outside the output store") {
		t.Fatalf("signer key inside output store accepted: %v", err)
	}

	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPrivateSignerKey(keyPath, outRoot); err == nil ||
		!strings.Contains(err.Error(), "private owner-readable regular file") {
		t.Fatalf("non-private signer key accepted: %v", err)
	}
}
