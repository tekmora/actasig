package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type authorityOwnerFileInfo struct {
	uid uint32
}

func (info authorityOwnerFileInfo) Name() string       { return "authority-object" }
func (info authorityOwnerFileInfo) Size() int64        { return 1 }
func (info authorityOwnerFileInfo) Mode() fs.FileMode  { return 0o444 }
func (info authorityOwnerFileInfo) ModTime() time.Time { return time.Time{} }
func (info authorityOwnerFileInfo) IsDir() bool        { return false }
func (info authorityOwnerFileInfo) Sys() any           { return &syscall.Stat_t{Uid: info.uid} }

func TestValidateAuthorityLeafOwnerRejectsForeignOwner(t *testing.T) {
	foreignUID := uint32(65534)
	if foreignUID == uint32(os.Geteuid()) {
		foreignUID--
	}
	if err := validateAuthorityLeafOwner(authorityOwnerFileInfo{uid: foreignUID}, "test authority"); err == nil ||
		!strings.Contains(err.Error(), "not owned by root or the service") {
		t.Fatalf("foreign-owned authority object was accepted: %v", err)
	}
	for _, trustedUID := range []uint32{0, uint32(os.Geteuid())} {
		if err := validateAuthorityLeafOwner(authorityOwnerFileInfo{uid: trustedUID}, "test authority"); err != nil {
			t.Fatalf("trusted authority owner %d was rejected: %v", trustedUID, err)
		}
	}
}

func TestWriteImmutableObjectConcurrentReuse(t *testing.T) {
	const (
		rounds  = 8
		workers = 24
	)
	storeRoot := filepath.Join(t.TempDir(), "store")
	data := []byte("{\"state\":\"stable\"}\n")
	for round := range rounds {
		identity := digestBytes([]byte(fmt.Sprintf("concurrent-identity-%d", round)))
		start := make(chan struct{})
		paths := make([]string, workers)
		errorsByWorker := make([]error, workers)
		var group sync.WaitGroup
		for worker := range workers {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				paths[worker], errorsByWorker[worker] = writeImmutableObject(
					storeRoot, "concurrent-objects", identity, data, 1024, ".json",
				)
			}()
		}
		close(start)
		group.Wait()
		for worker, err := range errorsByWorker {
			if err != nil {
				t.Fatalf("round %d concurrent writer %d failed: %v", round, worker, err)
			}
			if paths[worker] != paths[0] {
				t.Fatalf("round %d concurrent writer %d returned %q, want %q", round, worker, paths[worker], paths[0])
			}
		}
		actual, err := os.ReadFile(paths[0])
		if err != nil || !bytes.Equal(actual, data) {
			t.Fatalf("round %d published bytes differ: %v", round, err)
		}
		info, err := os.Lstat(paths[0])
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 {
			t.Fatalf("round %d published object is not immutable: %v", round, err)
		}
	}
}

func TestWriteImmutableObjectConcurrentCollision(t *testing.T) {
	storeRoot := filepath.Join(t.TempDir(), "store")
	identity := digestBytes([]byte("shared-identity"))
	data := [][]byte{
		[]byte("{\"writer\":\"first\"}\n"),
		[]byte("{\"writer\":\"second\"}\n"),
	}
	start := make(chan struct{})
	paths := make([]string, len(data))
	errorsByWriter := make([]error, len(data))
	var group sync.WaitGroup
	for writer := range data {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			paths[writer], errorsByWriter[writer] = writeImmutableObject(
				storeRoot, "collision-objects", identity, data[writer], 1024, ".json",
			)
		}()
	}
	close(start)
	group.Wait()
	winner := -1
	for writer, err := range errorsByWriter {
		if err == nil {
			if winner >= 0 {
				t.Fatal("different bytes both won one immutable identity")
			}
			winner = writer
			continue
		}
		if !strings.Contains(err.Error(), "differs") {
			t.Fatalf("writer %d returned an unexpected collision error: %v", writer, err)
		}
	}
	if winner < 0 {
		t.Fatalf("neither collision writer published: %v", errorsByWriter)
	}
	actual, err := os.ReadFile(paths[winner])
	if err != nil || !bytes.Equal(actual, data[winner]) {
		t.Fatalf("published collision winner differs: %v", err)
	}
}

func TestWriteImmutableObjectRejectsMutableOrSymlinkCAS(t *testing.T) {
	t.Run("mutable existing object", func(t *testing.T) {
		storeRoot := filepath.Join(t.TempDir(), "store")
		data := []byte("{\"state\":\"stable\"}\n")
		identity := digestBytes([]byte("mutable-identity"))
		published, err := writeImmutableObject(storeRoot, "mode-objects", identity, data, 1024, ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(published, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableObject(storeRoot, "mode-objects", identity, data, 1024, ".json"); err == nil || !strings.Contains(err.Error(), "differs") {
			t.Fatalf("mutable existing CAS object was accepted: %v", err)
		}
	})

	t.Run("symlink parent", func(t *testing.T) {
		root := t.TempDir()
		storeRoot := filepath.Join(root, "store")
		outside := filepath.Join(root, "outside")
		if err := os.MkdirAll(storeRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(storeRoot, "symlink-objects")); err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableObject(storeRoot, "symlink-objects", digestBytes([]byte("symlink-identity")), []byte("x"), 1024, ".json"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink-routed CAS parent was accepted: %v", err)
		}
	})
}
