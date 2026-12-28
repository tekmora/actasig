package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// requireMappedRoot skips tests whose authority paths need root-owned ancestors.
func requireMappedRoot(t *testing.T) {
	t.Helper()
	mapped, err := rootUIDMapped(os.DirFS("/proc/self"))
	if err != nil {
		t.Fatalf("read /proc/self/uid_map: %v", err)
	}
	if !mapped {
		t.Skip("root is not mapped in this user namespace (gate sandbox); the ownership check needs root-owned ancestors; runs on a plain host and in CI")
	}
}

// rootUIDMapped reports whether uid_map preserves UID 0 as UID 0.
// unshare -r maps the caller's UID to 0, so both UID columns must start at 0.
func rootUIDMapped(proc fs.FS) (bool, error) {
	// 16 KiB accommodates 340 kernel-rendered rows of three 32-bit numbers.
	const maxMapBytes = 16 * 1024
	file, err := proc.Open("uid_map")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open uid_map: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxMapBytes+1))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return false, fmt.Errorf("read uid_map: %w", err)
	}
	if len(data) > maxMapBytes {
		return false, fmt.Errorf("uid_map exceeds %d bytes", maxMapBytes)
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return false, errors.New("uid_map is empty")
	}
	mapped := false
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return false, fmt.Errorf("invalid uid_map row %q", line)
		}
		var ids [3]uint64
		for i, field := range fields {
			id, err := strconv.ParseUint(field, 10, 32)
			if err != nil {
				return false, fmt.Errorf("invalid uid_map field %q: %w", field, err)
			}
			ids[i] = id
		}
		if ids[2] == 0 {
			return false, fmt.Errorf("empty range in uid_map row %q", line)
		}
		mapped = mapped || (ids[0] == 0 && ids[1] == 0)
	}
	return mapped, nil
}

// TestRootUIDMapped checks the root mapping and distinguishes absence from read errors.
func TestRootUIDMapped(t *testing.T) {
	cases := []struct {
		name    string
		files   fstest.MapFS
		mapped  bool
		wantErr bool
	}{
		{name: "root mapped", files: fstest.MapFS{"uid_map": {Data: []byte("0 0 4294967295\n")}}, mapped: true},
		{name: "root mapped in second row", files: fstest.MapFS{"uid_map": {Data: []byte("1000 1000 1\n0 0 1\n")}}, mapped: true},
		{name: "caller only", files: fstest.MapFS{"uid_map": {Data: []byte("1000 1000 1\n")}}},
		{name: "caller mapped as root", files: fstest.MapFS{"uid_map": {Data: []byte("0 1000 1\n")}}},
		{name: "parent root mapped as caller", files: fstest.MapFS{"uid_map": {Data: []byte("1000 0 1\n")}}},
		{name: "absent", files: fstest.MapFS{}},
		{name: "empty", files: fstest.MapFS{"uid_map": {}}, wantErr: true},
		{name: "unreadable", files: fstest.MapFS{"uid_map": {Mode: fs.ModeDir}}, wantErr: true},
		{name: "malformed after root", files: fstest.MapFS{"uid_map": {Data: []byte("0 0 1\ninvalid\n")}}, wantErr: true},
		{name: "oversized", files: fstest.MapFS{"uid_map": {Data: []byte(strings.Repeat("0 0 1\n", 3000))}}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped, err := rootUIDMapped(tc.files)
			if mapped != tc.mapped || (err != nil) != tc.wantErr {
				t.Fatalf("rootUIDMapped = %v, %v; want mapped=%v, error=%v", mapped, err, tc.mapped, tc.wantErr)
			}
		})
	}
}
