package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	schemaVersion                          = "1.0.0"
	compilerVersion                        = "0.3.0"
	evidencePackCompilerVersion            = "0.3.0"
	impactCompilerVersion                  = "0.2.0"
	evidencePackProfile                    = "evaluated_current_exact_normalized_utf8_spans@1.0.0"
	reviewSignatureNamespace               = "cauda-task-evidence-review-v1"
	revocationSignatureNamespace           = "cauda-task-evidence-revocation-v1"
	revocationGenerationSignatureNamespace = "cauda-task-evidence-revocation-generation-v1"
	revocationPointerSignatureNamespace    = "cauda-task-evidence-revocation-pointer-v1"
	maxRequestBytes                        = int64(1 << 20)
	maxCandidateBytes                      = int64(128 << 20)
	maxPolicyBytes                         = int64(1 << 20)
	maxExecutableBytes                     = int64(128 << 20)
	maxRetrievalOutputBytes                = int64(4 << 20)
	maxRetrievalDiagnosticBytes            = int64(64 << 10)
	maxSelectors                           = 64
	maxPolicyVersions                      = 64
	maxFacetValues                         = 256
	maxQueryBytes                          = 512
	maxPurposeBytes                        = 256
	maxIdentifierBytes                     = 512
	maxManifestBytes                       = 16 << 20
	maxReviewOverlayBytes                  = int64(4 << 20)
	maxReviewReceiptBytes                  = int64(64 << 10)
	maxReviewSignatureBytes                = int64(16 << 10)
	maxAllowedSignersBytes                 = int64(1 << 20)
	maxAllowedSignerEntries                = 256
	maxPrincipalsPerSignerLine             = 32
	maxTaskManifestBytes                   = int64(16 << 20)
	maxEvidenceManifestBytes               = int64(128 << 20)
	maxEvidenceManifestFiles               = 100_000
	maxEvidenceManifestSpans               = 1_000_000
	maxEvidencePackRequestBytes            = int64(1 << 20)
	maxEvidencePackItems                   = 256
	maxEvidencePayloadBytes                = int64(4 << 20)
	maxEvidencePackBytes                   = int64(16 << 20)
	maxImpactRequestBytes                  = int64(1 << 20)
	maxImpactManifestBytes                 = int64(16 << 20)
	maxImpactChanges                       = 128
	maxImpactTraversalEntries              = 8_192
	maxImpactTraversalDepth                = 3
	maxImpactPackCount                     = 4_096
	maxImpactTraversalBytes                = int64(256 << 20)
	maxImpactReasons                       = 16_384
	maxRevocationStatementBytes            = int64(64 << 10)
	maxRevocationRecordBytes               = int64(64 << 10)
	maxRevocationRecords                   = 4_096
	maxRevocationRegistryBytes             = int64(64 << 20)
	maxRevocationRegistryEntries           = 8_192
	maxRevocationGenerationBytes           = int64(16 << 20)
	maxRevocationPointerBytes              = int64(1 << 20)
)

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == sha256.Size
}

func marshalDocument(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeStrictCanonical(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("document contains multiple JSON values")
	}
	canonical, err := marshalDocument(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, canonical) {
		return errors.New("document is not canonical JSON")
	}
	return nil
}

func decodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("document contains multiple JSON values")
	}
	return nil
}

func readStableFile(filePath, label string, maximum int64) ([]byte, error) {
	cleanPath := filepath.Clean(filePath)
	if cleanPath != filePath || !filepath.IsAbs(cleanPath) {
		return nil, fmt.Errorf("%s path must be absolute and clean", label)
	}
	if err := validateNoSymlinkPath(cleanPath); err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	before, err := os.Lstat(cleanPath)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maximum {
		return nil, fmt.Errorf("%s is not a bounded regular file", label)
	}
	handle, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be opened", label)
	}
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.Join(fmt.Errorf("%s changed before read", label), handle.Close())
	}
	data, readErr := io.ReadAll(io.LimitReader(handle, maximum+1))
	closeErr := handle.Close()
	after, statErr := os.Lstat(cleanPath)
	if readErr != nil || closeErr != nil || statErr != nil || int64(len(data)) > maximum || !os.SameFile(opened, after) || after.Size() != int64(len(data)) || after.ModTime() != opened.ModTime() {
		return nil, fmt.Errorf("%s changed or exceeded its bound during read", label)
	}
	return data, nil
}

func hashPinnedFile(filePath, label, expected string, maximum int64) ([]byte, error) {
	if !validDigest(expected) {
		return nil, fmt.Errorf("%s SHA-256 pin is invalid", label)
	}
	data, err := readStableFile(filePath, label, maximum)
	if err != nil {
		return nil, err
	}
	if digestBytes(data) != expected {
		return nil, fmt.Errorf("%s SHA-256 does not match the operator pin", label)
	}
	return data, nil
}

func validateNoSymlinkPath(candidate string) error {
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return errors.New("path cannot be resolved")
	}
	current := string(filepath.Separator)
	volume := filepath.VolumeName(abs)
	if volume != "" {
		current = volume + string(filepath.Separator)
	}
	relative := strings.TrimPrefix(abs, current)
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlinks are forbidden")
		}
	}
	return nil
}

func validateNoSymlinkExistingPrefix(candidate string) error {
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	current := abs
	for depth := 0; depth < maxAncestorDepth; depth, current = depth+1, filepath.Dir(current) {
		info, statErr := os.Lstat(current)
		if statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return errors.New("symlinks are forbidden")
			}
			return validateNoSymlinkPath(current)
		}
		if !errors.Is(statErr, fs.ErrNotExist) {
			return statErr
		}
		if filepath.Dir(current) == current {
			return nil
		}
	}
	return fmt.Errorf("path is deeper than %d directories", maxAncestorDepth)
}

func validateDirectory(filePath, label string, mustExist bool) error {
	if !filepath.IsAbs(filePath) {
		return fmt.Errorf("%s path must be absolute", label)
	}
	if mustExist {
		if err := validateNoSymlinkPath(filePath); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		info, err := os.Lstat(filePath)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("%s is not a directory", label)
		}
		return nil
	}
	if err := validateNoSymlinkExistingPrefix(filePath); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

func validateExternalTrustRootFile(externalPath, retainedPath, label string) error {
	if err := validateNoSymlinkPath(externalPath); err != nil {
		return fmt.Errorf("%s external path is unsafe: %w", label, err)
	}
	if err := validateAuthorityFileParent(externalPath, label); err != nil {
		return err
	}
	external, err := os.Lstat(externalPath)
	if err != nil || !external.Mode().IsRegular() || external.Mode()&os.ModeSymlink != 0 ||
		external.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s external trust root is unsafe", label)
	}
	if err := validateAuthorityLeafOwner(external, label); err != nil {
		return err
	}
	retained, err := os.Lstat(retainedPath)
	if err != nil || !retained.Mode().IsRegular() || retained.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s retained trust policy is unsafe", label)
	}
	if os.SameFile(external, retained) {
		return fmt.Errorf("%s retained policy cannot act as its external trust root", label)
	}
	return nil
}

func validateAuthorityFileParent(filePath, label string) error {
	if err := validateNoSymlinkPath(filePath); err != nil {
		return fmt.Errorf("%s authority ancestry is unsafe: %w", label, err)
	}
	effectiveUID, ok := currentUID()
	if !ok {
		return fmt.Errorf("%s authority ancestry cannot be checked: no effective user id", label)
	}
	child := filepath.Clean(filePath)
	directory := filepath.Dir(child)
	for depth := 0; depth < maxAncestorDepth; depth, directory = depth+1, filepath.Dir(directory) {
		info, err := os.Lstat(directory)
		stat, ok := infoSyscallStat(info)
		if err != nil || !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
			(stat.Uid != 0 && stat.Uid != effectiveUID) {
			return fmt.Errorf("%s authority ancestor is not owned by root or the service", label)
		}
		if info.Mode().Perm()&0o022 != 0 {
			if info.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("%s authority ancestor is group- or world-writable without sticky ownership", label)
			}
			childInfo, childErr := os.Lstat(child)
			childStat, childOK := infoSyscallStat(childInfo)
			if childErr != nil || !childOK || (childStat.Uid != 0 && childStat.Uid != effectiveUID) {
				return fmt.Errorf("%s authority child is replaceable through a writable ancestor", label)
			}
		}
		if directory == filepath.Dir(directory) {
			return nil
		}
		child = directory
	}
	return fmt.Errorf("%s authority path is deeper than %d directories", label, maxAncestorDepth)
}

func validateAuthorityDirectory(directoryPath, label string) error {
	if err := validateNoSymlinkPath(directoryPath); err != nil {
		return fmt.Errorf("%s authority ancestry is unsafe: %w", label, err)
	}
	effectiveUID, ok := currentUID()
	if !ok {
		return fmt.Errorf("%s authority ancestry cannot be checked: no effective user id", label)
	}
	child := filepath.Clean(directoryPath)
	directory := child
	for depth := 0; depth < maxAncestorDepth; depth, directory = depth+1, filepath.Dir(directory) {
		info, err := os.Lstat(directory)
		stat, ok := infoSyscallStat(info)
		if err != nil || !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
			(stat.Uid != 0 && stat.Uid != effectiveUID) {
			return fmt.Errorf("%s authority ancestor is not owned by root or the service", label)
		}
		if info.Mode().Perm()&0o022 != 0 {
			if info.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("%s authority ancestor is group- or world-writable without sticky ownership", label)
			}
			if directory != child {
				childInfo, childErr := os.Lstat(child)
				childStat, childOK := infoSyscallStat(childInfo)
				if childErr != nil || !childOK || (childStat.Uid != 0 && childStat.Uid != effectiveUID) {
					return fmt.Errorf("%s authority child is replaceable through a writable ancestor", label)
				}
			}
		}
		if directory == filepath.Dir(directory) {
			return nil
		}
		child = directory
	}
	return fmt.Errorf("%s authority path is deeper than %d directories", label, maxAncestorDepth)
}

func infoSyscallStat(info fs.FileInfo) (*syscall.Stat_t, bool) {
	if info == nil {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return stat, ok
}

func validateAuthorityLeafOwner(info fs.FileInfo, label string) error {
	stat, ok := infoSyscallStat(info)
	uid, known := currentUID()
	if !ok || !known || (stat.Uid != 0 && stat.Uid != uid) {
		return fmt.Errorf("%s authority file is not owned by root or the service", label)
	}
	return nil
}

func isWithin(base, candidate string) bool {
	relative, err := filepath.Rel(base, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func pathsOverlap(first, second string) bool {
	return isWithin(first, second) || isWithin(second, first)
}

func parseCanonicalUTC(value string) (time.Time, error) {
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil || parsed.Format("2006-01-02T15:04:05Z") != value {
		return time.Time{}, errors.New("timestamp must be canonical UTC RFC3339 seconds")
	}
	return parsed, nil
}

func validBoundedString(value string, maximum int, allowEmpty bool) bool {
	if !utf8.ValidString(value) || len(value) > maximum || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	return allowEmpty || value != ""
}

func validateSortedUnique(label string, values []string, maximum int) error {
	if len(values) > maximum {
		return fmt.Errorf("%s exceed %d entries", label, maximum)
	}
	for index, value := range values {
		if !validBoundedString(value, maxIdentifierBytes, false) {
			return fmt.Errorf("%s contains an invalid value", label)
		}
		if index > 0 && values[index-1] >= value {
			return fmt.Errorf("%s must be sorted and unique", label)
		}
	}
	return nil
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func writeImmutableManifest(root, payloadHash string, data []byte) (string, error) {
	if !validDigest(payloadHash) {
		return "", errors.New("manifest payload hash is invalid")
	}
	if int64(len(data)) > maxManifestBytes {
		return "", errors.New("manifest exceeds hard byte bound")
	}
	if err := validateDirectory(root, "output store", false); err != nil {
		return "", err
	}
	return writeImmutableObject(root, "task-evidence-manifests", payloadHash, data, maxManifestBytes, ".json")
}

func writeImmutableEvidencePack(root, payloadHash string, data []byte) (string, error) {
	if !validDigest(payloadHash) {
		return "", errors.New("evidence pack payload hash is invalid")
	}
	if int64(len(data)) > maxEvidencePackBytes {
		return "", errors.New("evidence pack exceeds hard byte bound")
	}
	if err := validateDirectory(root, "output store", false); err != nil {
		return "", err
	}
	return writeImmutableObject(root, "evidence-packs", payloadHash, data, maxEvidencePackBytes, ".json")
}

func writeImmutableImpactManifest(root, payloadHash string, data []byte) (string, error) {
	if !validDigest(payloadHash) {
		return "", errors.New("impact manifest payload hash is invalid")
	}
	if int64(len(data)) > maxImpactManifestBytes {
		return "", errors.New("impact manifest exceeds hard byte bound")
	}
	if err := validateDirectory(root, "output store", false); err != nil {
		return "", err
	}
	return writeImmutableObject(root, "impact-manifests", payloadHash, data, maxImpactManifestBytes, ".json")
}

func writeImmutableRevocationStatement(root, payloadHash string, data []byte) (string, error) {
	if !validDigest(payloadHash) {
		return "", errors.New("revocation statement payload hash is invalid")
	}
	if int64(len(data)) > maxRevocationStatementBytes {
		return "", errors.New("revocation statement exceeds hard byte bound")
	}
	if err := validateDirectory(root, "revocation store", false); err != nil {
		return "", err
	}
	return writeImmutableObject(root, "task-evidence-revocation-statements", payloadHash, data,
		maxRevocationStatementBytes, ".json")
}

func writeImmutableRevocationRecord(root, payloadHash string, data []byte) (string, error) {
	if !validDigest(payloadHash) {
		return "", errors.New("revocation record payload hash is invalid")
	}
	if int64(len(data)) > maxRevocationRecordBytes {
		return "", errors.New("revocation record exceeds hard byte bound")
	}
	if err := validateDirectory(root, "revocation store", false); err != nil {
		return "", err
	}
	return writeImmutableObject(root, "task-evidence-revocation-records", payloadHash, data,
		maxRevocationRecordBytes, ".json")
}

func writeImmutableObject(root, collection, payloadHash string, data []byte, maximum int64, extension string) (publishedPath string, err error) {
	if err := validateImmutableObjectParams(collection, payloadHash, data, maximum, extension); err != nil {
		return "", err
	}
	absoluteRoot, rooted, rootInfo, err := openOutputStoreRoot(root)
	if err != nil {
		return "", err
	}
	defer func() {
		err = errors.Join(err, rooted.Close())
	}()
	hexDigest := strings.TrimPrefix(payloadHash, "sha256:")
	directory, directoryRoot, directoryInfo, err := openOutputDirectoryRoot(rooted, collection, hexDigest)
	if err != nil {
		return "", err
	}
	defer func() {
		err = errors.Join(err, directoryRoot.Close())
	}()
	temporary, temporaryName, temporaryInfo, err := writeRootTemporaryObject(directoryRoot, data)
	if err != nil {
		return "", err
	}
	if err := verifyStoreAndDirectoryBindings(absoluteRoot, rooted, rootInfo, directory, directoryRoot, directoryInfo); err != nil {
		return "", errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	finalName := hexDigest + extension
	if err := linkAndVerifyImmutableObject(directoryRoot, temporary, temporaryName, finalName, temporaryInfo, data, maximum); err != nil {
		return "", err
	}
	if err := verifyStoreAndDirectoryBindings(absoluteRoot, rooted, rootInfo, directory, directoryRoot, directoryInfo); err != nil {
		return "", err
	}
	return filepath.Join(absoluteRoot, directory, finalName), nil
}

func validateImmutableObjectParams(collection, payloadHash string, data []byte, maximum int64, extension string) error {
	if !validDigest(payloadHash) {
		return errors.New("object payload hash is invalid")
	}
	if len(data) == 0 {
		return errors.New("object must not be empty")
	}
	if int64(len(data)) > maximum {
		return errors.New("object exceeds hard byte bound")
	}
	if !validBoundedString(collection, 128, false) || strings.Contains(collection, ".") || strings.ContainsAny(collection, `/\\`) {
		return errors.New("object collection is invalid")
	}
	switch extension {
	case ".json", ".sshsig", ".allowed_signers":
		return nil
	default:
		return errors.New("object extension is invalid")
	}
}

func openOutputStoreRoot(root string) (string, *os.Root, fs.FileInfo, error) {
	if err := validateDirectory(root, "output store", false); err != nil {
		return "", nil, nil, err
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", nil, nil, err
	}
	if err := os.MkdirAll(absoluteRoot, 0o750); err != nil {
		return "", nil, nil, err
	}
	if err := validateNoSymlinkPath(absoluteRoot); err != nil {
		return "", nil, nil, err
	}
	rooted, err := os.OpenRoot(absoluteRoot)
	if err != nil {
		return "", nil, nil, err
	}
	rootInfo, err := rooted.Stat(".")
	if err != nil || !rootInfo.IsDir() {
		return "", nil, nil, errors.Join(errors.New("output store root is not a directory"), rooted.Close())
	}
	if err := verifyOutputRootBinding(absoluteRoot, rooted, rootInfo); err != nil {
		return "", nil, nil, errors.Join(err, rooted.Close())
	}
	return absoluteRoot, rooted, rootInfo, nil
}

func openOutputDirectoryRoot(rooted *os.Root, collection, hexDigest string) (string, *os.Root, fs.FileInfo, error) {
	directory := filepath.Join(collection, "sha256", hexDigest[:2])
	if err := ensureRootDirectories(rooted, directory); err != nil {
		return "", nil, nil, err
	}
	if err := syncRootDirectoryChain(rooted, directory); err != nil {
		return "", nil, nil, err
	}
	directoryRoot, err := rooted.OpenRoot(directory)
	if err != nil {
		return "", nil, nil, err
	}
	directoryInfo, err := directoryRoot.Stat(".")
	if err != nil || !directoryInfo.IsDir() {
		return "", nil, nil, errors.Join(errors.New("content-addressed object parent is not a directory"), directoryRoot.Close())
	}
	if err := verifyRootDirectoryBinding(rooted, directory, directoryRoot, directoryInfo); err != nil {
		return "", nil, nil, errors.Join(err, directoryRoot.Close())
	}
	return directory, directoryRoot, directoryInfo, nil
}

func closeAndRemoveRootTemporary(temporary *os.File, directoryRoot *os.Root, temporaryName string) error {
	var err error
	if temporary != nil {
		err = errors.Join(err, temporary.Close())
	}
	if directoryRoot != nil && temporaryName != "" {
		err = errors.Join(err, directoryRoot.Remove(temporaryName))
	}
	return err
}

func writeRootTemporaryObject(directoryRoot *os.Root, data []byte) (*os.File, string, fs.FileInfo, error) {
	temporary, temporaryName, err := createRootTemporary(directoryRoot, ".")
	if err != nil {
		return nil, "", nil, err
	}
	written, err := temporary.Write(data)
	if err != nil || written != len(data) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, "", nil, errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	if err := temporary.Chmod(0o444); err != nil {
		return nil, "", nil, errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	// Chmod precedes Sync so both the bytes and the published immutable mode are
	// durable before the inode receives its content-addressed hard link.
	if err := temporary.Sync(); err != nil {
		return nil, "", nil, errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	temporaryInfo, err := temporary.Stat()
	if err != nil || !temporaryInfo.Mode().IsRegular() || temporaryInfo.Mode().Perm() != 0o444 || temporaryInfo.Size() != int64(len(data)) {
		return nil, "", nil, errors.Join(errors.New("staged content-addressed object is invalid"), closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	return temporary, temporaryName, temporaryInfo, nil
}

func verifyExistingImmutableObject(existing []byte, existingInfo, temporaryInfo fs.FileInfo, readErr error, expected []byte, created bool) error {
	if readErr != nil || !bytes.Equal(existing, expected) {
		return errors.New("concurrent content-addressed object differs")
	}
	if created && !os.SameFile(temporaryInfo, existingInfo) {
		return errors.New("concurrent content-addressed object differs")
	}
	return nil
}

func verifyPublishedImmutableFile(finalInfo, existingInfo fs.FileInfo, expectedLength int) error {
	if finalInfo.Mode()&os.ModeSymlink != 0 || !finalInfo.Mode().IsRegular() {
		return errors.New("content-addressed object changed before publication completed")
	}
	if finalInfo.Mode().Perm() != 0o444 || finalInfo.Size() != int64(expectedLength) {
		return errors.New("content-addressed object changed before publication completed")
	}
	if !os.SameFile(existingInfo, finalInfo) {
		return errors.New("content-addressed object changed before publication completed")
	}
	return nil
}

func linkAndVerifyImmutableObject(
	directoryRoot *os.Root,
	temporary *os.File,
	temporaryName, finalName string,
	temporaryInfo fs.FileInfo,
	data []byte,
	maximum int64,
) error {
	created := false
	if err := directoryRoot.Link(temporaryName, finalName); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
		}
	} else {
		created = true
	}
	existing, existingInfo, readErr := readRootImmutableObject(directoryRoot, finalName, maximum)
	if err := verifyExistingImmutableObject(existing, existingInfo, temporaryInfo, readErr, data, created); err != nil {
		return errors.Join(err, closeAndRemoveRootTemporary(temporary, directoryRoot, temporaryName))
	}
	if err := temporary.Close(); err != nil {
		return errors.Join(err, directoryRoot.Remove(temporaryName))
	}
	if err := directoryRoot.Remove(temporaryName); err != nil {
		return err
	}
	if err := syncRootDirectory(directoryRoot, "."); err != nil {
		return err
	}
	finalInfo, err := directoryRoot.Lstat(finalName)
	if err != nil {
		return errors.New("content-addressed object changed before publication completed")
	}
	return verifyPublishedImmutableFile(finalInfo, existingInfo, len(data))
}

func verifyStoreAndDirectoryBindings(absoluteRoot string, rooted *os.Root, rootInfo fs.FileInfo, directory string, directoryRoot *os.Root, directoryInfo fs.FileInfo) error {
	if err := verifyRootDirectoryBinding(rooted, directory, directoryRoot, directoryInfo); err != nil {
		return err
	}
	return verifyOutputRootBinding(absoluteRoot, rooted, rootInfo)
}

func ensureRootDirectories(root *os.Root, directory string) error {
	current := ""
	for _, component := range strings.Split(filepath.ToSlash(directory), "/") {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		info, err := root.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			if err := root.Mkdir(current, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			info, err = root.Lstat(current)
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("output store parent contains a symlink or non-directory component")
		}
	}
	return nil
}

func validateRootDirectories(root *os.Root, directory string) error {
	current := ""
	for _, component := range strings.Split(filepath.ToSlash(directory), "/") {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		info, err := root.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("output store parent contains a symlink or non-directory component")
		}
	}
	return nil
}

func verifyRootDirectoryBinding(parent *os.Root, relative string, directory *os.Root, expected fs.FileInfo) error {
	if err := validateRootDirectories(parent, relative); err != nil {
		return err
	}
	named, err := parent.Lstat(relative)
	if err != nil || named.Mode()&os.ModeSymlink != 0 || !named.IsDir() {
		return errors.New("content-addressed object parent is no longer a directory")
	}
	opened, err := directory.Stat(".")
	if err != nil || !opened.IsDir() || !os.SameFile(expected, opened) || !os.SameFile(opened, named) {
		return errors.New("content-addressed object parent changed during publication")
	}
	return nil
}

func verifyOutputRootBinding(rootPath string, root *os.Root, expected fs.FileInfo) error {
	if err := validateNoSymlinkPath(rootPath); err != nil {
		return err
	}
	named, err := os.Lstat(rootPath)
	if err != nil || named.Mode()&os.ModeSymlink != 0 || !named.IsDir() {
		return errors.New("output store root is no longer a directory")
	}
	opened, err := root.Stat(".")
	if err != nil || !opened.IsDir() || !os.SameFile(expected, opened) || !os.SameFile(opened, named) {
		return errors.New("output store root changed during publication")
	}
	return nil
}

func createRootTemporary(root *os.Root, directory string) (*os.File, string, error) {
	for range 16 {
		random := make([]byte, 16)
		if _, err := rand.Read(random); err != nil {
			return nil, "", err
		}
		relative := filepath.Join(directory, ".task-evidence-"+hex.EncodeToString(random)+".tmp")
		handle, err := root.OpenFile(relative, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return handle, relative, err
	}
	return nil, "", errors.New("cannot allocate a unique content-addressed staging file")
}

func readRootImmutableObject(root *os.Root, relative string, maximum int64) ([]byte, fs.FileInfo, error) {
	if maximum < 0 {
		return nil, nil, errors.New("immutable object read bound is invalid")
	}
	parent := filepath.Dir(relative)
	if err := validateRootDirectories(root, parent); err != nil {
		return nil, nil, err
	}
	before, err := root.Lstat(relative)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() ||
		before.Mode().Perm() != 0o444 || before.Size() < 1 || before.Size() > maximum {
		return nil, nil, errors.New("content-addressed object is not an immutable bounded regular file")
	}
	handle, err := root.Open(relative)
	if err != nil {
		return nil, nil, err
	}
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Mode().Perm() != 0o444 {
		return nil, nil, errors.Join(errors.New("content-addressed object changed before read"), handle.Close())
	}
	data, readErr := io.ReadAll(io.LimitReader(handle, maximum+1))
	syncErr := handle.Sync()
	afterHandle, handleStatErr := handle.Stat()
	afterPath, pathStatErr := root.Lstat(relative)
	directoryErr := validateRootDirectories(root, parent)
	closeErr := handle.Close()
	if readErr != nil || syncErr != nil || handleStatErr != nil || pathStatErr != nil || directoryErr != nil || closeErr != nil ||
		int64(len(data)) > maximum || !os.SameFile(opened, afterHandle) || !os.SameFile(afterHandle, afterPath) ||
		afterHandle.Mode().Perm() != 0o444 || afterPath.Mode().Perm() != 0o444 ||
		afterHandle.Size() != int64(len(data)) || afterPath.Size() != int64(len(data)) ||
		afterHandle.ModTime() != opened.ModTime() || afterPath.ModTime() != opened.ModTime() {
		return nil, nil, errors.New("content-addressed object changed or exceeded its bound during read")
	}
	return data, afterHandle, nil
}

func syncRootDirectory(root *os.Root, relative string) error {
	if err := validateRootDirectories(root, relative); err != nil {
		return err
	}
	before, err := root.Lstat(relative)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
		return errors.New("content-addressed object parent is not a directory")
	}
	handle, err := root.Open(relative)
	if err != nil {
		return err
	}
	opened, statErr := handle.Stat()
	syncErr := handle.Sync()
	after, afterErr := root.Lstat(relative)
	closeErr := handle.Close()
	if statErr != nil || syncErr != nil || afterErr != nil || closeErr != nil ||
		!opened.IsDir() || !os.SameFile(before, opened) || !os.SameFile(opened, after) {
		return errors.New("content-addressed object parent changed during sync")
	}
	return validateRootDirectories(root, relative)
}

func syncRootDirectoryChain(root *os.Root, relative string) error {
	paths := []string{"."}
	current := ""
	for _, component := range strings.Split(filepath.ToSlash(relative), "/") {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		paths = append(paths, current)
	}
	for index := len(paths) - 1; index >= 0; index-- {
		if err := syncRootDirectory(root, paths[index]); err != nil {
			return err
		}
	}
	return nil
}

// maxAncestorDepth bounds every walk from a path up to the file system root (HISS-02).
const maxAncestorDepth = 256

// currentUID is the process's effective user id as the uint32 file owners carry; false where the
// platform has none (os.Geteuid returns -1 on Windows) or the value does not fit.
func currentUID() (uint32, bool) {
	return uidOf(os.Geteuid())
}

// uidOf converts a user id from os.Geteuid to the uint32 of syscall.Stat_t without wrapping.
func uidOf(uid int) (uint32, bool) {
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return 0, false
	}
	return uint32(uid), true
}
