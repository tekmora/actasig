package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type revocationClosureBinding struct {
	RecordID             string `json:"record_id"`
	RecordDocumentSHA256 string `json:"record_document_sha256"`
	RecordDocumentBytes  int64  `json:"record_document_bytes"`
}

func scanPostReviewRevocationRegistry(config ImpactConfig, assessedAtText string) (revocationRegistryScan, error) {
	result := revocationRegistryScan{ByAncestry: make(map[string]verifiedPostReviewRevocation)}
	result.Metrics = RevocationRegistryMetrics{
		State: "verified_empty", ClosureSHA256: revocationClosureSHA256(nil),
		MaximumRecordCount: maxRevocationRecords, MaximumRecordBytes: maxRevocationRegistryBytes,
		MaximumTraversalEntries: maxRevocationRegistryEntries,
	}
	assessedAt, _ := parseCanonicalUTC(assessedAtText)
	collection := filepath.Join(config.OutputStoreRoot, "task-evidence-revocation-records")
	info, err := os.Lstat(collection)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return revocationRegistryScan{}, errors.New("post-review revocation registry is not a safe directory")
	}
	if err := validateNoSymlinkPath(collection); err != nil {
		return revocationRegistryScan{}, err
	}
	entriesUsed := 1
	rootEntries, err := readBoundedDirectoryEntries(collection, maxRevocationRegistryEntries-entriesUsed)
	if err != nil {
		return revocationRegistryScan{}, fmt.Errorf("post-review revocation registry: %w", err)
	}
	if len(rootEntries) == 0 {
		return result, nil
	}
	if len(rootEntries) != 1 || rootEntries[0].Name() != "sha256" || !rootEntries[0].IsDir() {
		return revocationRegistryScan{}, errors.New("post-review revocation registry has a non-canonical root entry")
	}
	entriesUsed++
	shaRoot := filepath.Join(collection, "sha256")
	prefixEntries, err := readBoundedDirectoryEntries(shaRoot, maxRevocationRegistryEntries-entriesUsed)
	if err != nil {
		return revocationRegistryScan{}, fmt.Errorf("post-review revocation registry: %w", err)
	}
	closure := make([]revocationClosureBinding, 0)
	seenStatements := make(map[string]struct{})
	for _, prefixEntry := range prefixEntries {
		entriesUsed++
		if entriesUsed > maxRevocationRegistryEntries || !prefixEntry.IsDir() || !validHexPrefix(prefixEntry.Name()) {
			return revocationRegistryScan{}, errors.New("post-review revocation registry has a non-canonical prefix")
		}
		prefixPath := filepath.Join(shaRoot, prefixEntry.Name())
		objectEntries, err := readBoundedDirectoryEntries(prefixPath, maxRevocationRegistryEntries-entriesUsed)
		if err != nil {
			return revocationRegistryScan{}, fmt.Errorf("post-review revocation registry: %w", err)
		}
		for _, objectEntry := range objectEntries {
			entriesUsed++
			if entriesUsed > maxRevocationRegistryEntries || objectEntry.IsDir() || objectEntry.Type()&os.ModeSymlink != 0 {
				return revocationRegistryScan{}, errors.New("post-review revocation registry has a non-canonical object")
			}
			relative := filepath.ToSlash(filepath.Join("sha256", prefixEntry.Name(), objectEntry.Name()))
			hexDigest, canonical := revocationRecordFilenameDigest(relative)
			entryInfo, infoErr := objectEntry.Info()
			if infoErr != nil || !canonical || !entryInfo.Mode().IsRegular() || entryInfo.Mode().Perm() != 0o444 ||
				entryInfo.Size() < 1 || entryInfo.Size() > maxRevocationRecordBytes {
				return revocationRegistryScan{}, errors.New("post-review revocation registry record identity, mode or size is invalid")
			}
			path := filepath.Join(prefixPath, objectEntry.Name())
			recordBytes, err := readImmutableObject(path, "post-review revocation registry record", maxRevocationRecordBytes)
			if err != nil {
				return revocationRegistryScan{}, err
			}
			var record RevocationRegistryRecord
			if err := decodeStrictCanonical(recordBytes, &record); err != nil {
				return revocationRegistryScan{}, fmt.Errorf("post-review revocation registry record: %w", err)
			}
			if err := validateRevocationRegistryRecord(record); err != nil {
				return revocationRegistryScan{}, err
			}
			if record.RecordPayloadSHA256 != "sha256:"+hexDigest {
				return revocationRegistryScan{}, errors.New("post-review revocation record path differs from its payload identity")
			}
			statementBytes, err := readRevocationStatementArtifact(config.OutputStoreRoot, record)
			if err != nil {
				return revocationRegistryScan{}, err
			}
			if digestBytes(statementBytes) != record.StatementDocumentSHA256 {
				return revocationRegistryScan{}, errors.New("post-review revocation statement document binding is invalid")
			}
			var statement PostReviewRevocationStatement
			if err := decodeStrictCanonical(statementBytes, &statement); err != nil {
				return revocationRegistryScan{}, fmt.Errorf("post-review revocation statement: %w", err)
			}
			if statement.StatementID != record.StatementID {
				return revocationRegistryScan{}, errors.New("post-review revocation record targets another statement")
			}
			if err := validatePostReviewRevocationStatementEnvelope(statement); err != nil {
				return revocationRegistryScan{}, err
			}
			issuedAt, err := parseCanonicalUTC(statement.IssuedAt)
			if err != nil {
				return revocationRegistryScan{}, err
			}
			// Bitemporal fail-closed rule: a statement not yet issued at the explicit
			// assessment time is outside that historical registry projection. Its
			// signature, ancestry and identity cannot affect the historical result.
			if issuedAt.After(assessedAt) {
				continue
			}
			result.Metrics.EvaluatedRecordCount++
			result.Metrics.EvaluatedRecordBytes += int64(len(recordBytes))
			if result.Metrics.EvaluatedRecordCount > maxRevocationRecords ||
				result.Metrics.EvaluatedRecordBytes > maxRevocationRegistryBytes {
				return revocationRegistryScan{}, errors.New("post-review revocation registry exceeds its record or byte bound")
			}
			if _, duplicate := seenStatements[statement.StatementID]; duplicate {
				return revocationRegistryScan{}, errors.New("post-review revocation registry replays one signed statement")
			}
			seenStatements[statement.StatementID] = struct{}{}
			signatureBytes, err := readReviewArtifact(config.OutputStoreRoot, record.SignatureObjectPath,
				"task-evidence-revocation-signatures", record.SignatureSHA256, ".sshsig",
				maxReviewSignatureBytes, "post-review revocation signature")
			if err != nil {
				return revocationRegistryScan{}, err
			}
			policyBytes, err := readReviewArtifact(config.OutputStoreRoot, record.TrustPolicyObjectPath,
				"task-evidence-revocation-trust-policies", record.TrustPolicySHA256, ".allowed_signers",
				maxAllowedSignersBytes, "retained revocation trust policy")
			if err != nil {
				return revocationRegistryScan{}, err
			}
			if err := validateRecordStatementBinding(record, statement, statementBytes, signatureBytes, policyBytes); err != nil {
				return revocationRegistryScan{}, err
			}
			externalPolicy, err := readStableFile(config.ExternalRevocationAllowedSignersPath,
				"external revocation allowed signers", maxAllowedSignersBytes)
			if err != nil {
				return revocationRegistryScan{}, err
			}
			if !bytes.Equal(externalPolicy, policyBytes) || digestBytes(externalPolicy) != record.TrustPolicySHA256 {
				return revocationRegistryScan{}, errors.New("external revocation trust root differs from the retained registry policy")
			}
			if err := validateExternalTrustRootFile(config.ExternalRevocationAllowedSignersPath,
				filepath.Join(config.OutputStoreRoot, filepath.FromSlash(record.TrustPolicyObjectPath)),
				"revocation"); err != nil {
				return revocationRegistryScan{}, err
			}
			if err := validateAllowedSignersPolicy(externalPolicy, statement.Issuer); err != nil {
				return revocationRegistryScan{}, fmt.Errorf("revocation allowed signers: %w", err)
			}
			if err := verifySSHSIG(statementBytes, signatureBytes, externalPolicy, statement.Issuer,
				revocationSignatureNamespace); err != nil {
				return revocationRegistryScan{}, fmt.Errorf("post-review revocation signature verification failed: %w", err)
			}
			manifestPath, err := immutableObjectPath(config.TaskManifestStoreRoot, "task-evidence-manifests",
				statement.TaskEvidenceManifestHash, ".json")
			if err != nil {
				return revocationRegistryScan{}, err
			}
			manifest, receipt, err := loadExactReviewedManifest(manifestPath,
				statement.TaskEvidenceManifestDocumentSHA256, config.TaskManifestStoreRoot,
				config.ExternalAllowedSignersPath, config.ExternalReviewPolicyAllowedSignersPath)
			if err != nil {
				return revocationRegistryScan{}, fmt.Errorf("post-review revocation target ancestry: %w", err)
			}
			if err := validatePostReviewRevocationStatement(statement, manifest, receipt); err != nil {
				return revocationRegistryScan{}, err
			}
			key := revocationAncestryKey(manifest.ManifestID, manifest.ManifestHash,
				statement.TaskEvidenceManifestDocumentSHA256, receipt.ReceiptID)
			if _, conflict := result.ByAncestry[key]; conflict {
				return revocationRegistryScan{}, errors.New("post-review revocation registry contains conflicting statements for one exact review ancestry")
			}
			result.ByAncestry[key] = verifiedPostReviewRevocation{Statement: statement, Record: record}
			closure = append(closure, revocationClosureBinding{
				RecordID: record.RecordID, RecordDocumentSHA256: digestBytes(recordBytes),
				RecordDocumentBytes: int64(len(recordBytes)),
			})
		}
	}
	sort.Slice(closure, func(first, second int) bool { return closure[first].RecordID < closure[second].RecordID })
	result.Metrics.ClosureSHA256 = revocationClosureSHA256(closure)
	result.Metrics.EffectiveRevocationCount = len(result.ByAncestry)
	if len(closure) > 0 {
		result.Metrics.State = "verified_signed_closure"
	}
	return result, nil
}

func readRevocationStatementArtifact(storeRoot string, record RevocationRegistryRecord) ([]byte, error) {
	expected, err := immutableObjectRelative("task-evidence-revocation-statements",
		record.StatementPayloadSHA256, ".json")
	if err != nil || record.StatementObjectPath != expected || filepath.IsAbs(record.StatementObjectPath) ||
		strings.Contains(record.StatementObjectPath, "\\") {
		return nil, errors.New("post-review revocation statement object path is not canonical")
	}
	data, err := readImmutableObject(filepath.Join(storeRoot, filepath.FromSlash(record.StatementObjectPath)),
		"post-review revocation statement", maxRevocationStatementBytes)
	if err != nil {
		return nil, err
	}
	if digestBytes(data) != record.StatementDocumentSHA256 {
		return nil, errors.New("post-review revocation statement whole-document SHA-256 is invalid")
	}
	return data, nil
}

func revocationClosureSHA256(bindings []revocationClosureBinding) string {
	if bindings == nil {
		bindings = []revocationClosureBinding{}
	}
	data, _ := json.Marshal(bindings)
	return digestBytes(data)
}

func revocationRecordFilenameDigest(relative string) (string, bool) {
	parts := strings.Split(filepath.ToSlash(relative), "/")
	if len(parts) != 3 || parts[0] != "sha256" || len(parts[1]) != 2 || !strings.HasSuffix(parts[2], ".json") {
		return "", false
	}
	digest := strings.TrimSuffix(parts[2], ".json")
	decoded, err := hex.DecodeString(digest)
	return digest, err == nil && len(decoded) == 32 && strings.ToLower(digest) == digest && strings.HasPrefix(digest, parts[1])
}
