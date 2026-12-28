package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const (
	globalRevocationGenerationKind       = "task_evidence_global_revocation_generation"
	signedRevocationGenerationKind       = "task_evidence_signed_global_revocation_generation"
	globalRevocationGenerationState      = "immutable_complete_closure"
	signedRevocationGenerationState      = "verified_signed_global_closure"
	globalRevocationGenerationCollection = "task-evidence-revocation-generations"
	signedRevocationGenerationCollection = "task-evidence-signed-revocation-generations"
)

func PrepareGlobalRevocationGeneration(config PrepareGlobalRevocationGenerationConfig) (PrepareGlobalRevocationGenerationResult, error) {
	var zero PrepareGlobalRevocationGenerationResult
	if err := validateGlobalRevocationGenerationConfig(config); err != nil {
		return zero, err
	}
	generatedAt, _ := parseCanonicalUTC(config.GeneratedAt)
	expiresAt, _ := parseCanonicalUTC(config.ExpiresAt)
	if !expiresAt.After(generatedAt) {
		return zero, errors.New("global revocation generation expiry must follow generation time")
	}
	generationPolicy, err := readStableFile(config.ExternalGenerationAllowedSignersPath,
		"external global revocation generation allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if err := validateAllowedSignersPolicy(generationPolicy, config.Issuer); err != nil {
		return zero, fmt.Errorf("global revocation generation allowed signers: %w", err)
	}

	impactConfig := ImpactConfig{
		TaskManifestStoreRoot:                  config.TaskManifestStoreRoot,
		OutputStoreRoot:                        config.OutputStoreRoot,
		ExternalAllowedSignersPath:             config.ExternalReviewAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
	}
	first, err := scanPostReviewRevocationRegistry(impactConfig, config.GeneratedAt)
	if err != nil {
		return zero, fmt.Errorf("global revocation generation first closure scan: %w", err)
	}
	second, err := scanPostReviewRevocationRegistry(impactConfig, config.GeneratedAt)
	if err != nil || !revocationScansEqual(first, second) {
		return zero, errors.New("global revocation registry changed during generation")
	}
	entries, err := globalRevocationEntries(config.OutputStoreRoot, first)
	if err != nil {
		return zero, err
	}

	var baseID, baseSHA *string
	if config.BaseGenerationPath != "" {
		base, _, err := loadGlobalRevocationGeneration(config.BaseGenerationPath,
			config.BaseGenerationDocumentSHA256, config.OutputStoreRoot)
		if err != nil {
			return zero, fmt.Errorf("base global revocation generation: %w", err)
		}
		baseGeneratedAt, _ := parseCanonicalUTC(base.GeneratedAt)
		if !generatedAt.After(baseGeneratedAt) {
			return zero, errors.New("global revocation generation time must advance beyond its base")
		}
		if err := requireMonotonicRevocationEntries(base.Entries, entries); err != nil {
			return zero, err
		}
		baseID, baseSHA = &base.GenerationID, &config.BaseGenerationDocumentSHA256
	}
	core := GlobalRevocationGenerationCore{
		SchemaVersion: schemaVersion, GenerationKind: globalRevocationGenerationKind,
		State: globalRevocationGenerationState, BaseGenerationID: baseID,
		BaseGenerationDocumentSHA256: baseSHA, GeneratedAt: config.GeneratedAt, ExpiresAt: config.ExpiresAt,
		RegistryClosureSHA256: first.Metrics.ClosureSHA256,
		RecordCount:           first.Metrics.EvaluatedRecordCount, RecordBytes: first.Metrics.EvaluatedRecordBytes,
		GenerationIssuer: config.Issuer, GenerationTrustPolicySHA256: digestBytes(generationPolicy),
		SignatureNamespace: revocationGenerationSignatureNamespace, Entries: entries,
	}
	generation, err := sealGlobalRevocationGeneration(core)
	if err != nil {
		return zero, err
	}
	document, err := marshalDocument(generation)
	if err != nil {
		return zero, err
	}
	path, err := writeImmutableObject(config.OutputStoreRoot, globalRevocationGenerationCollection,
		generation.GenerationPayloadSHA256, document, maxRevocationGenerationBytes, ".json")
	if err != nil {
		return zero, err
	}
	return PrepareGlobalRevocationGenerationResult{Generation: generation, GenerationPath: path,
		GenerationDocumentSHA256: digestBytes(document)}, nil
}

func RegisterGlobalRevocationGeneration(config RegisterGlobalRevocationGenerationConfig) (RegisterGlobalRevocationGenerationResult, error) {
	var zero RegisterGlobalRevocationGenerationResult
	if err := validateRegisterGlobalRevocationGenerationConfig(config); err != nil {
		return zero, err
	}
	generation, generationBytes, err := loadGlobalRevocationGeneration(config.GenerationPath,
		config.GenerationDocumentSHA256, config.OutputStoreRoot)
	if err != nil {
		return zero, err
	}
	signature, err := readStableFile(config.SignaturePath, "global revocation generation signature",
		maxReviewSignatureBytes)
	if err != nil {
		return zero, err
	}
	policy, err := readStableFile(config.ExternalGenerationAllowedSignersPath,
		"external global revocation generation allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if digestBytes(policy) != generation.GenerationTrustPolicySHA256 {
		return zero, errors.New("global revocation generation trust root differs from the signed generation binding")
	}
	if err := validateAllowedSignersPolicy(policy, generation.GenerationIssuer); err != nil {
		return zero, fmt.Errorf("global revocation generation allowed signers: %w", err)
	}
	if err := verifySSHSIG(generationBytes, signature, policy, generation.GenerationIssuer,
		revocationGenerationSignatureNamespace); err != nil {
		return zero, fmt.Errorf("global revocation generation signature verification failed: %w", err)
	}
	if err := verifyGlobalRevocationGenerationEntries(generation, config.TaskManifestStoreRoot,
		config.OutputStoreRoot, config.ExternalReviewAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
		config.ExternalRevocationAllowedSignersPath); err != nil {
		return zero, err
	}

	generationRelative, _ := immutableObjectRelative(globalRevocationGenerationCollection,
		generation.GenerationPayloadSHA256, ".json")
	signaturePath, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-generation-signatures", digestBytes(signature), signature,
		maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return zero, err
	}
	policyPath, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-generation-trust-policies", digestBytes(policy), policy,
		maxAllowedSignersBytes, ".allowed_signers")
	if err != nil {
		return zero, err
	}
	signatureRelative, _ := filepath.Rel(config.OutputStoreRoot, signaturePath)
	policyRelative, _ := filepath.Rel(config.OutputStoreRoot, policyPath)
	core := SignedGlobalRevocationGenerationCore{
		SchemaVersion: schemaVersion, RecordKind: signedRevocationGenerationKind,
		State: signedRevocationGenerationState, GenerationID: generation.GenerationID,
		GenerationPayloadSHA256:  generation.GenerationPayloadSHA256,
		GenerationDocumentSHA256: config.GenerationDocumentSHA256,
		GenerationObjectPath:     generationRelative, SignatureSHA256: digestBytes(signature),
		SignatureObjectPath: filepath.ToSlash(signatureRelative), TrustPolicySHA256: digestBytes(policy),
		TrustPolicyObjectPath: filepath.ToSlash(policyRelative), Issuer: generation.GenerationIssuer,
		SignatureNamespace: revocationGenerationSignatureNamespace, RegisteredAt: generation.GeneratedAt,
	}
	registration, err := sealSignedGlobalRevocationGeneration(core)
	if err != nil {
		return zero, err
	}
	document, err := marshalDocument(registration)
	if err != nil {
		return zero, err
	}
	path, err := writeImmutableObject(config.OutputStoreRoot, signedRevocationGenerationCollection,
		registration.RegistrationPayloadSHA256, document, maxRevocationGenerationBytes, ".json")
	if err != nil {
		return zero, err
	}
	return RegisterGlobalRevocationGenerationResult{Registration: registration, RegistrationPath: path,
		RegistrationDocumentSHA256: digestBytes(document)}, nil
}

func globalRevocationEntries(storeRoot string, scan revocationRegistryScan) ([]GlobalRevocationGenerationEntry, error) {
	keys := sortedKeys(scan.ByAncestry)
	entries := make([]GlobalRevocationGenerationEntry, 0, len(keys))
	for _, key := range keys {
		verified := scan.ByAncestry[key]
		recordPath, err := immutableObjectPath(storeRoot, "task-evidence-revocation-records",
			verified.Record.RecordPayloadSHA256, ".json")
		if err != nil {
			return nil, err
		}
		recordBytes, err := readImmutableObject(recordPath, "post-review revocation registry record",
			maxRevocationRecordBytes)
		if err != nil {
			return nil, err
		}
		statement := verified.Statement
		entry := GlobalRevocationGenerationEntry{
			AncestryKey: digestBytes([]byte(key)), RecordID: verified.Record.RecordID,
			RecordPayloadSHA256:  verified.Record.RecordPayloadSHA256,
			RecordDocumentSHA256: digestBytes(recordBytes), RecordDocumentBytes: int64(len(recordBytes)),
			StatementID: statement.StatementID, StatementPayloadSHA256: statement.StatementPayloadSHA256,
			StatementDocumentSHA256:            verified.Record.StatementDocumentSHA256,
			TaskEvidenceManifestID:             statement.TaskEvidenceManifestID,
			TaskEvidenceManifestHash:           statement.TaskEvidenceManifestHash,
			TaskEvidenceManifestDocumentSHA256: statement.TaskEvidenceManifestDocumentSHA256,
			ReviewReceiptID:                    statement.ReviewReceiptID,
			ReviewReceiptPayloadSHA256:         statement.ReviewReceiptPayloadSHA256,
			ReviewReceiptDocumentSHA256:        statement.ReviewReceiptDocumentSHA256,
			EffectiveAt:                        statement.EffectiveAt, IssuedAt: statement.IssuedAt,
			AuthorizationExpiresAt: statement.AuthorizationExpiresAt,
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].AncestryKey < entries[j].AncestryKey })
	return entries, nil
}

func sealGlobalRevocationGeneration(core GlobalRevocationGenerationCore) (GlobalRevocationGeneration, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return GlobalRevocationGeneration{}, err
	}
	digest := digestBytes(data)
	result := GlobalRevocationGeneration{GenerationID: "task-evidence-revocation-generation:" +
		strings.TrimPrefix(digest, "sha256:"), GenerationPayloadSHA256: digest,
		GlobalRevocationGenerationCore: core}
	if err := validateGlobalRevocationGeneration(result); err != nil {
		return GlobalRevocationGeneration{}, err
	}
	return result, nil
}

func validateGlobalRevocationGeneration(generation GlobalRevocationGeneration) error {
	data, err := json.Marshal(generation.GlobalRevocationGenerationCore)
	if err != nil || generation.GenerationPayloadSHA256 != digestBytes(data) ||
		generation.GenerationID != "task-evidence-revocation-generation:"+
			strings.TrimPrefix(generation.GenerationPayloadSHA256, "sha256:") {
		return errors.New("global revocation generation immutable identity is invalid")
	}
	if generation.SchemaVersion != schemaVersion || generation.GenerationKind != globalRevocationGenerationKind ||
		generation.State != globalRevocationGenerationState ||
		!reviewPrincipalPattern.MatchString(generation.GenerationIssuer) ||
		!validDigest(generation.GenerationTrustPolicySHA256) ||
		generation.SignatureNamespace != revocationGenerationSignatureNamespace ||
		generation.RecordCount != len(generation.Entries) || generation.RecordBytes < 0 ||
		!validDigest(generation.RegistryClosureSHA256) {
		return errors.New("global revocation generation contract is invalid")
	}
	generatedAt, err := parseCanonicalUTC(generation.GeneratedAt)
	if err != nil {
		return fmt.Errorf("generated_at: %w", err)
	}
	expiresAt, err := parseCanonicalUTC(generation.ExpiresAt)
	if err != nil || !expiresAt.After(generatedAt) {
		return errors.New("global revocation generation expiry is invalid")
	}
	if (generation.BaseGenerationID == nil) != (generation.BaseGenerationDocumentSHA256 == nil) ||
		(generation.BaseGenerationID != nil && (!validPrefixedHexDigest(*generation.BaseGenerationID,
			"task-evidence-revocation-generation:") || !validDigest(*generation.BaseGenerationDocumentSHA256))) {
		return errors.New("global revocation generation base binding is invalid")
	}
	bindings := make([]revocationClosureBinding, 0, len(generation.Entries))
	seenRecords := make(map[string]struct{}, len(generation.Entries))
	var totalBytes int64
	for index, entry := range generation.Entries {
		if index > 0 && generation.Entries[index-1].AncestryKey >= entry.AncestryKey {
			return errors.New("global revocation generation entries are not sorted and unique")
		}
		if !validDigest(entry.AncestryKey) ||
			!validPrefixedHexDigest(entry.RecordID, "task-evidence-revocation-record:") ||
			!validDigest(entry.RecordPayloadSHA256) || !validDigest(entry.RecordDocumentSHA256) ||
			entry.RecordDocumentBytes < 1 || entry.RecordDocumentBytes > maxRevocationRecordBytes ||
			!validPrefixedHexDigest(entry.StatementID, "task-evidence-revocation:") ||
			!validDigest(entry.StatementPayloadSHA256) || !validDigest(entry.StatementDocumentSHA256) ||
			!validPrefixedHexDigest(entry.TaskEvidenceManifestID, "task-evidence-manifest:") ||
			!validDigest(entry.TaskEvidenceManifestHash) || !validDigest(entry.TaskEvidenceManifestDocumentSHA256) ||
			!validPrefixedHexDigest(entry.ReviewReceiptID, "task-evidence-review:") ||
			!validDigest(entry.ReviewReceiptPayloadSHA256) || !validDigest(entry.ReviewReceiptDocumentSHA256) {
			return errors.New("global revocation generation entry identity is invalid")
		}
		if _, duplicate := seenRecords[entry.RecordID]; duplicate {
			return errors.New("global revocation generation repeats one registry record")
		}
		seenRecords[entry.RecordID] = struct{}{}
		effectiveAt, effectiveErr := parseCanonicalUTC(entry.EffectiveAt)
		issuedAt, issuedErr := parseCanonicalUTC(entry.IssuedAt)
		authorizationExpiresAt, expiryErr := parseCanonicalUTC(entry.AuthorizationExpiresAt)
		if effectiveErr != nil || issuedErr != nil || expiryErr != nil || issuedAt.Before(effectiveAt) ||
			!authorizationExpiresAt.After(issuedAt) || issuedAt.After(generatedAt) {
			return errors.New("global revocation generation entry temporal binding is invalid")
		}
		totalBytes += entry.RecordDocumentBytes
		bindings = append(bindings, revocationClosureBinding{RecordID: entry.RecordID,
			RecordDocumentSHA256: entry.RecordDocumentSHA256, RecordDocumentBytes: entry.RecordDocumentBytes})
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].RecordID < bindings[j].RecordID })
	if totalBytes != generation.RecordBytes || revocationClosureSHA256(bindings) != generation.RegistryClosureSHA256 {
		return errors.New("global revocation generation closure binding is invalid")
	}
	return nil
}

func sealSignedGlobalRevocationGeneration(core SignedGlobalRevocationGenerationCore) (SignedGlobalRevocationGeneration, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return SignedGlobalRevocationGeneration{}, err
	}
	digest := digestBytes(data)
	result := SignedGlobalRevocationGeneration{RegistrationID: "task-evidence-signed-revocation-generation:" +
		strings.TrimPrefix(digest, "sha256:"), RegistrationPayloadSHA256: digest,
		SignedGlobalRevocationGenerationCore: core}
	if err := validateSignedGlobalRevocationGeneration(result); err != nil {
		return SignedGlobalRevocationGeneration{}, err
	}
	return result, nil
}

func validateSignedGlobalRevocationGeneration(registration SignedGlobalRevocationGeneration) error {
	data, err := json.Marshal(registration.SignedGlobalRevocationGenerationCore)
	if err != nil || registration.RegistrationPayloadSHA256 != digestBytes(data) ||
		registration.RegistrationID != "task-evidence-signed-revocation-generation:"+
			strings.TrimPrefix(registration.RegistrationPayloadSHA256, "sha256:") {
		return errors.New("signed global revocation generation identity is invalid")
	}
	if registration.SchemaVersion != schemaVersion || registration.RecordKind != signedRevocationGenerationKind ||
		registration.State != signedRevocationGenerationState ||
		!validPrefixedHexDigest(registration.GenerationID, "task-evidence-revocation-generation:") ||
		!validDigest(registration.GenerationPayloadSHA256) || !validDigest(registration.GenerationDocumentSHA256) ||
		!validDigest(registration.SignatureSHA256) || !validDigest(registration.TrustPolicySHA256) ||
		!reviewPrincipalPattern.MatchString(registration.Issuer) ||
		registration.SignatureNamespace != revocationGenerationSignatureNamespace {
		return errors.New("signed global revocation generation contract is invalid")
	}
	if _, err := parseCanonicalUTC(registration.RegisteredAt); err != nil {
		return err
	}
	for _, binding := range []struct{ path, collection, hash, extension string }{
		{registration.GenerationObjectPath, globalRevocationGenerationCollection, registration.GenerationPayloadSHA256, ".json"},
		{registration.SignatureObjectPath, "task-evidence-revocation-generation-signatures", registration.SignatureSHA256, ".sshsig"},
		{registration.TrustPolicyObjectPath, "task-evidence-revocation-generation-trust-policies", registration.TrustPolicySHA256, ".allowed_signers"},
	} {
		expected, err := immutableObjectRelative(binding.collection, binding.hash, binding.extension)
		if err != nil || binding.path != expected {
			return errors.New("signed global revocation generation artifact path is invalid")
		}
	}
	return nil
}

func loadGlobalRevocationGeneration(path, documentSHA256, storeRoot string) (GlobalRevocationGeneration, []byte, error) {
	var zero GlobalRevocationGeneration
	data, err := hashPinnedFile(path, "global revocation generation", documentSHA256,
		maxRevocationGenerationBytes)
	if err != nil {
		return zero, nil, err
	}
	immutable, err := readImmutableObject(path, "global revocation generation", maxRevocationGenerationBytes)
	if err != nil || !bytes.Equal(data, immutable) {
		return zero, nil, errors.New("global revocation generation is not an exact immutable object")
	}
	var generation GlobalRevocationGeneration
	if err := decodeStrictCanonical(data, &generation); err != nil || validateGlobalRevocationGeneration(generation) != nil {
		return zero, nil, errors.New("global revocation generation is invalid")
	}
	expected, err := immutableObjectPath(storeRoot, globalRevocationGenerationCollection,
		generation.GenerationPayloadSHA256, ".json")
	if err != nil || filepath.Clean(path) != filepath.Clean(expected) {
		return zero, nil, errors.New("global revocation generation escaped its canonical CAS identity")
	}
	return generation, data, nil
}

func requireMonotonicRevocationEntries(base, target []GlobalRevocationGenerationEntry) error {
	targetByAncestry := make(map[string]GlobalRevocationGenerationEntry, len(target))
	for _, entry := range target {
		targetByAncestry[entry.AncestryKey] = entry
	}
	for _, entry := range base {
		candidate, found := targetByAncestry[entry.AncestryKey]
		if !found || candidate.RecordID != entry.RecordID || candidate.RecordDocumentSHA256 != entry.RecordDocumentSHA256 ||
			candidate.StatementID != entry.StatementID || candidate.TaskEvidenceManifestID != entry.TaskEvidenceManifestID ||
			candidate.ReviewReceiptID != entry.ReviewReceiptID {
			return errors.New("global revocation generation would erase or rewrite an accepted revocation ancestry")
		}
	}
	return nil
}

func verifyGlobalRevocationGenerationEntries(generation GlobalRevocationGeneration, manifestStoreRoot, storeRoot,
	reviewPolicyPath, automaticReviewPolicyPath, revocationPolicyPath string) error {
	for _, entry := range generation.Entries {
		recordPath, err := immutableObjectPath(storeRoot, "task-evidence-revocation-records",
			entry.RecordPayloadSHA256, ".json")
		if err != nil {
			return err
		}
		recordBytes, err := readImmutableObject(recordPath, "global generation revocation record",
			maxRevocationRecordBytes)
		if err != nil || digestBytes(recordBytes) != entry.RecordDocumentSHA256 ||
			int64(len(recordBytes)) != entry.RecordDocumentBytes {
			return errors.New("global revocation generation registry record binding is invalid")
		}
		var record RevocationRegistryRecord
		if err := decodeStrictCanonical(recordBytes, &record); err != nil || validateRevocationRegistryRecord(record) != nil ||
			record.RecordID != entry.RecordID || record.RecordPayloadSHA256 != entry.RecordPayloadSHA256 {
			return errors.New("global revocation generation registry record is invalid")
		}
		statementBytes, err := readRevocationStatementArtifact(storeRoot, record)
		if err != nil {
			return err
		}
		var statement PostReviewRevocationStatement
		if err := decodeStrictCanonical(statementBytes, &statement); err != nil ||
			validatePostReviewRevocationStatementEnvelope(statement) != nil {
			return errors.New("global revocation generation statement is invalid")
		}
		signatureBytes, err := readReviewArtifact(storeRoot, record.SignatureObjectPath,
			"task-evidence-revocation-signatures", record.SignatureSHA256, ".sshsig",
			maxReviewSignatureBytes, "global generation revocation signature")
		if err != nil {
			return err
		}
		retainedPolicy, err := readReviewArtifact(storeRoot, record.TrustPolicyObjectPath,
			"task-evidence-revocation-trust-policies", record.TrustPolicySHA256, ".allowed_signers",
			maxAllowedSignersBytes, "global generation revocation trust policy")
		if err != nil {
			return err
		}
		if err := validateRecordStatementBinding(record, statement, statementBytes, signatureBytes,
			retainedPolicy); err != nil {
			return err
		}
		externalPolicy, err := readStableFile(revocationPolicyPath, "external revocation allowed signers",
			maxAllowedSignersBytes)
		if err != nil || !bytes.Equal(externalPolicy, retainedPolicy) ||
			digestBytes(externalPolicy) != statement.RevocationTrustPolicySHA256 {
			return errors.New("global revocation generation external revocation trust root differs")
		}
		if err := validateExternalTrustRootFile(revocationPolicyPath,
			filepath.Join(storeRoot, filepath.FromSlash(record.TrustPolicyObjectPath)), "revocation"); err != nil {
			return err
		}
		if err := validateAllowedSignersPolicy(externalPolicy, statement.Issuer); err != nil {
			return errors.New("global revocation generation revocation trust policy is invalid")
		}
		if err := verifySSHSIG(statementBytes, signatureBytes, externalPolicy, statement.Issuer,
			revocationSignatureNamespace); err != nil {
			return errors.New("global revocation generation retained statement signature is invalid")
		}
		manifestPath, err := immutableObjectPath(manifestStoreRoot, "task-evidence-manifests",
			statement.TaskEvidenceManifestHash, ".json")
		if err != nil {
			return err
		}
		manifest, receipt, err := loadExactReviewedManifest(manifestPath,
			statement.TaskEvidenceManifestDocumentSHA256, manifestStoreRoot, reviewPolicyPath,
			automaticReviewPolicyPath)
		if err != nil || validatePostReviewRevocationStatement(statement, manifest, receipt) != nil {
			return errors.New("global revocation generation reviewed ancestry is invalid")
		}
		expectedKey := digestBytes([]byte(revocationAncestryKey(manifest.ManifestID, manifest.ManifestHash,
			statement.TaskEvidenceManifestDocumentSHA256, receipt.ReceiptID)))
		if entry.AncestryKey != expectedKey || entry.StatementID != statement.StatementID ||
			entry.StatementPayloadSHA256 != statement.StatementPayloadSHA256 ||
			entry.StatementDocumentSHA256 != digestBytes(statementBytes) ||
			entry.TaskEvidenceManifestID != statement.TaskEvidenceManifestID ||
			entry.TaskEvidenceManifestHash != statement.TaskEvidenceManifestHash ||
			entry.TaskEvidenceManifestDocumentSHA256 != statement.TaskEvidenceManifestDocumentSHA256 ||
			entry.ReviewReceiptID != statement.ReviewReceiptID ||
			entry.ReviewReceiptPayloadSHA256 != statement.ReviewReceiptPayloadSHA256 ||
			entry.ReviewReceiptDocumentSHA256 != statement.ReviewReceiptDocumentSHA256 ||
			entry.EffectiveAt != statement.EffectiveAt || entry.IssuedAt != statement.IssuedAt ||
			entry.AuthorizationExpiresAt != statement.AuthorizationExpiresAt {
			return errors.New("global revocation generation entry differs from its exact signed ancestry")
		}
	}
	return nil
}

func validateGlobalRevocationGenerationConfig(config PrepareGlobalRevocationGenerationConfig) error {
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "global revocation output store", true); err != nil {
		return err
	}
	if _, err := parseCanonicalUTC(config.GeneratedAt); err != nil {
		return err
	}
	if _, err := parseCanonicalUTC(config.ExpiresAt); err != nil {
		return err
	}
	if !reviewPrincipalPattern.MatchString(config.Issuer) {
		return errors.New("global revocation generation issuer is invalid")
	}
	if (config.BaseGenerationPath == "") != (config.BaseGenerationDocumentSHA256 == "") {
		return errors.New("global revocation base generation requires exact path and document hash")
	}
	for label, path := range map[string]string{
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
		"external generation allowed signers": config.ExternalGenerationAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) {
			return fmt.Errorf("%s must be a safe external trust root", label)
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) {
			return errors.New("external automatic review policy allowed signers must be a safe external trust root")
		}
	}
	return nil
}

func validateRegisterGlobalRevocationGenerationConfig(config RegisterGlobalRevocationGenerationConfig) error {
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "global revocation output store", true); err != nil {
		return err
	}
	if !isWithin(config.OutputStoreRoot, config.GenerationPath) {
		return errors.New("global revocation generation must be inside its immutable store")
	}
	if !validDigest(config.GenerationDocumentSHA256) {
		return errors.New("global revocation generation document pin is invalid")
	}
	for label, path := range map[string]string{
		"generation signature":                config.SignaturePath,
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
		"external generation allowed signers": config.ExternalGenerationAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) {
			return fmt.Errorf("%s must remain outside immutable stores", label)
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) {
			return errors.New("external automatic review policy allowed signers must remain outside immutable stores")
		}
	}
	return nil
}
