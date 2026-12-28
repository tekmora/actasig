package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

func PreparePostReviewRevocation(config PrepareRevocationConfig) (PrepareRevocationResult, error) {
	var zero PrepareRevocationResult
	if err := validatePrepareRevocationConfig(config); err != nil {
		return zero, err
	}
	manifest, receipt, err := loadExactReviewedManifest(
		config.TaskManifestPath,
		config.TaskManifestDocumentSHA256,
		config.TaskManifestStoreRoot,
		config.ExternalReviewAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
	)
	if err != nil {
		return zero, err
	}
	revocationPolicy, err := readStableFile(config.ExternalRevocationAllowedSignersPath,
		"external revocation allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if err := validateAllowedSignersPolicy(revocationPolicy, config.Issuer); err != nil {
		return zero, fmt.Errorf("revocation allowed signers: %w", err)
	}
	admission := *manifest.ReviewAdmission
	core := PostReviewRevocationStatementCore{
		SchemaVersion: schemaVersion, StatementKind: "task_evidence_post_review_revocation",
		TaskEvidenceManifestID: manifest.ManifestID, TaskEvidenceManifestHash: manifest.ManifestHash,
		TaskEvidenceManifestDocumentSHA256: config.TaskManifestDocumentSHA256,
		CandidateManifestID:                admission.CandidateManifestID, CandidateManifestHash: admission.CandidateManifestHash,
		OverlayID: admission.OverlayID, OverlayPayloadSHA256: admission.OverlayPayloadSHA256,
		OverlayDocumentSHA256: admission.OverlayDocumentSHA256,
		ReviewReceiptID:       receipt.ReceiptID, ReviewReceiptPayloadSHA256: receipt.ReceiptPayloadSHA256,
		ReviewReceiptDocumentSHA256: admission.ReceiptDocumentSHA256,
		ReviewTrustPolicySHA256:     admission.TrustPolicySHA256,
		RevocationTrustPolicySHA256: digestBytes(revocationPolicy),
		Issuer:                      config.Issuer, ReasonCode: config.ReasonCode, EffectiveAt: config.EffectiveAt,
		IssuedAt: config.IssuedAt, AuthorizationExpiresAt: config.AuthorizationExpiresAt,
		SignatureNamespace: revocationSignatureNamespace,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return zero, err
	}
	payloadHash := digestBytes(coreBytes)
	statement := PostReviewRevocationStatement{
		StatementID:                       "task-evidence-revocation:" + strings.TrimPrefix(payloadHash, "sha256:"),
		StatementPayloadSHA256:            payloadHash,
		PostReviewRevocationStatementCore: core,
	}
	if err := validatePostReviewRevocationStatement(statement, manifest, receipt); err != nil {
		return zero, err
	}
	document, err := marshalDocument(statement)
	if err != nil {
		return zero, err
	}
	path, err := writeImmutableRevocationStatement(config.OutputStoreRoot, payloadHash, document)
	if err != nil {
		return zero, err
	}
	return PrepareRevocationResult{Statement: statement, StatementPath: path,
		StatementDocumentSHA256: digestBytes(document)}, nil
}

func RegisterPostReviewRevocation(config RegisterRevocationConfig) (RegisterRevocationResult, error) {
	var zero RegisterRevocationResult
	if err := validateRegisterRevocationConfig(config); err != nil {
		return zero, err
	}
	statementBytes, err := hashPinnedFile(config.StatementPath, "post-review revocation statement",
		config.StatementDocumentSHA256, maxRevocationStatementBytes)
	if err != nil {
		return zero, err
	}
	immutableStatement, err := readImmutableObject(config.StatementPath, "post-review revocation statement",
		maxRevocationStatementBytes)
	if err != nil || !bytes.Equal(immutableStatement, statementBytes) {
		return zero, errors.New("post-review revocation statement is not an exact immutable object")
	}
	var statement PostReviewRevocationStatement
	if err := decodeStrictCanonical(statementBytes, &statement); err != nil {
		return zero, fmt.Errorf("post-review revocation statement: %w", err)
	}
	expectedStatementPath, err := immutableObjectPath(config.OutputStoreRoot,
		"task-evidence-revocation-statements", statement.StatementPayloadSHA256, ".json")
	if err != nil || filepath.Clean(expectedStatementPath) != filepath.Clean(config.StatementPath) {
		return zero, errors.New("post-review revocation statement is not at its canonical content-addressed path")
	}
	manifestPath, err := immutableObjectPath(config.TaskManifestStoreRoot, "task-evidence-manifests",
		statement.TaskEvidenceManifestHash, ".json")
	if err != nil {
		return zero, err
	}
	manifest, receipt, err := loadExactReviewedManifest(manifestPath,
		statement.TaskEvidenceManifestDocumentSHA256, config.TaskManifestStoreRoot,
		config.ExternalReviewAllowedSignersPath, config.ExternalReviewPolicyAllowedSignersPath)
	if err != nil {
		return zero, err
	}
	if err := validatePostReviewRevocationStatement(statement, manifest, receipt); err != nil {
		return zero, err
	}
	signatureBytes, err := readStableFile(config.SignaturePath, "post-review revocation signature",
		maxReviewSignatureBytes)
	if err != nil {
		return zero, err
	}
	policyBytes, err := readStableFile(config.ExternalRevocationAllowedSignersPath,
		"external revocation allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if digestBytes(policyBytes) != statement.RevocationTrustPolicySHA256 {
		return zero, errors.New("external revocation trust root differs from the signed statement binding")
	}
	if err := validateAllowedSignersPolicy(policyBytes, statement.Issuer); err != nil {
		return zero, fmt.Errorf("revocation allowed signers: %w", err)
	}
	if !bytes.HasPrefix(signatureBytes, []byte("-----BEGIN SSH SIGNATURE-----\n")) ||
		!bytes.HasSuffix(signatureBytes, []byte("-----END SSH SIGNATURE-----\n")) {
		return zero, errors.New("revocation signature is not canonical armored SSHSIG")
	}
	if err := verifySSHSIG(statementBytes, signatureBytes, policyBytes, statement.Issuer,
		revocationSignatureNamespace); err != nil {
		return zero, fmt.Errorf("revocation signature verification failed: %w", err)
	}
	if err := revalidateRevocationRegistrationInputs(config, statementBytes, signatureBytes, policyBytes,
		manifest, receipt); err != nil {
		return zero, err
	}

	signaturePath, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-signatures", digestBytes(signatureBytes), signatureBytes,
		maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return zero, err
	}
	policyPath, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-trust-policies", digestBytes(policyBytes), policyBytes,
		maxAllowedSignersBytes, ".allowed_signers")
	if err != nil {
		return zero, err
	}
	externalInfo, err := os.Lstat(config.ExternalRevocationAllowedSignersPath)
	if err != nil {
		return zero, err
	}
	retainedInfo, err := os.Lstat(policyPath)
	if err != nil || os.SameFile(externalInfo, retainedInfo) {
		return zero, errors.New("retained revocation policy cannot act as its own external trust root")
	}
	statementRelative, err := relativeWithin(config.OutputStoreRoot, config.StatementPath)
	if err != nil {
		return zero, err
	}
	signatureRelative, err := relativeWithin(config.OutputStoreRoot, signaturePath)
	if err != nil {
		return zero, err
	}
	policyRelative, err := relativeWithin(config.OutputStoreRoot, policyPath)
	if err != nil {
		return zero, err
	}
	core := RevocationRegistryRecordCore{
		SchemaVersion: schemaVersion, RecordKind: "task_evidence_revocation_registry_record",
		State:       "verified_signed_post_review_revocation",
		StatementID: statement.StatementID, StatementPayloadSHA256: statement.StatementPayloadSHA256,
		StatementDocumentSHA256: digestBytes(statementBytes), StatementObjectPath: statementRelative,
		SignatureFormat: "sshsig-ed25519", SignatureNamespace: revocationSignatureNamespace,
		SignatureSHA256: digestBytes(signatureBytes), SignatureObjectPath: signatureRelative,
		TrustPolicySHA256: digestBytes(policyBytes), TrustPolicyObjectPath: policyRelative,
		RegisteredAt: statement.IssuedAt,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return zero, err
	}
	payloadHash := digestBytes(coreBytes)
	record := RevocationRegistryRecord{
		RecordID:            "task-evidence-revocation-record:" + strings.TrimPrefix(payloadHash, "sha256:"),
		RecordPayloadSHA256: payloadHash, RevocationRegistryRecordCore: core,
	}
	if err := validateRevocationRegistryRecord(record); err != nil {
		return zero, err
	}
	document, err := marshalDocument(record)
	if err != nil {
		return zero, err
	}
	if err := revalidateRevocationRegistrationInputs(config, statementBytes, signatureBytes, policyBytes,
		manifest, receipt); err != nil {
		return zero, err
	}
	recordPath, err := writeImmutableRevocationRecord(config.OutputStoreRoot, payloadHash, document)
	if err != nil {
		return zero, err
	}
	return RegisterRevocationResult{Record: record, RecordPath: recordPath,
		RecordDocumentSHA256: digestBytes(document)}, nil
}

func loadExactReviewedManifest(path, documentSHA256, storeRoot, reviewAllowedSigners,
	reviewPolicyAllowedSigners string) (TaskEvidenceManifest, ReviewReceipt, error) {
	var zeroManifest TaskEvidenceManifest
	var zeroReceipt ReviewReceipt
	manifestBytes, err := hashPinnedFile(path, "task evidence manifest", documentSHA256, maxTaskManifestBytes)
	if err != nil {
		return zeroManifest, zeroReceipt, err
	}
	immutable, err := readImmutableObject(path, "task evidence manifest", maxTaskManifestBytes)
	if err != nil || !bytes.Equal(immutable, manifestBytes) {
		return zeroManifest, zeroReceipt, errors.New("task evidence manifest is not an exact immutable object")
	}
	var manifest TaskEvidenceManifest
	if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
		return zeroManifest, zeroReceipt, fmt.Errorf("task evidence manifest: %w", err)
	}
	if err := validateTaskEvidenceManifest(manifest); err != nil {
		return zeroManifest, zeroReceipt, fmt.Errorf("task evidence manifest: %w", err)
	}
	expected, err := immutableObjectPath(storeRoot, "task-evidence-manifests", manifest.ManifestHash, ".json")
	if err != nil || filepath.Clean(expected) != filepath.Clean(path) {
		return zeroManifest, zeroReceipt, errors.New("task evidence manifest is not at its canonical content-addressed path")
	}
	receipt, err := validateReviewedManifestReference(storeRoot, reviewAllowedSigners,
		reviewPolicyAllowedSigners, manifest)
	if err != nil {
		return zeroManifest, zeroReceipt, fmt.Errorf("reviewed manifest reference: %w", err)
	}
	return manifest, receipt, nil
}

func relativeWithin(root, path string) (string, error) {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", errors.New("revocation artifact escaped its immutable store")
	}
	return filepath.ToSlash(relative), nil
}

func revalidateRevocationRegistrationInputs(
	config RegisterRevocationConfig,
	statementBytes, signatureBytes, policyBytes []byte,
	manifest TaskEvidenceManifest,
	receipt ReviewReceipt,
) error {
	checks := []struct {
		path    string
		label   string
		maximum int64
		exact   []byte
	}{
		{config.StatementPath, "post-review revocation statement", maxRevocationStatementBytes, statementBytes},
		{config.SignaturePath, "post-review revocation signature", maxReviewSignatureBytes, signatureBytes},
		{config.ExternalRevocationAllowedSignersPath, "external revocation allowed signers", maxAllowedSignersBytes, policyBytes},
	}
	for _, check := range checks {
		data, err := readStableFile(check.path, check.label, check.maximum)
		if err != nil || !bytes.Equal(data, check.exact) {
			return fmt.Errorf("%s changed during revocation registration", check.label)
		}
	}
	manifestPath, err := immutableObjectPath(config.TaskManifestStoreRoot, "task-evidence-manifests",
		manifest.ManifestHash, ".json")
	if err != nil {
		return err
	}
	var statement PostReviewRevocationStatement
	if err := decodeStrictCanonical(statementBytes, &statement); err != nil {
		return errors.New("post-review revocation statement changed during registration")
	}
	currentManifest, currentReceipt, err := loadExactReviewedManifest(manifestPath,
		statement.TaskEvidenceManifestDocumentSHA256, config.TaskManifestStoreRoot,
		config.ExternalReviewAllowedSignersPath, config.ExternalReviewPolicyAllowedSignersPath)
	if err != nil || !reflect.DeepEqual(currentManifest, manifest) || !reflect.DeepEqual(currentReceipt, receipt) {
		return errors.New("reviewed revocation ancestry changed during registration")
	}
	return nil
}
