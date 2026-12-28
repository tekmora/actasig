package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
)

func validatePrepareRevocationConfig(config PrepareRevocationConfig) error {
	for label, value := range map[string]string{
		"task evidence manifest":              config.TaskManifestPath,
		"task manifest store":                 config.TaskManifestStoreRoot,
		"revocation output store":             config.OutputStoreRoot,
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if !validDigest(config.TaskManifestDocumentSHA256) {
		return errors.New("task manifest SHA-256 pin is required")
	}
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "revocation output store", false); err != nil {
		return err
	}
	if !isWithin(config.TaskManifestStoreRoot, config.TaskManifestPath) {
		return errors.New("task evidence manifest must be inside its immutable store")
	}
	for label, path := range map[string]string{
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if isWithin(config.TaskManifestStoreRoot, path) || isWithin(config.OutputStoreRoot, path) {
			return fmt.Errorf("%s must remain outside immutable stores", label)
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if !filepath.IsAbs(path) {
			return errors.New("external automatic review policy allowed signers path must be absolute")
		}
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.TaskManifestStoreRoot, path) || isWithin(config.OutputStoreRoot, path) {
			return errors.New("external automatic review policy allowed signers must remain outside immutable stores")
		}
	}
	if !reviewPrincipalPattern.MatchString(config.Issuer) {
		return errors.New("revocation issuer is invalid")
	}
	if !validRevocationReason(config.ReasonCode) {
		return errors.New("revocation reason is unsupported")
	}
	for label, value := range map[string]string{
		"effective_at":             config.EffectiveAt,
		"issued_at":                config.IssuedAt,
		"authorization_expires_at": config.AuthorizationExpiresAt,
	} {
		if _, err := parseCanonicalUTC(value); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	return nil
}

func validateRegisterRevocationConfig(config RegisterRevocationConfig) error {
	for label, value := range map[string]string{
		"revocation statement":                config.StatementPath,
		"revocation signature":                config.SignaturePath,
		"task manifest store":                 config.TaskManifestStoreRoot,
		"revocation output store":             config.OutputStoreRoot,
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if !validDigest(config.StatementDocumentSHA256) {
		return errors.New("revocation statement SHA-256 pin is required")
	}
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "revocation output store", true); err != nil {
		return err
	}
	if !isWithin(config.OutputStoreRoot, config.StatementPath) {
		return errors.New("revocation statement must be inside its immutable store")
	}
	for label, path := range map[string]string{
		"revocation signature":                config.SignaturePath,
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if isWithin(config.TaskManifestStoreRoot, path) || isWithin(config.OutputStoreRoot, path) {
			return fmt.Errorf("%s must remain outside immutable stores", label)
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if !filepath.IsAbs(path) {
			return errors.New("external automatic review policy allowed signers path must be absolute")
		}
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.TaskManifestStoreRoot, path) || isWithin(config.OutputStoreRoot, path) {
			return errors.New("external automatic review policy allowed signers must remain outside immutable stores")
		}
	}
	if filepath.Clean(config.SignaturePath) == filepath.Clean(config.ExternalReviewAllowedSignersPath) ||
		filepath.Clean(config.SignaturePath) == filepath.Clean(config.ExternalRevocationAllowedSignersPath) {
		return errors.New("revocation signature and trust roots must be distinct files")
	}
	return nil
}

func validatePostReviewRevocationStatement(
	statement PostReviewRevocationStatement,
	manifest TaskEvidenceManifest,
	receipt ReviewReceipt,
) error {
	if err := validatePostReviewRevocationStatementEnvelope(statement); err != nil {
		return err
	}
	if manifest.ReviewAdmission == nil {
		return errors.New("post-review revocation target has no accepted review ancestry")
	}
	admission := *manifest.ReviewAdmission
	if statement.TaskEvidenceManifestID != manifest.ManifestID ||
		statement.TaskEvidenceManifestHash != manifest.ManifestHash ||
		statement.CandidateManifestID != admission.CandidateManifestID ||
		statement.CandidateManifestHash != admission.CandidateManifestHash ||
		statement.OverlayID != admission.OverlayID ||
		statement.OverlayPayloadSHA256 != admission.OverlayPayloadSHA256 ||
		statement.OverlayDocumentSHA256 != admission.OverlayDocumentSHA256 ||
		statement.ReviewReceiptID != receipt.ReceiptID ||
		statement.ReviewReceiptPayloadSHA256 != receipt.ReceiptPayloadSHA256 ||
		statement.ReviewReceiptDocumentSHA256 != admission.ReceiptDocumentSHA256 ||
		statement.ReviewTrustPolicySHA256 != admission.TrustPolicySHA256 {
		return errors.New("post-review revocation does not bind the exact accepted review ancestry")
	}
	reviewedAt, _ := parseCanonicalUTC(receipt.ReviewedAt)
	effectiveAt, _ := parseCanonicalUTC(statement.EffectiveAt)
	if effectiveAt.Before(reviewedAt) {
		return errors.New("post-review revocation effective time predates the accepted review")
	}
	return nil
}

func validatePostReviewRevocationStatementEnvelope(statement PostReviewRevocationStatement) error {
	if statement.SchemaVersion != schemaVersion || statement.StatementKind != "task_evidence_post_review_revocation" {
		return errors.New("post-review revocation statement schema or kind is unsupported")
	}
	core, err := json.Marshal(statement.PostReviewRevocationStatementCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if statement.StatementPayloadSHA256 != hash ||
		statement.StatementID != "task-evidence-revocation:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("post-review revocation immutable identity is invalid")
	}
	if !validPrefixedHexDigest(statement.TaskEvidenceManifestID, "task-evidence-manifest:") ||
		!validDigest(statement.TaskEvidenceManifestHash) ||
		!validDigest(statement.TaskEvidenceManifestDocumentSHA256) ||
		!validPrefixedHexDigest(statement.CandidateManifestID, "task-evidence-manifest:") ||
		!validDigest(statement.CandidateManifestHash) ||
		!validPrefixedHexDigest(statement.OverlayID, "task-evidence-overlay:") ||
		!validDigest(statement.OverlayPayloadSHA256) || !validDigest(statement.OverlayDocumentSHA256) ||
		!validPrefixedHexDigest(statement.ReviewReceiptID, "task-evidence-review:") ||
		!validDigest(statement.ReviewReceiptPayloadSHA256) || !validDigest(statement.ReviewReceiptDocumentSHA256) ||
		!validDigest(statement.ReviewTrustPolicySHA256) || !validDigest(statement.RevocationTrustPolicySHA256) ||
		!reviewPrincipalPattern.MatchString(statement.Issuer) ||
		!validRevocationReason(statement.ReasonCode) ||
		statement.SignatureNamespace != revocationSignatureNamespace {
		return errors.New("post-review revocation authority or policy binding is invalid")
	}
	effectiveAt, err := parseCanonicalUTC(statement.EffectiveAt)
	if err != nil {
		return fmt.Errorf("effective_at: %w", err)
	}
	issuedAt, err := parseCanonicalUTC(statement.IssuedAt)
	if err != nil {
		return fmt.Errorf("issued_at: %w", err)
	}
	authorizationExpiresAt, err := parseCanonicalUTC(statement.AuthorizationExpiresAt)
	if err != nil {
		return fmt.Errorf("authorization_expires_at: %w", err)
	}
	if issuedAt.Before(effectiveAt) {
		return errors.New("post-review revocation issue time predates its effective time")
	}
	if !authorizationExpiresAt.After(issuedAt) {
		return errors.New("post-review revocation was issued outside its bounded authorization window")
	}
	return nil
}

func validateRevocationRegistryRecord(record RevocationRegistryRecord) error {
	if record.SchemaVersion != schemaVersion || record.RecordKind != "task_evidence_revocation_registry_record" ||
		record.State != "verified_signed_post_review_revocation" {
		return errors.New("revocation registry record schema, kind or state is unsupported")
	}
	core, err := json.Marshal(record.RevocationRegistryRecordCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if record.RecordPayloadSHA256 != hash ||
		record.RecordID != "task-evidence-revocation-record:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("revocation registry record immutable identity is invalid")
	}
	if !validPrefixedHexDigest(record.StatementID, "task-evidence-revocation:") ||
		!validDigest(record.StatementPayloadSHA256) || !validDigest(record.StatementDocumentSHA256) ||
		record.SignatureFormat != "sshsig-ed25519" || record.SignatureNamespace != revocationSignatureNamespace ||
		!validDigest(record.SignatureSHA256) || !validDigest(record.TrustPolicySHA256) {
		return errors.New("revocation registry record artifact binding is invalid")
	}
	paths := []struct {
		path       string
		collection string
		hash       string
		extension  string
	}{
		{record.StatementObjectPath, "task-evidence-revocation-statements", record.StatementPayloadSHA256, ".json"},
		{record.SignatureObjectPath, "task-evidence-revocation-signatures", record.SignatureSHA256, ".sshsig"},
		{record.TrustPolicyObjectPath, "task-evidence-revocation-trust-policies", record.TrustPolicySHA256, ".allowed_signers"},
	}
	for _, binding := range paths {
		expected, err := immutableObjectRelative(binding.collection, binding.hash, binding.extension)
		if err != nil || binding.path != expected || filepath.IsAbs(binding.path) || strings.Contains(binding.path, "\\") {
			return errors.New("revocation registry record artifact path is not canonical")
		}
	}
	if _, err := parseCanonicalUTC(record.RegisteredAt); err != nil {
		return fmt.Errorf("registered_at: %w", err)
	}
	return nil
}

func validateRecordStatementBinding(record RevocationRegistryRecord, statement PostReviewRevocationStatement,
	statementBytes, signatureBytes, policyBytes []byte) error {
	if record.StatementID != statement.StatementID ||
		record.StatementPayloadSHA256 != statement.StatementPayloadSHA256 ||
		record.StatementDocumentSHA256 != digestBytes(statementBytes) ||
		record.SignatureSHA256 != digestBytes(signatureBytes) ||
		record.TrustPolicySHA256 != digestBytes(policyBytes) ||
		record.SignatureNamespace != statement.SignatureNamespace ||
		record.RegisteredAt != statement.IssuedAt ||
		record.TrustPolicySHA256 != statement.RevocationTrustPolicySHA256 {
		return errors.New("revocation registry record differs from its exact signed statement artifacts")
	}
	return nil
}

func validRevocationReason(value string) bool {
	return oneOf(value,
		"erroneous_review",
		"reviewer_key_compromised",
		"evidence_authority_compromised",
		"policy_violation",
		"operator_revoked",
	)
}

func revocationAncestryKey(manifestID, manifestHash, manifestDocumentSHA256, receiptID string) string {
	return manifestID + "\x00" + manifestHash + "\x00" + manifestDocumentSHA256 + "\x00" + receiptID
}

func revocationScansEqual(first, second revocationRegistryScan) bool {
	return reflect.DeepEqual(first, second)
}
