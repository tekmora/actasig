package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

const (
	automaticReviewLedgerLock = ".task-evidence-automatic-review.lock"
	automaticReviewLedgerHead = "task-evidence-automatic-review-head.json"
)

type automaticReviewLedgerStore struct {
	path     string
	root     *os.Root
	info     fs.FileInfo
	lock     *os.File
	lockInfo fs.FileInfo
}

func (store *automaticReviewLedgerStore) verify() error {
	if err := verifyOutputRootBinding(store.path, store.root, store.info); err != nil {
		return err
	}
	current, err := store.root.Stat(".")
	if err != nil || current.Mode().Perm()&0o022 != 0 {
		return errors.New("automatic review output store became unsafe")
	}
	if store.lock != nil {
		opened, openErr := store.lock.Stat()
		named, namedErr := store.root.Lstat(automaticReviewLedgerLock)
		if openErr != nil || namedErr != nil || !opened.Mode().IsRegular() || !named.Mode().IsRegular() ||
			opened.Mode().Perm() != 0o600 || named.Mode().Perm() != 0o600 ||
			named.Mode()&os.ModeSymlink != 0 || !os.SameFile(store.lockInfo, opened) || !os.SameFile(opened, named) {
			return errors.New("automatic review ledger lock changed during authority operation")
		}
	}
	return nil
}

func (store *automaticReviewLedgerStore) readImmutable(relative, label string, maximum int64) ([]byte, error) {
	if err := store.verify(); err != nil {
		return nil, err
	}
	data, _, err := readRootImmutableObject(store.root, relative, maximum)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if err := store.verify(); err != nil {
		return nil, err
	}
	return data, nil
}

// writeImmutable binds every automatic authority artifact to the output-root
// inode held by the ledger lock. A rename/replacement of the pathname can no
// longer redirect a later decision or signature write into another tree.
func (store *automaticReviewLedgerStore) writeImmutable(collection, payloadHash string, data []byte,
	maximum int64, extension string) (string, error) {
	if !validDigest(payloadHash) || digestBytes(data) != payloadHash || len(data) == 0 || int64(len(data)) > maximum {
		return "", errors.New("automatic review immutable object identity or size is invalid")
	}
	if !validBoundedString(collection, 128, false) || strings.Contains(collection, ".") ||
		strings.ContainsAny(collection, `/\`) {
		return "", errors.New("automatic review object collection is invalid")
	}
	if extension != ".json" && extension != ".sshsig" {
		return "", errors.New("automatic review object extension is invalid")
	}
	if err := store.verify(); err != nil {
		return "", err
	}
	hexDigest := strings.TrimPrefix(payloadHash, "sha256:")
	directory := filepath.Join(collection, "sha256", hexDigest[:2])
	if err := ensureRootDirectories(store.root, directory); err != nil {
		return "", err
	}
	if err := syncRootDirectoryChain(store.root, directory); err != nil {
		return "", err
	}
	directoryRoot, err := store.root.OpenRoot(directory)
	if err != nil {
		return "", err
	}
	defer func() { _ = directoryRoot.Close() }()
	directoryInfo, err := directoryRoot.Stat(".")
	if err != nil || !directoryInfo.IsDir() {
		return "", errors.New("automatic review object parent is not a directory")
	}
	if err := verifyRootDirectoryBinding(store.root, directory, directoryRoot, directoryInfo); err != nil {
		return "", err
	}
	finalName := hexDigest + extension
	temporary, temporaryName, err := createRootTemporary(directoryRoot, ".")
	if err != nil {
		return "", err
	}
	temporaryOpen := true
	temporaryPresent := true
	defer func() {
		if temporaryOpen {
			_ = temporary.Close()
		}
		if temporaryPresent {
			_ = directoryRoot.Remove(temporaryName)
		}
	}()
	if written, err := temporary.Write(data); err != nil || written != len(data) {
		return "", errors.New("automatic review object staging write failed")
	}
	if err := temporary.Chmod(0o444); err != nil || temporary.Sync() != nil {
		return "", errors.New("automatic review object staging sync failed")
	}
	temporaryInfo, err := temporary.Stat()
	if err != nil || !temporaryInfo.Mode().IsRegular() || temporaryInfo.Mode().Perm() != 0o444 ||
		temporaryInfo.Size() != int64(len(data)) {
		return "", errors.New("automatic review staged object is invalid")
	}
	if err := verifyRootDirectoryBinding(store.root, directory, directoryRoot, directoryInfo); err != nil {
		return "", err
	}
	if err := store.verify(); err != nil {
		return "", err
	}
	created := false
	if err := directoryRoot.Link(temporaryName, finalName); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	} else {
		created = true
	}
	existing, existingInfo, readErr := readRootImmutableObject(directoryRoot, finalName, maximum)
	if readErr != nil || !bytes.Equal(existing, data) || (created && !os.SameFile(temporaryInfo, existingInfo)) {
		return "", errors.New("automatic review concurrent immutable object differs")
	}
	if err := temporary.Close(); err != nil {
		temporaryOpen = false
		return "", err
	}
	temporaryOpen = false
	if err := directoryRoot.Remove(temporaryName); err != nil {
		return "", err
	}
	temporaryPresent = false
	if err := syncRootDirectory(directoryRoot, "."); err != nil {
		return "", err
	}
	finalInfo, err := directoryRoot.Lstat(finalName)
	if err != nil || finalInfo.Mode()&os.ModeSymlink != 0 || !finalInfo.Mode().IsRegular() ||
		finalInfo.Mode().Perm() != 0o444 || finalInfo.Size() != int64(len(data)) ||
		!os.SameFile(existingInfo, finalInfo) {
		return "", errors.New("automatic review immutable object changed during publication")
	}
	if err := verifyRootDirectoryBinding(store.root, directory, directoryRoot, directoryInfo); err != nil {
		return "", err
	}
	if err := store.verify(); err != nil {
		return "", err
	}
	return filepath.Join(store.path, directory, finalName), nil
}

type automaticReviewFailure struct {
	code string
	err  error
}

func (failure *automaticReviewFailure) Error() string { return failure.err.Error() }

func automaticFailure(code, message string) error {
	return &automaticReviewFailure{code: code, err: errors.New(message)}
}

type automaticReviewInputs struct {
	requestBytes    []byte
	request         TaskEvidenceRequest
	candidateBytes  []byte
	candidate       TaskEvidenceManifest
	overlayBytes    []byte
	overlay         ReviewOverlay
	receiptBytes    []byte
	receipt         ReviewReceipt
	policyBytes     []byte
	policy          AutomaticReviewPolicy
	policySignature []byte
	policyTrust     []byte
	policyTrustInfo fs.FileInfo
	signerTrust     []byte
	signerTrustInfo fs.FileInfo
	privateKey      []byte
	privateKeyInfo  fs.FileInfo
	signerKeySHA256 string
	issuerDecision  AutomaticReviewIssuerDecision
	issuerHead      AutomaticReviewIssuerLedgerHead
	issuerAnchor    AutomaticReviewIssuerDecision
	digests         AutomaticReviewInputDigests
}

// MaterializeAutomaticReviewPolicy seals a strict canonical policy core with a
// content-derived identity. It does not sign, trust, or admit the policy.
func MaterializeAutomaticReviewPolicy(config MaterializeAutomaticReviewPolicyConfig) (MaterializeAutomaticReviewPolicyResult, error) {
	var zero MaterializeAutomaticReviewPolicyResult
	if !filepath.IsAbs(config.PolicyCorePath) || !filepath.IsAbs(config.OutputStoreRoot) {
		return zero, errors.New("automatic review policy core and output store paths must be absolute")
	}
	if isWithin(config.OutputStoreRoot, config.PolicyCorePath) {
		return zero, errors.New("automatic review policy core must remain outside its output store")
	}
	coreBytes, err := readStableFile(config.PolicyCorePath, "automatic review policy core", maxAutomaticReviewPolicyBytes)
	if err != nil {
		return zero, err
	}
	var core AutomaticReviewPolicyCore
	if err := decodeStrictCanonical(coreBytes, &core); err != nil {
		return zero, fmt.Errorf("automatic review policy core: %w", err)
	}
	policy, err := newAutomaticReviewPolicy(core)
	if err != nil {
		return zero, err
	}
	policyBytes, err := marshalDocument(policy)
	if err != nil {
		return zero, err
	}
	if err := validateAutomaticReviewPolicy(policyBytes, policy); err != nil {
		return zero, err
	}
	documentHash := digestBytes(policyBytes)
	path, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-automatic-review-policies",
		documentHash, policyBytes, maxAutomaticReviewPolicyBytes, ".json")
	if err != nil {
		return zero, err
	}
	if recheck, readErr := readStableFile(config.PolicyCorePath, "automatic review policy core", maxAutomaticReviewPolicyBytes); readErr != nil || !bytes.Equal(recheck, coreBytes) {
		return zero, errors.New("automatic review policy core changed during materialization")
	}
	return MaterializeAutomaticReviewPolicyResult{Policy: policy, PolicyDocumentSHA256: documentHash, PolicyPath: path}, nil
}

func newAutomaticReviewPolicy(core AutomaticReviewPolicyCore) (AutomaticReviewPolicy, error) {
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return AutomaticReviewPolicy{}, err
	}
	payloadHash := digestBytes(coreBytes)
	return AutomaticReviewPolicy{
		PolicyID:                  "task-evidence-automatic-review-policy:" + strings.TrimPrefix(payloadHash, "sha256:"),
		PolicyPayloadSHA256:       payloadHash,
		AutomaticReviewPolicyCore: core,
	}, nil
}

func validateAutomaticReviewPolicy(document []byte, policy AutomaticReviewPolicy) error {
	canonical, err := marshalDocument(policy)
	if err != nil || !bytes.Equal(canonical, document) {
		return errors.New("automatic review policy is not strict canonical JSON")
	}
	core, err := json.Marshal(policy.AutomaticReviewPolicyCore)
	if err != nil {
		return err
	}
	payloadHash := digestBytes(core)
	if policy.PolicyPayloadSHA256 != payloadHash ||
		policy.PolicyID != "task-evidence-automatic-review-policy:"+strings.TrimPrefix(payloadHash, "sha256:") {
		return errors.New("automatic review policy immutable identity is invalid")
	}
	if policy.SchemaVersion != schemaVersion || policy.PolicyKind != automaticReviewPolicyKind ||
		policy.State != "accepted" || policy.ValidationProfile != automaticReviewValidationProfile ||
		policy.SignatureNamespace != automaticReviewPolicySignatureNamespace {
		return errors.New("automatic review policy schema, state or validation profile is unsupported")
	}
	if !reviewPrincipalPattern.MatchString(policy.PolicyReviewerPrincipal) ||
		policy.SignerPrincipal != automaticReviewPrincipal ||
		policy.PolicyReviewerPrincipal == policy.SignerPrincipal {
		return errors.New("automatic review policy principal separation is invalid")
	}
	if !validDigest(policy.PolicyReviewerKeySHA256) || !validDigest(policy.SignerKeySHA256) ||
		policy.PolicyReviewerKeySHA256 == policy.SignerKeySHA256 {
		return errors.New("automatic review policy key separation is invalid")
	}
	if !validDigest(policy.RequestDocumentSHA256) || !validDigest(policy.RequestPayloadSHA256) ||
		!validDigest(policy.CandidateManifestDocumentSHA256) || !validDigest(policy.CandidateManifestHash) ||
		!validDigest(policy.OverlayDocumentSHA256) || !validDigest(policy.OverlayPayloadSHA256) ||
		!validDigest(policy.ReviewIntentSHA256) || !validDigest(policy.EvidenceBindingSHA256) ||
		!validDigest(policy.AdmissionPolicySHA256) {
		return errors.New("automatic review policy digest binding is invalid")
	}
	if !validPrefixedHexDigest(policy.RequestID, "task-evidence-request:") ||
		!validPrefixedHexDigest(policy.CandidateManifestID, "task-evidence-manifest:") ||
		!validPrefixedHexDigest(policy.OverlayID, "task-evidence-overlay:") {
		return errors.New("automatic review policy object identity is invalid")
	}
	for label, value := range map[string]string{
		"principal": policy.Principal, "principal_scope": policy.PrincipalScope,
		"workspace": policy.Workspace, "role_job": policy.RoleJob, "project_id": policy.ProjectID,
		"stage": policy.Stage, "classification": policy.Classification,
		"rights_use": policy.RightsUse, "output_profile": policy.OutputProfile,
	} {
		if !validBoundedString(value, maxIdentifierBytes, false) {
			return fmt.Errorf("automatic review policy %s is invalid", label)
		}
	}
	from, err := parseCanonicalUTC(policy.EffectiveFrom)
	if err != nil {
		return fmt.Errorf("automatic review policy effective_from: %w", err)
	}
	to, err := parseCanonicalUTC(policy.EffectiveTo)
	if err != nil || !to.After(from) {
		return errors.New("automatic review policy effective interval is invalid")
	}
	if policy.RevokedAt != "" {
		revoked, parseErr := parseCanonicalUTC(policy.RevokedAt)
		if parseErr != nil || !revoked.After(from) {
			return errors.New("automatic review policy revocation time is invalid")
		}
	}
	if policy.MaximumReceiptValiditySeconds < 1 || policy.MaximumReceiptValiditySeconds > maxAutomaticReviewReceiptValidity ||
		policy.MaximumDecisionLagSeconds < 0 || policy.MaximumDecisionLagSeconds > maxAutomaticReviewDecisionLagSeconds {
		return errors.New("automatic review policy temporal limits are invalid")
	}
	if policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
		if !validPrefixedHexDigest(policy.IssuerPolicyID, "task-evidence-automatic-review-issuer-policy:") ||
			!validDigest(policy.IssuerPolicyPayloadSHA256) || !validDigest(policy.IssuerPolicyDocumentSHA256) {
			return errors.New("automatically issued review policy lacks standing issuer ancestry")
		}
		issuedAt, parseErr := parseCanonicalUTC(policy.IssuedAt)
		if parseErr != nil || issuedAt.Before(from) || !issuedAt.Before(to) {
			return errors.New("automatically issued review policy issuance time is invalid")
		}
	} else if policy.IssuerPolicyID != "" || policy.IssuerPolicyPayloadSHA256 != "" ||
		policy.IssuerPolicyDocumentSHA256 != "" || policy.IssuedAt != "" {
		return errors.New("manually reviewed policy cannot claim unattended issuer ancestry")
	}
	return nil
}

type reviewIntentBinding struct {
	OverlayID             string `json:"overlay_id"`
	OverlayPayloadSHA256  string `json:"overlay_payload_sha256"`
	OverlayDocumentSHA256 string `json:"overlay_document_sha256"`
	CandidateManifestID   string `json:"candidate_manifest_id"`
	CandidateManifestHash string `json:"candidate_manifest_hash"`
	RequestID             string `json:"request_id"`
	RequestPayloadSHA256  string `json:"request_payload_sha256"`
	Reviewer              string `json:"reviewer"`
	Decision              string `json:"decision"`
	ReviewedAt            string `json:"reviewed_at"`
	ExpiresAt             string `json:"expires_at"`
	RevokedAt             string `json:"revoked_at,omitempty"`
	SignatureNamespace    string `json:"signature_namespace"`
}

func reviewIntentSHA256(core ReviewReceiptCore) string {
	binding := reviewIntentBinding{
		OverlayID: core.OverlayID, OverlayPayloadSHA256: core.OverlayPayloadSHA256,
		OverlayDocumentSHA256: core.OverlayDocumentSHA256, CandidateManifestID: core.CandidateManifestID,
		CandidateManifestHash: core.CandidateManifestHash, RequestID: core.RequestID,
		RequestPayloadSHA256: core.RequestPayloadSHA256, Reviewer: core.Reviewer,
		Decision: core.Decision, ReviewedAt: core.ReviewedAt, ExpiresAt: core.ExpiresAt,
		RevokedAt: core.RevokedAt, SignatureNamespace: core.SignatureNamespace,
	}
	data, _ := json.Marshal(binding)
	return digestBytes(data)
}

type automaticEvidenceBinding struct {
	RegistryGeneration        string                  `json:"registry_generation"`
	EvidenceGeneration        string                  `json:"evidence_generation"`
	RetrievalExecutableSHA256 string                  `json:"retrieval_executable_sha256"`
	RetrievalCandidateSHA256  string                  `json:"retrieval_candidate_sha256"`
	AdmissionPolicySHA256     string                  `json:"admission_policy_sha256"`
	SelectorBindings          []SelectorReviewBinding `json:"selector_bindings"`
}

func automaticEvidenceBindingSHA256(overlay ReviewOverlay) string {
	binding := automaticEvidenceBinding{
		RegistryGeneration: overlay.RegistryGeneration, EvidenceGeneration: overlay.EvidenceGeneration,
		RetrievalExecutableSHA256: overlay.RetrievalExecutableSHA256,
		RetrievalCandidateSHA256:  overlay.RetrievalCandidateSHA256,
		AdmissionPolicySHA256:     overlay.AdmissionPolicySHA256,
		SelectorBindings:          overlay.SelectorBindings,
	}
	data, _ := json.Marshal(binding)
	return digestBytes(data)
}

func validateAutomaticReviewPolicyBinding(policy AutomaticReviewPolicy, requestBytes []byte, request TaskEvidenceRequest,
	candidateBytes []byte, candidate TaskEvidenceManifest, overlayBytes []byte, overlay ReviewOverlay,
	reviewIntentHash string) error {
	if policy.RequestDocumentSHA256 != digestBytes(requestBytes) || policy.RequestID != request.RequestID ||
		policy.RequestPayloadSHA256 != request.RequestPayloadSHA256 ||
		policy.CandidateManifestDocumentSHA256 != digestBytes(candidateBytes) ||
		policy.CandidateManifestID != candidate.ManifestID || policy.CandidateManifestHash != candidate.ManifestHash ||
		policy.OverlayDocumentSHA256 != digestBytes(overlayBytes) || policy.OverlayID != overlay.OverlayID ||
		policy.OverlayPayloadSHA256 != overlay.OverlayPayloadSHA256 ||
		policy.ReviewIntentSHA256 != reviewIntentHash ||
		policy.EvidenceBindingSHA256 != automaticEvidenceBindingSHA256(overlay) ||
		policy.AdmissionPolicySHA256 != candidate.AdmissionPolicySHA256 {
		return errors.New("automatic review policy does not bind the exact request, candidate, overlay, intent and evidence references")
	}
	if policy.Principal != request.Principal || policy.PrincipalScope != request.PrincipalScope ||
		policy.Workspace != request.Workspace || policy.RoleJob != request.RoleJob ||
		policy.ProjectID != request.ProjectID || policy.Stage != request.Stage ||
		policy.Classification != request.Classification || policy.RightsUse != request.RightsUse ||
		policy.OutputProfile != request.OutputProfile {
		return errors.New("automatic review policy does not bind the exact task identity and scope")
	}
	return nil
}

func validateAutomaticReceiptAgainstPolicy(receipt ReviewReceipt, policy AutomaticReviewPolicy) error {
	if receipt.Reviewer != automaticReviewPrincipal || receipt.AdmissionMethod != automaticReviewAdmissionMethod ||
		receipt.ReviewPolicyID != policy.PolicyID || !validDigest(receipt.ReviewPolicySHA256) {
		return errors.New("automatic review receipt lacks exact automatic-policy bindings")
	}
	reviewedAt, _ := parseCanonicalUTC(receipt.ReviewedAt)
	expiresAt, _ := parseCanonicalUTC(receipt.ExpiresAt)
	from, _ := parseCanonicalUTC(policy.EffectiveFrom)
	to, _ := parseCanonicalUTC(policy.EffectiveTo)
	if reviewedAt.Before(from) || !reviewedAt.Before(to) || expiresAt.After(to) ||
		expiresAt.Sub(reviewedAt) > time.Duration(policy.MaximumReceiptValiditySeconds)*time.Second {
		return errors.New("automatic review receipt is outside its reviewed policy interval")
	}
	if policy.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(policy.RevokedAt)
		if !reviewedAt.Before(revokedAt) {
			return errors.New("automatic review policy was revoked at review time")
		}
	}
	return nil
}

func validateAutomaticPolicyAtDecision(policy AutomaticReviewPolicy, receipt ReviewReceipt, now time.Time) error {
	from, _ := parseCanonicalUTC(policy.EffectiveFrom)
	to, _ := parseCanonicalUTC(policy.EffectiveTo)
	reviewedAt, _ := parseCanonicalUTC(receipt.ReviewedAt)
	expiresAt, _ := parseCanonicalUTC(receipt.ExpiresAt)
	if now.Before(from) || !now.Before(to) {
		return automaticFailure("policy_not_effective", "automatic review policy is not effective at decision time")
	}
	if policy.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(policy.RevokedAt)
		if !now.Before(revokedAt) {
			return automaticFailure("policy_revoked", "automatic review policy is revoked")
		}
	}
	if now.Before(reviewedAt) {
		return automaticFailure("receipt_from_future", "automatic review receipt review time is in the future")
	}
	if !now.Before(expiresAt) {
		return automaticFailure("receipt_expired", "automatic review receipt is expired")
	}
	if now.Sub(reviewedAt) > time.Duration(policy.MaximumDecisionLagSeconds)*time.Second {
		return automaticFailure("decision_lag_exceeded", "automatic review receipt exceeded the policy decision lag")
	}
	if receipt.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(receipt.RevokedAt)
		if !now.Before(revokedAt) {
			return automaticFailure("receipt_revoked", "automatic review receipt is revoked")
		}
	}
	return nil
}

func principalKeyDigests(policy []byte, principal string) (map[string]string, error) {
	if _, err := validateAllowedSignersPolicyDocument(policy, principal); err != nil {
		return nil, err
	}
	keys := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(policy))
	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) < 3 || strings.HasPrefix(strings.TrimSpace(scanner.Text()), "#") ||
			!contains(strings.Split(fields[0], ","), principal) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil || validateEd25519SSHBlob(fields[2]) != nil {
			return nil, errors.New("principal has an invalid Ed25519 key")
		}
		keys[digestBytes(blob)] = fields[2]
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("principal has no Ed25519 key")
	}
	return keys, nil
}

func principalKeyDigest(policy []byte, principal string) (string, error) {
	keys, err := principalKeyDigests(policy, principal)
	if err != nil {
		return "", err
	}
	if len(keys) != 1 {
		return "", errors.New("principal has ambiguous Ed25519 keys")
	}
	for digest := range keys {
		return digest, nil
	}
	return "", errors.New("principal key is missing")
}

// exactPrincipalTrustPolicy selects one policy-bound key while allowing the
// external trust document to carry both the retiring and replacement keys.
// Verification is performed against this one-line projection so another
// trusted key for the same principal cannot satisfy an exact policy binding.
func exactPrincipalTrustPolicy(policy []byte, principal, expectedDigest string) ([]byte, error) {
	if !validDigest(expectedDigest) {
		return nil, errors.New("expected principal key digest is invalid")
	}
	keys, err := principalKeyDigests(policy, principal)
	if err != nil {
		return nil, err
	}
	encoded, ok := keys[expectedDigest]
	if !ok {
		return nil, errors.New("policy-bound principal key is absent from external trust")
	}
	return []byte(principal + " ssh-ed25519 " + encoded + "\n"), nil
}

func verifyExactKeySSHSIG(payload, signature, policy []byte, principal, namespace, expectedDigest string) error {
	exact, err := exactPrincipalTrustPolicy(policy, principal, expectedDigest)
	if err != nil {
		return err
	}
	return verifySSHSIG(payload, signature, exact, principal, namespace)
}

func validateFixedSSHKeygen() error {
	const path = "/usr/bin/ssh-keygen"
	if err := validateNoSymlinkPath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 || info.Mode()&0o022 != 0 {
		return errors.New("fixed ssh-keygen is unavailable or unsafe")
	}
	return nil
}

func readPrivateSignerKey(path, outputRoot string) ([]byte, fs.FileInfo, error) {
	cleanPath := filepath.Clean(path)
	if cleanPath != path || !filepath.IsAbs(cleanPath) || isWithin(outputRoot, cleanPath) {
		return nil, nil, errors.New("private signer key must be absolute, clean, and outside the output store")
	}
	if err := validateNoSymlinkPath(cleanPath); err != nil {
		return nil, nil, errors.New("private signer key path is unsafe")
	}
	if err := validateAuthorityFileParent(cleanPath, "private signer key"); err != nil {
		return nil, nil, err
	}
	privateMode := func(info fs.FileInfo) bool {
		return info != nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 &&
			info.Mode().Perm() == 0o600 &&
			info.Size() > 0 && info.Size() <= maxAutomaticReviewPolicyBytes
	}
	before, err := os.Lstat(cleanPath)
	if err != nil || !privateMode(before) || validateAuthorityLeafOwner(before, "private signer key") != nil {
		return nil, nil, errors.New("private signer key must be a private owner-readable regular file")
	}
	handle, err := os.Open(cleanPath)
	if err != nil {
		return nil, nil, errors.New("private signer key cannot be opened")
	}
	opened, err := handle.Stat()
	if err != nil || !privateMode(opened) || !os.SameFile(before, opened) {
		_ = handle.Close()
		return nil, nil, errors.New("private signer key changed before read")
	}
	data, readErr := io.ReadAll(io.LimitReader(handle, maxAutomaticReviewPolicyBytes+1))
	closeErr := handle.Close()
	after, statErr := os.Lstat(cleanPath)
	if readErr != nil || closeErr != nil || statErr != nil || !privateMode(after) ||
		validateAuthorityLeafOwner(after, "private signer key") != nil || !os.SameFile(opened, after) ||
		int64(len(data)) != opened.Size() || after.ModTime() != opened.ModTime() {
		return nil, nil, errors.New("private signer key changed or became unsafe during read")
	}
	return data, opened, nil
}

func readExternalAuthorityFile(path, label string, maximum int64) ([]byte, fs.FileInfo, error) {
	if err := validateAuthorityFileParent(path, label); err != nil {
		return nil, nil, err
	}
	data, err := readStableFile(path, label, maximum)
	if err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm()&0o022 != 0 {
		return nil, nil, fmt.Errorf("%s must be a non-writable external authority file", label)
	}
	if err := validateAuthorityLeafOwner(info, label); err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

func publicDigestFromPrivateKey(key []byte) (string, error) {
	if err := validateFixedSSHKeygen(); err != nil {
		return "", err
	}
	directory, err := os.MkdirTemp("", "tel-automatic-key-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	keyPath := filepath.Join(directory, "signer")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// #nosec G204 -- fixed binary path /usr/bin/ssh-keygen, argument is internal key path; no shell runs.
	command := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-y", "-f", keyPath)
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "TZ=UTC"}
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	if err := command.Run(); err != nil || ctx.Err() != nil || stdout.Len() > 16<<10 {
		return "", errors.New("private signer public identity is unavailable")
	}
	fields := strings.Fields(stdout.String())
	if len(fields) < 2 || fields[0] != "ssh-ed25519" || validateEd25519SSHBlob(fields[1]) != nil {
		return "", errors.New("private signer key is not Ed25519")
	}
	blob, _ := base64.StdEncoding.DecodeString(fields[1])
	return digestBytes(blob), nil
}

func signAutomaticReviewReceipt(key, receipt []byte) ([]byte, error) {
	return signAutomaticPayload(key, receipt, reviewSignatureNamespace, "automatic review receipt")
}

// signAutomaticPayload is internal-only. Neither CLI exposes its namespace nor
// accepts arbitrary payload bytes; fixed-purpose callers pass canonical objects.
func signAutomaticPayload(key, payload []byte, namespace, label string) ([]byte, error) {
	if err := validateFixedSSHKeygen(); err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "tel-automatic-sign-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	keyPath := filepath.Join(directory, "signer")
	receiptPath := filepath.Join(directory, "payload.json")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(receiptPath, payload, 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// #nosec G204 -- fixed binary path /usr/bin/ssh-keygen, arguments are internal paths and validated identifiers; no shell runs.
	command := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", keyPath,
		"-n", namespace, receiptPath)
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "TZ=UTC"}
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Run(); err != nil || ctx.Err() != nil {
		return nil, fmt.Errorf("%s signing failed", label)
	}
	signature, err := readStableFile(receiptPath+".sig", label+" signature", maxReviewSignatureBytes)
	if err != nil || !bytes.HasPrefix(signature, []byte("-----BEGIN SSH SIGNATURE-----\n")) ||
		!bytes.HasSuffix(signature, []byte("-----END SSH SIGNATURE-----\n")) {
		return nil, fmt.Errorf("%s signature is invalid", label)
	}
	return signature, nil
}

func validateAutomaticReviewSignerConfig(config AutomaticReviewSignerConfig) error {
	paths := []struct{ label, value string }{
		{"request", config.RequestPath},
		{"candidate", config.CandidateManifestPath},
		{"overlay", config.ReviewOverlayPath},
		{"receipt", config.ReviewReceiptPath},
		{"review policy", config.ReviewPolicyPath},
		{"review policy signature", config.ReviewPolicySignaturePath},
		{"review policy trust", config.ReviewPolicyAllowedSignersPath},
		{"signer trust", config.SignerAllowedSignersPath},
		{"signer private key", config.SignerPrivateKeyPath},
		{"output store", config.OutputStoreRoot},
	}
	issuerConfigured := 0
	for _, value := range []string{config.IssuerLedgerStoreRoot, config.IssuerDecisionPath} {
		if value != "" {
			issuerConfigured++
		}
	}
	if config.IssuerDecisionDocumentSHA256 != "" {
		issuerConfigured++
	}
	if issuerConfigured != 0 && issuerConfigured != 3 {
		return errors.New("automatic review issuer authority requires ledger root, exact decision path and SHA-256 pin together")
	}
	if issuerConfigured == 3 {
		paths = append(paths, struct{ label, value string }{"issuer ledger", config.IssuerLedgerStoreRoot},
			struct{ label, value string }{"issuer decision", config.IssuerDecisionPath})
		if !validDigest(config.IssuerDecisionDocumentSHA256) ||
			!isWithin(config.IssuerLedgerStoreRoot, config.IssuerDecisionPath) {
			return errors.New("automatic review issuer decision path or SHA-256 pin is invalid")
		}
	}
	seen := map[string]string{}
	for _, path := range paths {
		if !filepath.IsAbs(path.value) {
			return fmt.Errorf("%s path must be absolute", path.label)
		}
		clean := filepath.Clean(path.value)
		if prior, ok := seen[clean]; ok {
			return fmt.Errorf("%s and %s paths must be distinct", prior, path.label)
		}
		seen[clean] = path.label
	}
	for _, path := range paths {
		if path.label != "output store" && isWithin(config.OutputStoreRoot, path.value) {
			return fmt.Errorf("%s must remain outside the automatic review output store", path.label)
		}
	}
	digests := []struct{ label, value string }{
		{"request", config.RequestDocumentSHA256},
		{"candidate", config.CandidateManifestDocumentSHA256},
		{"overlay", config.ReviewOverlayDocumentSHA256},
		{"receipt", config.ReviewReceiptDocumentSHA256},
		{"review policy", config.ReviewPolicyDocumentSHA256},
	}
	for _, digest := range digests {
		if !validDigest(digest.value) {
			return fmt.Errorf("%s whole-document SHA-256 pin is invalid", digest.label)
		}
	}
	return validateDirectory(config.OutputStoreRoot, "automatic review output store", false)
}

func loadAutomaticReviewInputs(config AutomaticReviewSignerConfig) (automaticReviewInputs, error) {
	var inputs automaticReviewInputs
	inputs.digests = AutomaticReviewInputDigests{
		RequestDocumentSHA256: observedAutomaticInputDigest(config.RequestPath,
			"task evidence request", maxRequestBytes),
		CandidateDocumentSHA256: observedAutomaticInputDigest(config.CandidateManifestPath,
			"candidate task evidence manifest", maxTaskManifestBytes),
		OverlayDocumentSHA256: observedAutomaticInputDigest(config.ReviewOverlayPath,
			"automatic review overlay", maxReviewOverlayBytes),
		ReceiptDocumentSHA256: observedAutomaticInputDigest(config.ReviewReceiptPath,
			"automatic review receipt", maxReviewReceiptBytes),
		ReviewPolicyDocumentSHA256: observedAutomaticInputDigest(config.ReviewPolicyPath,
			"automatic review policy", maxAutomaticReviewPolicyBytes),
		ReviewPolicySignatureSHA256: observedAutomaticInputDigest(config.ReviewPolicySignaturePath,
			"automatic review policy signature", maxReviewSignatureBytes),
		ReviewPolicyTrustSHA256: observedAutomaticInputDigest(config.ReviewPolicyAllowedSignersPath,
			"automatic review policy allowed signers", maxAllowedSignersBytes),
		SignerTrustSHA256: observedAutomaticInputDigest(config.SignerAllowedSignersPath,
			"automatic review signer allowed signers", maxAllowedSignersBytes),
	}
	var err error
	inputs.requestBytes, err = hashPinnedFile(config.RequestPath, "task evidence request", config.RequestDocumentSHA256, maxRequestBytes)
	if err != nil {
		return inputs, automaticFailure("request_invalid", err.Error())
	}
	inputs.candidateBytes, err = readPinnedImmutableInput(config.CandidateManifestPath, "candidate task evidence manifest", config.CandidateManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return inputs, automaticFailure("candidate_invalid", err.Error())
	}
	inputs.overlayBytes, err = readPinnedImmutableInput(config.ReviewOverlayPath, "automatic review overlay", config.ReviewOverlayDocumentSHA256, maxReviewOverlayBytes)
	if err != nil {
		return inputs, automaticFailure("overlay_invalid", err.Error())
	}
	inputs.receiptBytes, err = readPinnedImmutableInput(config.ReviewReceiptPath, "automatic review receipt", config.ReviewReceiptDocumentSHA256, maxReviewReceiptBytes)
	if err != nil {
		return inputs, automaticFailure("receipt_invalid", err.Error())
	}
	inputs.policyBytes, err = readPinnedImmutableInput(config.ReviewPolicyPath, "automatic review policy", config.ReviewPolicyDocumentSHA256, maxAutomaticReviewPolicyBytes)
	if err != nil {
		return inputs, automaticFailure("review_policy_invalid", err.Error())
	}
	inputs.policySignature, err = readStableFile(config.ReviewPolicySignaturePath, "automatic review policy signature", maxReviewSignatureBytes)
	if err != nil {
		return inputs, automaticFailure("review_policy_signature_invalid", err.Error())
	}
	inputs.digests.ReviewPolicySignatureSHA256 = digestBytes(inputs.policySignature)
	inputs.policyTrust, inputs.policyTrustInfo, err = readExternalAuthorityFile(config.ReviewPolicyAllowedSignersPath,
		"automatic review policy allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return inputs, automaticFailure("review_policy_trust_invalid", err.Error())
	}
	inputs.digests.ReviewPolicyTrustSHA256 = digestBytes(inputs.policyTrust)
	inputs.signerTrust, inputs.signerTrustInfo, err = readExternalAuthorityFile(config.SignerAllowedSignersPath,
		"automatic review signer allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return inputs, automaticFailure("signer_trust_invalid", err.Error())
	}
	inputs.digests.SignerTrustSHA256 = digestBytes(inputs.signerTrust)
	inputs.privateKey, inputs.privateKeyInfo, err = readPrivateSignerKey(config.SignerPrivateKeyPath, config.OutputStoreRoot)
	if err != nil {
		return inputs, automaticFailure("signer_key_invalid", err.Error())
	}
	if os.SameFile(inputs.policyTrustInfo, inputs.signerTrustInfo) ||
		os.SameFile(inputs.policyTrustInfo, inputs.privateKeyInfo) || os.SameFile(inputs.signerTrustInfo, inputs.privateKeyInfo) {
		return inputs, automaticFailure("authority_files_invalid", "automatic review authority files must use distinct inodes")
	}
	inputs.digests = AutomaticReviewInputDigests{
		RequestDocumentSHA256: digestBytes(inputs.requestBytes), CandidateDocumentSHA256: digestBytes(inputs.candidateBytes),
		OverlayDocumentSHA256: digestBytes(inputs.overlayBytes), ReceiptDocumentSHA256: digestBytes(inputs.receiptBytes),
		ReviewPolicyDocumentSHA256: digestBytes(inputs.policyBytes), ReviewPolicySignatureSHA256: digestBytes(inputs.policySignature),
		ReviewPolicyTrustSHA256: digestBytes(inputs.policyTrust), SignerTrustSHA256: digestBytes(inputs.signerTrust),
	}
	if err := decodeStrictCanonical(inputs.requestBytes, &inputs.request); err != nil || validateRequest(&inputs.request) != nil {
		return inputs, automaticFailure("request_invalid", "task evidence request is not canonical and valid")
	}
	if err := decodeStrictCanonical(inputs.candidateBytes, &inputs.candidate); err != nil || validateTaskEvidenceManifest(inputs.candidate) != nil {
		return inputs, automaticFailure("candidate_invalid", "candidate task evidence manifest is not canonical and valid")
	}
	if err := validateCandidateAgainstRequest(inputs.request, inputs.candidate); err != nil {
		return inputs, automaticFailure("candidate_ancestry_mismatch", err.Error())
	}
	if err := decodeStrictCanonical(inputs.overlayBytes, &inputs.overlay); err != nil ||
		validateReviewOverlay(inputs.overlay, inputs.request, inputs.candidate) != nil {
		return inputs, automaticFailure("overlay_invalid", "automatic review overlay is not canonical and valid")
	}
	if err := decodeStrictCanonical(inputs.receiptBytes, &inputs.receipt); err != nil ||
		validateReviewReceipt(inputs.receipt, inputs.overlay, inputs.overlayBytes, inputs.request, inputs.candidate) != nil {
		return inputs, automaticFailure("receipt_invalid", "automatic review receipt is not canonical and valid")
	}
	if err := decodeStrictCanonical(inputs.policyBytes, &inputs.policy); err != nil ||
		validateAutomaticReviewPolicy(inputs.policyBytes, inputs.policy) != nil {
		return inputs, automaticFailure("review_policy_invalid", "automatic review policy is not canonical and valid")
	}
	if inputs.receipt.ReviewPolicySHA256 != digestBytes(inputs.policyBytes) {
		return inputs, automaticFailure("receipt_policy_mismatch", "automatic review receipt policy document binding differs")
	}
	if err := validateAutomaticReceiptAgainstPolicy(inputs.receipt, inputs.policy); err != nil {
		return inputs, automaticFailure("receipt_policy_mismatch", err.Error())
	}
	if err := validateAutomaticReviewPolicyBinding(inputs.policy, inputs.requestBytes, inputs.request,
		inputs.candidateBytes, inputs.candidate, inputs.overlayBytes, inputs.overlay,
		reviewIntentSHA256(inputs.receipt.ReviewReceiptCore)); err != nil {
		return inputs, automaticFailure("review_policy_scope_mismatch", err.Error())
	}
	if _, err := exactPrincipalTrustPolicy(inputs.policyTrust, inputs.policy.PolicyReviewerPrincipal,
		inputs.policy.PolicyReviewerKeySHA256); err != nil {
		return inputs, automaticFailure("review_policy_trust_invalid", "automatic review policy reviewer key differs from external trust")
	}
	if !bytes.HasPrefix(inputs.policySignature, []byte("-----BEGIN SSH SIGNATURE-----\n")) ||
		!bytes.HasSuffix(inputs.policySignature, []byte("-----END SSH SIGNATURE-----\n")) ||
		verifyExactKeySSHSIG(inputs.policyBytes, inputs.policySignature, inputs.policyTrust,
			inputs.policy.PolicyReviewerPrincipal, automaticReviewPolicySignatureNamespace,
			inputs.policy.PolicyReviewerKeySHA256) != nil {
		return inputs, automaticFailure("review_policy_signature_invalid", "automatic review policy signature failed independent verification")
	}
	if _, err := exactPrincipalTrustPolicy(inputs.signerTrust, automaticReviewPrincipal,
		inputs.policy.SignerKeySHA256); err != nil {
		return inputs, automaticFailure("signer_trust_invalid", "automatic review signer trust differs from reviewed policy")
	}
	inputs.signerKeySHA256, err = publicDigestFromPrivateKey(inputs.privateKey)
	if err != nil || inputs.signerKeySHA256 != inputs.policy.SignerKeySHA256 {
		return inputs, automaticFailure("signer_key_invalid", "automatic review private key differs from reviewed signer identity")
	}
	issuerConfigured := config.IssuerLedgerStoreRoot != ""
	if inputs.policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
		if !issuerConfigured {
			return inputs, automaticFailure("issuer_authority_invalid", "automatically issued policy requires exact issuer ledger authority")
		}
		receiptIntent, _ := automaticReviewReceiptIntentFromReceipt(inputs.receipt)
		receiptIntentBytes, _ := marshalDocument(receiptIntent)
		authority, authorityErr := readAutomaticReviewIssuerAuthority(config.IssuerLedgerStoreRoot,
			config.IssuerDecisionPath, config.IssuerDecisionDocumentSHA256, inputs.policy, inputs.receipt,
			digestBytes(inputs.policySignature), AutomaticReviewIssuerInputDigests{
				RequestDocumentSHA256:        digestBytes(inputs.requestBytes),
				CandidateDocumentSHA256:      digestBytes(inputs.candidateBytes),
				OverlayDocumentSHA256:        digestBytes(inputs.overlayBytes),
				IntentDocumentSHA256:         digestBytes(receiptIntentBytes),
				StandingPolicyDocumentSHA256: inputs.policy.IssuerPolicyDocumentSHA256,
				IssuerTrustSHA256:            digestBytes(inputs.policyTrust),
				ReceiptSignerTrustSHA256:     digestBytes(inputs.signerTrust),
			}, "")
		if authorityErr != nil {
			return inputs, automaticFailure("issuer_authority_invalid", authorityErr.Error())
		}
		inputs.issuerDecision, inputs.issuerHead, inputs.issuerAnchor = authority.Accepted, authority.Head, authority.Anchor
		inputs.digests.IssuerDecisionDocumentSHA256 = authority.AcceptedDocumentSHA256
		headBytes, _ := marshalDocument(authority.Head)
		inputs.digests.IssuerLedgerHeadDocumentSHA256 = digestBytes(headBytes)
		inputs.digests.IssuerLedgerAnchorSHA256 = authority.AnchorDocumentSHA256
	} else if issuerConfigured {
		return inputs, automaticFailure("issuer_authority_invalid", "manually reviewed policy cannot attach unattended issuer authority")
	}
	return inputs, nil
}

func observedAutomaticInputDigest(path, label string, maximum int64) string {
	data, err := readStableFile(path, label, maximum)
	if err != nil {
		return digestBytes(nil)
	}
	return digestBytes(data)
}

func readPinnedImmutableInput(path, label, expected string, maximum int64) ([]byte, error) {
	data, err := hashPinnedFile(path, label, expected, maximum)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o444 || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is not immutable mode 0444", label)
	}
	return data, nil
}

func revalidateAutomaticReviewInputs(config AutomaticReviewSignerConfig, inputs automaticReviewInputs) error {
	checks := []struct {
		path    string
		label   string
		maximum int64
		exact   []byte
	}{
		{config.RequestPath, "task evidence request", maxRequestBytes, inputs.requestBytes},
		{config.CandidateManifestPath, "candidate task evidence manifest", maxTaskManifestBytes, inputs.candidateBytes},
		{config.ReviewOverlayPath, "automatic review overlay", maxReviewOverlayBytes, inputs.overlayBytes},
		{config.ReviewReceiptPath, "automatic review receipt", maxReviewReceiptBytes, inputs.receiptBytes},
		{config.ReviewPolicyPath, "automatic review policy", maxAutomaticReviewPolicyBytes, inputs.policyBytes},
		{config.ReviewPolicySignaturePath, "automatic review policy signature", maxReviewSignatureBytes, inputs.policySignature},
	}
	for _, check := range checks {
		data, err := readStableFile(check.path, check.label, check.maximum)
		if err != nil || !bytes.Equal(data, check.exact) {
			return errors.New("automatic review input changed during signing")
		}
	}
	policyTrust, policyTrustInfo, err := readExternalAuthorityFile(config.ReviewPolicyAllowedSignersPath,
		"automatic review policy allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(policyTrust, inputs.policyTrust) || !os.SameFile(policyTrustInfo, inputs.policyTrustInfo) {
		return errors.New("automatic review policy trust changed or became unsafe during signing")
	}
	signerTrust, signerTrustInfo, err := readExternalAuthorityFile(config.SignerAllowedSignersPath,
		"automatic review signer allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(signerTrust, inputs.signerTrust) || !os.SameFile(signerTrustInfo, inputs.signerTrustInfo) {
		return errors.New("automatic review signer trust changed or became unsafe during signing")
	}
	privateKey, privateKeyInfo, err := readPrivateSignerKey(config.SignerPrivateKeyPath, config.OutputStoreRoot)
	if err != nil || !bytes.Equal(privateKey, inputs.privateKey) || !os.SameFile(privateKeyInfo, inputs.privateKeyInfo) {
		return errors.New("automatic review private key changed or became unsafe during signing")
	}
	if inputs.policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
		receiptIntent, _ := automaticReviewReceiptIntentFromReceipt(inputs.receipt)
		receiptIntentBytes, _ := marshalDocument(receiptIntent)
		authority, authorityErr := readAutomaticReviewIssuerAuthority(config.IssuerLedgerStoreRoot,
			config.IssuerDecisionPath, config.IssuerDecisionDocumentSHA256, inputs.policy, inputs.receipt,
			digestBytes(inputs.policySignature), AutomaticReviewIssuerInputDigests{
				RequestDocumentSHA256:        digestBytes(inputs.requestBytes),
				CandidateDocumentSHA256:      digestBytes(inputs.candidateBytes),
				OverlayDocumentSHA256:        digestBytes(inputs.overlayBytes),
				IntentDocumentSHA256:         digestBytes(receiptIntentBytes),
				StandingPolicyDocumentSHA256: inputs.policy.IssuerPolicyDocumentSHA256,
				IssuerTrustSHA256:            digestBytes(inputs.policyTrust),
				ReceiptSignerTrustSHA256:     digestBytes(inputs.signerTrust),
			}, inputs.digests.IssuerLedgerAnchorSHA256)
		headBytes, _ := marshalDocument(authority.Head)
		if authorityErr != nil || !reflect.DeepEqual(authority.Accepted, inputs.issuerDecision) ||
			!reflect.DeepEqual(authority.Head, inputs.issuerHead) ||
			!reflect.DeepEqual(authority.Anchor, inputs.issuerAnchor) ||
			authority.AcceptedDocumentSHA256 != inputs.digests.IssuerDecisionDocumentSHA256 ||
			digestBytes(headBytes) != inputs.digests.IssuerLedgerHeadDocumentSHA256 ||
			authority.AnchorDocumentSHA256 != inputs.digests.IssuerLedgerAnchorSHA256 {
			return errors.New("automatic review issuer authority changed during receipt signing")
		}
	}
	return nil
}

// AutomaticSignReview is the only authority-producing automatic entrypoint.
// It signs exactly one already prepared receipt after a separately signed exact
// policy, external trust roots, and a private Ed25519 key all match.
func AutomaticSignReview(config AutomaticReviewSignerConfig) (AutomaticReviewSignerResult, error) {
	config.clock = time.Now
	return automaticSignReview(config)
}

func automaticSignReviewAt(config AutomaticReviewSignerConfig, now time.Time) (AutomaticReviewSignerResult, error) {
	config.clock = func() time.Time { return now }
	return automaticSignReview(config)
}

func automaticReviewNow(config AutomaticReviewSignerConfig) time.Time {
	clock := config.clock
	if clock == nil {
		clock = time.Now
	}
	return clock().UTC().Truncate(time.Second)
}

func automaticSignReview(config AutomaticReviewSignerConfig) (AutomaticReviewSignerResult, error) {
	var result AutomaticReviewSignerResult
	if err := validateAutomaticReviewSignerConfig(config); err != nil {
		return result, err
	}
	err := withAutomaticReviewLedgerLock(config.OutputStoreRoot, func(store *automaticReviewLedgerStore) error {
		now := automaticReviewNow(config)
		head, err := readAndVerifyAutomaticReviewLedgerBound(store)
		if err != nil {
			return err
		}
		if err := validateAutomaticReviewClock(store, head, now); err != nil {
			return err
		}
		inputs, loadErr := loadAutomaticReviewInputs(config)
		if loadErr != nil {
			return recordAutomaticRejection(store, head, inputs, now, loadErr, "")
		}
		claim, claimErr := readAutomaticReviewClaimBound(store, head, inputs.digests.ReceiptDocumentSHA256)
		if claimErr != nil {
			return recordAutomaticRejection(store, head, inputs, now,
				automaticFailure("claim_invalid", claimErr.Error()), "")
		}
		if claim != nil {
			currentAttempt := newAutomaticReviewDecisionCore(head, inputs, now, "rejected", "receipt_replay", "", "")
			if !sameAutomaticReviewAttempt(*claim, currentAttempt) {
				return recordAutomaticRejection(store, head, inputs, now,
					automaticFailure("receipt_replay", "automatic review receipt was claimed by a different exact attempt"), "")
			}
			recovered, found, recoverErr := recoverAcceptedAutomaticReviewSignature(store, head, *claim, inputs, config)
			if found {
				result = recovered
				return recoverErr
			}
			if head != nil && head.DecisionID == claim.DecisionID {
				result, recoverErr = completeAutomaticReviewIntent(store, *claim, inputs, config)
				return recoverErr
			}
			return recordAutomaticRejection(store, head, inputs, now,
				automaticFailure("receipt_replay", "automatic review receipt was already claimed"), "")
		}
		if err := validateAutomaticPolicyAtDecision(inputs.policy, inputs.receipt, now); err != nil {
			return recordAutomaticRejection(store, head, inputs, now, err, "")
		}
		if head != nil {
			current, currentErr := readAutomaticReviewDecision(store, head.DecisionDocumentSHA256)
			attempt := newAutomaticReviewDecisionCore(head, inputs, now, "intent", "validated_for_signing", "", "")
			if currentErr != nil {
				return currentErr
			}
			if current.State == "intent" && sameAutomaticReviewAttempt(current, attempt) {
				currentRelative, _ := immutableObjectRelative("task-evidence-automatic-review-decisions",
					head.DecisionDocumentSHA256, ".json")
				currentPath := filepath.Join(store.path, filepath.FromSlash(currentRelative))
				if err := claimAutomaticReviewReceipt(store, inputs.digests.ReceiptDocumentSHA256, currentPath); err != nil {
					return fmt.Errorf("automatic review open-intent claim recovery failed: %w", err)
				}
				result, err = completeAutomaticReviewIntent(store, current, inputs, config)
				return err
			}
		}
		if err := requireAutomaticReviewLedgerCapacity(head, 2); err != nil {
			return err
		}
		intent, _, intentPath, err := appendAutomaticReviewDecision(store, head,
			newAutomaticReviewDecisionCore(head, inputs, now, "intent", "validated_for_signing", "", ""))
		if err != nil {
			return fmt.Errorf("automatic review intent audit failed: %w", err)
		}
		if config.afterIntent != nil {
			if err := config.afterIntent(); err != nil {
				return err
			}
		}
		if err := claimAutomaticReviewReceipt(store, inputs.digests.ReceiptDocumentSHA256, intentPath); err != nil {
			return recordAutomaticRejectionAtCurrentHead(store, inputs, now,
				automaticFailure("receipt_claim_failed", err.Error()), intent.DecisionID)
		}
		result, err = completeAutomaticReviewIntent(store, intent, inputs, config)
		return err
	})
	return result, err
}

func completeAutomaticReviewIntent(store *automaticReviewLedgerStore, intent AutomaticReviewDecision,
	inputs automaticReviewInputs, config AutomaticReviewSignerConfig) (AutomaticReviewSignerResult, error) {
	var zero AutomaticReviewSignerResult
	head, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil || head == nil || head.DecisionID != intent.DecisionID {
		return zero, errors.New("automatic review open intent is not the current verified audit head")
	}
	if err := requireAutomaticReviewLedgerCapacity(head, 1); err != nil {
		return zero, err
	}
	claim, err := readAutomaticReviewClaimBound(store, head, inputs.digests.ReceiptDocumentSHA256)
	if err != nil || claim == nil || !reflect.DeepEqual(*claim, intent) {
		return zero, errors.New("automatic review acceptance lacks its exact durable receipt claim")
	}
	now := automaticReviewNow(config)
	if err := validateAutomaticPolicyAtDecision(inputs.policy, inputs.receipt, now); err != nil {
		return zero, recordAutomaticRejection(store, head, inputs, now, err, intent.DecisionID)
	}
	if config.beforeSign != nil {
		config.beforeSign()
	}
	if err := revalidateAutomaticReviewInputs(config, inputs); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("input_changed", err.Error()), intent.DecisionID)
	}
	now = automaticReviewNow(config)
	if err := validateAutomaticPolicyAtDecision(inputs.policy, inputs.receipt, now); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now, err, intent.DecisionID)
	}
	signature, err := signAutomaticReviewReceipt(inputs.privateKey, inputs.receiptBytes)
	if err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("signer_failed", err.Error()), intent.DecisionID)
	}
	if config.afterSign != nil {
		config.afterSign()
	}
	if err := verifyExactKeySSHSIG(inputs.receiptBytes, signature, inputs.signerTrust,
		automaticReviewPrincipal, reviewSignatureNamespace, inputs.policy.SignerKeySHA256); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("signature_verification_failed", err.Error()), intent.DecisionID)
	}
	if err := revalidateAutomaticReviewInputs(config, inputs); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("input_changed", err.Error()), intent.DecisionID)
	}
	now = automaticReviewNow(config)
	if err := validateAutomaticPolicyAtDecision(inputs.policy, inputs.receipt, now); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now, err, intent.DecisionID)
	}
	signatureHash := digestBytes(signature)
	if published, err := readPublishedAutomaticReviewSignature(store, signatureHash, inputs); err != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("signature_collision", err.Error()), intent.DecisionID)
	} else if published != nil {
		return zero, recordAutomaticRejectionAtCurrentHead(store, inputs, now,
			automaticFailure("signature_collision", "canonical automatic signature existed before its accepted audit"),
			intent.DecisionID)
	}
	updatedHead, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil {
		return zero, err
	}
	claim, err = readAutomaticReviewClaimBound(store, updatedHead, inputs.digests.ReceiptDocumentSHA256)
	if err != nil || claim == nil || !reflect.DeepEqual(*claim, intent) {
		return zero, errors.New("automatic review claim changed before acceptance")
	}
	decision, decisionHash, decisionPath, err := appendAutomaticReviewDecision(store, updatedHead,
		newAutomaticReviewDecisionCore(updatedHead, inputs, now, "accepted", "policy_and_signature_verified",
			signatureHash, intent.DecisionID))
	if err != nil {
		return zero, fmt.Errorf("automatic review acceptance audit failed: %w", err)
	}
	// The signature is not exposed in the content-addressed store until the
	// accepted audit decision is durable. An audit/head failure therefore
	// cannot leave an unaudited but otherwise admissible signature behind.
	if config.beforePublish != nil {
		config.beforePublish()
	}
	signaturePath, err := store.writeImmutable(
		"task-evidence-automatic-review-signatures", signatureHash, signature,
		maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return zero, fmt.Errorf("automatic review signature publication failed after accepted audit %s: %w",
			decision.DecisionID, err)
	}
	return AutomaticReviewSignerResult{
		State: "accepted", ReceiptID: inputs.receipt.ReceiptID,
		ReceiptDocumentSHA256: inputs.digests.ReceiptDocumentSHA256,
		SignatureSHA256:       signatureHash, SignaturePath: signaturePath,
		Decision: decision, DecisionDocumentSHA256: decisionHash, DecisionPath: decisionPath,
	}, nil
}

func recoverAcceptedAutomaticReviewSignature(store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead, intent AutomaticReviewDecision,
	inputs automaticReviewInputs, config AutomaticReviewSignerConfig) (AutomaticReviewSignerResult, bool, error) {
	var zero AutomaticReviewSignerResult
	accepted, documentHash, decisionPath, found, err := findAcceptedAutomaticReviewDecision(store, head,
		intent.DecisionID)
	if err != nil || !found {
		return zero, found, err
	}
	if !sameAutomaticReviewAttempt(intent, accepted.AutomaticReviewDecisionCore) ||
		accepted.ReceiptID != inputs.receipt.ReceiptID || accepted.ReviewPolicyID != inputs.policy.PolicyID ||
		accepted.SignerKeySHA256 != inputs.signerKeySHA256 || !reflect.DeepEqual(accepted.Inputs, inputs.digests) {
		return zero, true, errors.New("accepted automatic review recovery differs from its exact intent")
	}
	acceptedAt, parseErr := parseCanonicalUTC(accepted.DecidedAt)
	if parseErr != nil || validateAutomaticPolicyAtDecision(inputs.policy, inputs.receipt, acceptedAt) != nil {
		return zero, true, errors.New("accepted automatic review decision was outside its authorization window")
	}
	published, publishedErr := readPublishedAutomaticReviewSignature(store, accepted.SignatureSHA256, inputs)
	if publishedErr != nil {
		return zero, true, publishedErr
	}
	if published != nil {
		// A published canonical signature makes this an ordinary replay, which
		// remains an audited rejection rather than an idempotent success.
		return zero, false, nil
	}
	if err := revalidateAutomaticReviewInputs(config, inputs); err != nil {
		return zero, true, err
	}
	signature, err := signAutomaticReviewReceipt(inputs.privateKey, inputs.receiptBytes)
	if err != nil {
		return zero, true, err
	}
	if digestBytes(signature) != accepted.SignatureSHA256 ||
		verifyExactKeySSHSIG(inputs.receiptBytes, signature, inputs.signerTrust,
			automaticReviewPrincipal, reviewSignatureNamespace, inputs.policy.SignerKeySHA256) != nil {
		return zero, true, errors.New("accepted automatic review signature cannot be reproduced exactly")
	}
	if err := revalidateAutomaticReviewInputs(config, inputs); err != nil {
		return zero, true, err
	}
	signaturePath, err := store.writeImmutable("task-evidence-automatic-review-signatures",
		accepted.SignatureSHA256, signature, maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return zero, true, fmt.Errorf("automatic review accepted signature recovery failed: %w", err)
	}
	return AutomaticReviewSignerResult{
		State: "accepted", ReceiptID: inputs.receipt.ReceiptID,
		ReceiptDocumentSHA256: inputs.digests.ReceiptDocumentSHA256,
		SignatureSHA256:       accepted.SignatureSHA256, SignaturePath: signaturePath,
		Decision: accepted, DecisionDocumentSHA256: documentHash, DecisionPath: decisionPath,
	}, true, nil
}

func readPublishedAutomaticReviewSignature(store *automaticReviewLedgerStore, signatureHash string,
	inputs automaticReviewInputs) ([]byte, error) {
	relative, err := immutableObjectRelative("task-evidence-automatic-review-signatures", signatureHash, ".sshsig")
	if err != nil {
		return nil, err
	}
	relative = filepath.FromSlash(relative)
	if _, err := store.root.Lstat(relative); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	signature, err := store.readImmutable(relative, "published automatic review signature", maxReviewSignatureBytes)
	if err != nil || digestBytes(signature) != signatureHash ||
		verifyExactKeySSHSIG(inputs.receiptBytes, signature, inputs.signerTrust,
			automaticReviewPrincipal, reviewSignatureNamespace, inputs.policy.SignerKeySHA256) != nil {
		return nil, errors.New("published automatic review signature is invalid")
	}
	return signature, nil
}

func inputDigestsForRejected(inputs automaticReviewInputs) AutomaticReviewInputDigests {
	digests := inputs.digests
	empty := digestBytes(nil)
	if !validDigest(digests.RequestDocumentSHA256) {
		digests.RequestDocumentSHA256 = empty
	}
	if !validDigest(digests.CandidateDocumentSHA256) {
		digests.CandidateDocumentSHA256 = empty
	}
	if !validDigest(digests.OverlayDocumentSHA256) {
		digests.OverlayDocumentSHA256 = empty
	}
	if !validDigest(digests.ReceiptDocumentSHA256) {
		digests.ReceiptDocumentSHA256 = empty
	}
	if !validDigest(digests.ReviewPolicyDocumentSHA256) {
		digests.ReviewPolicyDocumentSHA256 = empty
	}
	if !validDigest(digests.ReviewPolicySignatureSHA256) {
		digests.ReviewPolicySignatureSHA256 = empty
	}
	if !validDigest(digests.ReviewPolicyTrustSHA256) {
		digests.ReviewPolicyTrustSHA256 = empty
	}
	if !validDigest(digests.SignerTrustSHA256) {
		digests.SignerTrustSHA256 = empty
	}
	return digests
}

func recordAutomaticRejectionAtCurrentHead(store *automaticReviewLedgerStore, inputs automaticReviewInputs,
	now time.Time, cause error, relatedIntent string) error {
	head, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil {
		return fmt.Errorf("automatic review failed but its current audit head is unavailable: %w", err)
	}
	return recordAutomaticRejection(store, head, inputs, now, cause, relatedIntent)
}

func recordAutomaticRejection(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead, inputs automaticReviewInputs,
	now time.Time, cause error, relatedIntent string) error {
	code := "validation_failed"
	var failure *automaticReviewFailure
	if errors.As(cause, &failure) {
		code = failure.code
	}
	inputs.digests = inputDigestsForRejected(inputs)
	decision, _, path, err := appendAutomaticReviewDecision(store, head,
		newAutomaticReviewDecisionCore(head, inputs, now, "rejected", code, "", relatedIntent))
	if err != nil {
		return fmt.Errorf("automatic review rejected (%s) and audit ledger failed: %w", code, err)
	}
	_ = decision
	return &AutomaticReviewRejectedError{ReasonCode: code, DecisionPath: path}
}

func newAutomaticReviewDecisionCore(head *AutomaticReviewLedgerHead, inputs automaticReviewInputs, now time.Time,
	state, reason, signatureHash, relatedIntent string) AutomaticReviewDecisionCore {
	sequence := uint64(1)
	previousID := ""
	previousDocumentHash := ""
	if head != nil {
		sequence = head.Sequence + 1
		previousID = head.DecisionID
		previousDocumentHash = head.DecisionDocumentSHA256
	}
	digests := inputs.digests
	attemptBytes, _ := json.Marshal(struct {
		Inputs AutomaticReviewInputDigests `json:"inputs"`
		Signer string                      `json:"signer"`
	}{digests, automaticReviewPrincipal})
	core := AutomaticReviewDecisionCore{
		SchemaVersion: schemaVersion, DecisionKind: automaticReviewDecisionKind,
		Sequence: sequence, PreviousDecisionID: previousID, PreviousDocumentSHA256: previousDocumentHash,
		State: state, ReasonCode: reason, DecidedAt: now.Format("2006-01-02T15:04:05Z"),
		AttemptID: "task-evidence-automatic-review-attempt:" + strings.TrimPrefix(digestBytes(attemptBytes), "sha256:"),
		ReceiptID: inputs.receipt.ReceiptID, ReviewPolicyID: inputs.policy.PolicyID,
		SignerPrincipal: automaticReviewPrincipal, SignerKeySHA256: inputs.signerKeySHA256,
		SignatureSHA256: signatureHash, RelatedIntentID: relatedIntent, Inputs: digests,
	}
	if inputs.issuerDecision.DecisionID != "" {
		core.IssuerDecisionID = inputs.issuerDecision.DecisionID
		core.IssuerDecisionPayloadSHA256 = inputs.issuerDecision.DecisionPayloadSHA256
		core.IssuerLedgerHeadID = inputs.issuerHead.HeadID
		core.IssuerLedgerHeadPayloadSHA256 = inputs.issuerHead.HeadPayloadSHA256
		core.IssuerLedgerHeadSequence = inputs.issuerHead.Sequence
		core.IssuerLedgerAnchorID = inputs.issuerAnchor.DecisionID
		core.IssuerLedgerAnchorPayloadSHA256 = inputs.issuerAnchor.DecisionPayloadSHA256
	}
	return core
}

func sealAutomaticReviewDecision(core AutomaticReviewDecisionCore) (AutomaticReviewDecision, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return AutomaticReviewDecision{}, err
	}
	hash := digestBytes(data)
	return AutomaticReviewDecision{DecisionID: "task-evidence-automatic-review-decision:" + strings.TrimPrefix(hash, "sha256:"),
		DecisionPayloadSHA256: hash, AutomaticReviewDecisionCore: core}, nil
}

func validateAutomaticReviewDecision(decision AutomaticReviewDecision) error {
	data, err := json.Marshal(decision.AutomaticReviewDecisionCore)
	if err != nil || decision.DecisionPayloadSHA256 != digestBytes(data) ||
		decision.DecisionID != "task-evidence-automatic-review-decision:"+strings.TrimPrefix(decision.DecisionPayloadSHA256, "sha256:") {
		return errors.New("automatic review decision immutable identity is invalid")
	}
	if decision.SchemaVersion != schemaVersion || decision.DecisionKind != automaticReviewDecisionKind ||
		decision.Sequence < 1 || !oneOf(decision.State, "intent", "accepted", "rejected") ||
		!validBoundedString(decision.ReasonCode, 128, false) ||
		!validPrefixedHexDigest(decision.AttemptID, "task-evidence-automatic-review-attempt:") ||
		decision.SignerPrincipal != automaticReviewPrincipal {
		return errors.New("automatic review decision contract is invalid")
	}
	if _, err := parseCanonicalUTC(decision.DecidedAt); err != nil {
		return err
	}
	if decision.Sequence == 1 {
		if decision.PreviousDecisionID != "" || decision.PreviousDocumentSHA256 != "" {
			return errors.New("automatic review genesis decision has prior state")
		}
	} else if !validPrefixedHexDigest(decision.PreviousDecisionID, "task-evidence-automatic-review-decision:") || !validDigest(decision.PreviousDocumentSHA256) {
		return errors.New("automatic review decision prior link is invalid")
	}
	for _, digest := range []string{decision.Inputs.RequestDocumentSHA256, decision.Inputs.CandidateDocumentSHA256,
		decision.Inputs.OverlayDocumentSHA256, decision.Inputs.ReceiptDocumentSHA256,
		decision.Inputs.ReviewPolicyDocumentSHA256, decision.Inputs.ReviewPolicySignatureSHA256,
		decision.Inputs.ReviewPolicyTrustSHA256, decision.Inputs.SignerTrustSHA256} {
		if !validDigest(digest) {
			return errors.New("automatic review decision input digest is invalid")
		}
	}
	issuerFields := []string{decision.IssuerDecisionID, decision.IssuerDecisionPayloadSHA256,
		decision.IssuerLedgerHeadID, decision.IssuerLedgerHeadPayloadSHA256,
		decision.IssuerLedgerAnchorID, decision.IssuerLedgerAnchorPayloadSHA256,
		decision.Inputs.IssuerDecisionDocumentSHA256, decision.Inputs.IssuerLedgerHeadDocumentSHA256,
		decision.Inputs.IssuerLedgerAnchorSHA256}
	issuerPresent := 0
	for _, value := range issuerFields {
		if value != "" {
			issuerPresent++
		}
	}
	if issuerPresent != 0 {
		if issuerPresent != len(issuerFields) ||
			!validPrefixedHexDigest(decision.IssuerDecisionID, "task-evidence-automatic-review-issuer-decision:") ||
			!validDigest(decision.IssuerDecisionPayloadSHA256) ||
			!validPrefixedHexDigest(decision.IssuerLedgerHeadID, "task-evidence-automatic-review-issuer-head:") ||
			!validDigest(decision.IssuerLedgerHeadPayloadSHA256) || decision.IssuerLedgerHeadSequence < 1 ||
			!validPrefixedHexDigest(decision.IssuerLedgerAnchorID, "task-evidence-automatic-review-issuer-decision:") ||
			!validDigest(decision.IssuerLedgerAnchorPayloadSHA256) ||
			!validDigest(decision.Inputs.IssuerDecisionDocumentSHA256) ||
			!validDigest(decision.Inputs.IssuerLedgerHeadDocumentSHA256) ||
			!validDigest(decision.Inputs.IssuerLedgerAnchorSHA256) {
			return errors.New("automatic review decision issuer authority binding is invalid")
		}
		issuerHeadCore := AutomaticReviewIssuerLedgerHeadCore{
			SchemaVersion: schemaVersion, HeadKind: automaticReviewIssuerLedgerHeadKind,
			Sequence: decision.IssuerLedgerHeadSequence, DecisionID: decision.IssuerLedgerAnchorID,
			DecisionPayloadSHA256:  decision.IssuerLedgerAnchorPayloadSHA256,
			DecisionDocumentSHA256: decision.Inputs.IssuerLedgerAnchorSHA256,
		}
		issuerHeadCoreBytes, _ := json.Marshal(issuerHeadCore)
		issuerHeadPayload := digestBytes(issuerHeadCoreBytes)
		issuerHead := AutomaticReviewIssuerLedgerHead{
			HeadID:            "task-evidence-automatic-review-issuer-head:" + strings.TrimPrefix(issuerHeadPayload, "sha256:"),
			HeadPayloadSHA256: issuerHeadPayload, AutomaticReviewIssuerLedgerHeadCore: issuerHeadCore,
		}
		issuerHeadBytes, _ := marshalDocument(issuerHead)
		if decision.IssuerLedgerHeadPayloadSHA256 != issuerHeadPayload ||
			decision.IssuerLedgerHeadID != issuerHead.HeadID ||
			decision.Inputs.IssuerLedgerHeadDocumentSHA256 != digestBytes(issuerHeadBytes) {
			return errors.New("automatic review decision issuer ledger head binding is invalid")
		}
	} else if decision.IssuerLedgerHeadSequence != 0 {
		return errors.New("automatic review decision has a partial issuer ledger head binding")
	}
	if decision.State == "accepted" && (!validDigest(decision.SignatureSHA256) || !validDigest(decision.SignerKeySHA256) || decision.RelatedIntentID == "") {
		return errors.New("automatic review accepted decision is incomplete")
	}
	if decision.RelatedIntentID != "" &&
		!validPrefixedHexDigest(decision.RelatedIntentID, "task-evidence-automatic-review-decision:") {
		return errors.New("automatic review related intent identity is invalid")
	}
	if decision.State == "intent" && (!validDigest(decision.SignerKeySHA256) || decision.SignatureSHA256 != "" || decision.RelatedIntentID != "") {
		return errors.New("automatic review intent decision is invalid")
	}
	if decision.State == "rejected" && decision.SignatureSHA256 != "" {
		return errors.New("automatic review rejected decision cannot carry a signature")
	}
	return nil
}

func appendAutomaticReviewDecision(store *automaticReviewLedgerStore, current *AutomaticReviewLedgerHead,
	core AutomaticReviewDecisionCore) (AutomaticReviewDecision, string, string, error) {
	var zero AutomaticReviewDecision
	if err := requireAutomaticReviewLedgerCapacity(current, 1); err != nil {
		return zero, "", "", err
	}
	observed, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil {
		return zero, "", "", err
	}
	if (current == nil) != (observed == nil) ||
		(current != nil && !reflect.DeepEqual(*current, *observed)) {
		return zero, "", "", errors.New("automatic review append does not extend the current verified ledger head")
	}
	if current == nil {
		if core.Sequence != 1 || core.PreviousDecisionID != "" || core.PreviousDocumentSHA256 != "" {
			return zero, "", "", errors.New("automatic review decision does not extend the empty ledger")
		}
	} else {
		if core.Sequence != current.Sequence+1 || core.PreviousDecisionID != current.DecisionID ||
			core.PreviousDocumentSHA256 != current.DecisionDocumentSHA256 {
			return zero, "", "", errors.New("automatic review decision does not extend the current ledger head")
		}
		currentDecision, err := readAutomaticReviewDecision(store, current.DecisionDocumentSHA256)
		if err != nil {
			return zero, "", "", err
		}
		if currentDecision.State == "intent" && core.RelatedIntentID == "" {
			return zero, "", "", errors.New("automatic review open intent must be closed before another decision is appended")
		}
		currentAt, currentErr := parseCanonicalUTC(currentDecision.DecidedAt)
		coreAt, coreErr := parseCanonicalUTC(core.DecidedAt)
		if currentErr != nil || coreErr != nil || coreAt.Before(currentAt) {
			return zero, "", "", errors.New("automatic review decision time precedes the current ledger head")
		}
	}
	if core.RelatedIntentID != "" {
		intent, _, _, found, err := findAutomaticReviewDecisionByID(store, current, core.RelatedIntentID)
		if err != nil || !found || intent.State != "intent" || !sameAutomaticReviewAttempt(intent, core) {
			if core.State == "accepted" {
				return zero, "", "", errors.New("automatic review acceptance does not immediately close its exact intent")
			}
			return zero, "", "", errors.New("automatic review terminal does not link its exact ledger intent")
		}
		if current == nil || current.DecisionID != intent.DecisionID ||
			current.DecisionDocumentSHA256 != core.PreviousDocumentSHA256 {
			return zero, "", "", errors.New("automatic review terminal does not immediately close its exact intent")
		}
	}
	decision, err := sealAutomaticReviewDecision(core)
	if err != nil || validateAutomaticReviewDecision(decision) != nil {
		return zero, "", "", errors.New("automatic review decision could not be sealed")
	}
	data, _ := marshalDocument(decision)
	documentHash := digestBytes(data)
	path, err := store.writeImmutable("task-evidence-automatic-review-decisions", documentHash,
		data, maxAutomaticReviewDecisionBytes, ".json")
	if err != nil {
		return zero, "", "", err
	}
	headCore := AutomaticReviewLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewLedgerHeadKind,
		Sequence: decision.Sequence, DecisionID: decision.DecisionID,
		DecisionPayloadSHA256: decision.DecisionPayloadSHA256, DecisionDocumentSHA256: documentHash,
	}
	headBytes, _ := json.Marshal(headCore)
	headHash := digestBytes(headBytes)
	head := AutomaticReviewLedgerHead{HeadID: "task-evidence-automatic-review-head:" + strings.TrimPrefix(headHash, "sha256:"),
		HeadPayloadSHA256: headHash, AutomaticReviewLedgerHeadCore: headCore}
	serialized, _ := marshalDocument(head)
	if err := writeAtomicAutomaticReviewHead(store, serialized); err != nil {
		return zero, "", "", err
	}
	return decision, documentHash, path, nil
}

func sameAutomaticReviewAttempt(intent AutomaticReviewDecision, terminal AutomaticReviewDecisionCore) bool {
	return intent.AttemptID == terminal.AttemptID && intent.ReceiptID == terminal.ReceiptID &&
		intent.ReviewPolicyID == terminal.ReviewPolicyID && intent.SignerPrincipal == terminal.SignerPrincipal &&
		intent.SignerKeySHA256 == terminal.SignerKeySHA256 &&
		intent.IssuerDecisionID == terminal.IssuerDecisionID &&
		intent.IssuerDecisionPayloadSHA256 == terminal.IssuerDecisionPayloadSHA256 &&
		intent.IssuerLedgerHeadID == terminal.IssuerLedgerHeadID &&
		intent.IssuerLedgerHeadPayloadSHA256 == terminal.IssuerLedgerHeadPayloadSHA256 &&
		intent.IssuerLedgerHeadSequence == terminal.IssuerLedgerHeadSequence &&
		intent.IssuerLedgerAnchorID == terminal.IssuerLedgerAnchorID &&
		intent.IssuerLedgerAnchorPayloadSHA256 == terminal.IssuerLedgerAnchorPayloadSHA256 &&
		reflect.DeepEqual(intent.Inputs, terminal.Inputs)
}

func findAutomaticReviewDecisionByID(store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead, decisionID string) (AutomaticReviewDecision, string, string, bool, error) {
	var zero AutomaticReviewDecision
	if head == nil || !validPrefixedHexDigest(decisionID, "task-evidence-automatic-review-decision:") {
		return zero, "", "", false, nil
	}
	documentHash := head.DecisionDocumentSHA256
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewDecision(store, documentHash)
		if err != nil {
			return zero, "", "", false, err
		}
		if decision.DecisionID == decisionID {
			relative, _ := immutableObjectRelative("task-evidence-automatic-review-decisions", documentHash, ".json")
			return decision, documentHash, filepath.Join(store.path, filepath.FromSlash(relative)), true, nil
		}
		if decision.Sequence == 1 {
			return zero, "", "", false, nil
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	return zero, "", "", false, errors.New("automatic review decision lookup exceeds ledger traversal bound")
}

func readAutomaticReviewDecision(store *automaticReviewLedgerStore, documentHash string) (AutomaticReviewDecision, error) {
	var zero AutomaticReviewDecision
	relative, err := immutableObjectRelative("task-evidence-automatic-review-decisions", documentHash, ".json")
	if err != nil {
		return zero, err
	}
	data, err := store.readImmutable(filepath.FromSlash(relative), "automatic review decision",
		maxAutomaticReviewDecisionBytes)
	if err != nil || digestBytes(data) != documentHash {
		return zero, errors.New("automatic review decision is missing or changed")
	}
	var decision AutomaticReviewDecision
	if err := decodeStrictCanonical(data, &decision); err != nil || validateAutomaticReviewDecision(decision) != nil {
		return zero, errors.New("automatic review decision is invalid")
	}
	return decision, nil
}

func findAcceptedAutomaticReviewDecision(store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead, intentID string) (AutomaticReviewDecision, string, string, bool, error) {
	var zero AutomaticReviewDecision
	if head == nil || !validPrefixedHexDigest(intentID, "task-evidence-automatic-review-decision:") {
		return zero, "", "", false, nil
	}
	documentHash := head.DecisionDocumentSHA256
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewDecision(store, documentHash)
		if err != nil {
			return zero, "", "", false, err
		}
		if decision.State == "accepted" && decision.RelatedIntentID == intentID {
			relative, _ := immutableObjectRelative("task-evidence-automatic-review-decisions",
				documentHash, ".json")
			return decision, documentHash, filepath.Join(store.path, filepath.FromSlash(relative)), true, nil
		}
		if decision.Sequence == 1 {
			return zero, "", "", false, nil
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	return zero, "", "", false, errors.New("automatic review recovery exceeds ledger traversal bound")
}

func readAndVerifyAutomaticReviewLedgerBound(store *automaticReviewLedgerStore) (*AutomaticReviewLedgerHead, error) {
	if _, err := store.root.Lstat(automaticReviewLedgerHead); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	data, err := store.readImmutable(automaticReviewLedgerHead, "automatic review ledger head",
		maxAutomaticReviewDecisionBytes)
	if err != nil {
		return nil, err
	}
	var head AutomaticReviewLedgerHead
	if err := decodeStrictCanonical(data, &head); err != nil {
		return nil, err
	}
	core, _ := json.Marshal(head.AutomaticReviewLedgerHeadCore)
	hash := digestBytes(core)
	if head.HeadPayloadSHA256 != hash || head.HeadID != "task-evidence-automatic-review-head:"+strings.TrimPrefix(hash, "sha256:") ||
		head.SchemaVersion != schemaVersion || head.HeadKind != automaticReviewLedgerHeadKind || head.Sequence < 1 ||
		!validPrefixedHexDigest(head.DecisionID, "task-evidence-automatic-review-decision:") ||
		!validDigest(head.DecisionPayloadSHA256) || !validDigest(head.DecisionDocumentSHA256) {
		return nil, errors.New("automatic review ledger head is invalid")
	}
	expectedID, expectedPayload, expectedDocument := head.DecisionID, head.DecisionPayloadSHA256, head.DecisionDocumentSHA256
	expectedSequence := head.Sequence
	pendingIntentLinks := map[string][]AutomaticReviewDecision{}
	var laterDecisionAt time.Time
	for depth := 0; ; depth++ {
		if depth >= maxAutomaticReviewLedgerDepth {
			return nil, errors.New("automatic review ledger exceeds traversal bound")
		}
		relative, err := immutableObjectRelative("task-evidence-automatic-review-decisions", expectedDocument, ".json")
		if err != nil {
			return nil, err
		}
		decisionBytes, err := store.readImmutable(filepath.FromSlash(relative),
			"automatic review ledger decision", maxAutomaticReviewDecisionBytes)
		if err != nil || digestBytes(decisionBytes) != expectedDocument {
			return nil, errors.New("automatic review ledger decision is missing or changed")
		}
		var decision AutomaticReviewDecision
		if err := decodeStrictCanonical(decisionBytes, &decision); err != nil || validateAutomaticReviewDecision(decision) != nil ||
			decision.DecisionID != expectedID || decision.DecisionPayloadSHA256 != expectedPayload || decision.Sequence != expectedSequence {
			return nil, errors.New("automatic review ledger chain is invalid")
		}
		if decision.RelatedIntentID != "" && decision.RelatedIntentID != decision.PreviousDecisionID {
			return nil, errors.New("automatic review terminal decision does not immediately follow its intent")
		}
		if decision.RelatedIntentID != "" {
			pendingIntentLinks[decision.RelatedIntentID] = append(pendingIntentLinks[decision.RelatedIntentID], decision)
		}
		if terminals := pendingIntentLinks[decision.DecisionID]; len(terminals) != 0 {
			if decision.State != "intent" {
				return nil, errors.New("automatic review terminal decision points to a non-intent decision")
			}
			if len(terminals) != 1 {
				return nil, errors.New("automatic review intent has conflicting terminal decisions")
			}
			for _, terminal := range terminals {
				if !sameAutomaticReviewAttempt(decision, terminal.AutomaticReviewDecisionCore) {
					return nil, errors.New("automatic review terminal decision differs from its intent")
				}
				if terminal.State == "accepted" {
					if err := verifyAutomaticReviewClaimObjectBound(store, decision, expectedDocument,
						decisionBytes); err != nil {
						return nil, err
					}
				}
			}
			delete(pendingIntentLinks, decision.DecisionID)
		} else if decision.State == "intent" && depth != 0 {
			return nil, errors.New("automatic review ledger contains a historical unresolved intent")
		}
		decisionAt, err := parseCanonicalUTC(decision.DecidedAt)
		if err != nil {
			return nil, errors.New("automatic review ledger decision time is invalid")
		}
		if !laterDecisionAt.IsZero() && decisionAt.After(laterDecisionAt) {
			return nil, errors.New("automatic review ledger decision chronology regresses")
		}
		laterDecisionAt = decisionAt
		if expectedSequence == 1 {
			if len(pendingIntentLinks) != 0 {
				return nil, errors.New("automatic review terminal decision has no intent in the ledger ancestry")
			}
			break
		}
		expectedID, expectedDocument, expectedSequence = decision.PreviousDecisionID, decision.PreviousDocumentSHA256, expectedSequence-1
		previousRelative, err := immutableObjectRelative("task-evidence-automatic-review-decisions", expectedDocument, ".json")
		if err != nil {
			return nil, err
		}
		previousBytes, err := store.readImmutable(filepath.FromSlash(previousRelative),
			"automatic review prior decision", maxAutomaticReviewDecisionBytes)
		if err != nil {
			return nil, err
		}
		var previous AutomaticReviewDecision
		if err := decodeStrictCanonical(previousBytes, &previous); err != nil {
			return nil, err
		}
		expectedPayload = previous.DecisionPayloadSHA256
	}
	return &head, nil
}

func verifyAutomaticReviewClaimObjectBound(store *automaticReviewLedgerStore, intent AutomaticReviewDecision,
	intentDocumentSHA256 string, intentBytes []byte) error {
	claimRelative, err := automaticReviewClaimRelative(intent.Inputs.ReceiptDocumentSHA256)
	if err != nil {
		return err
	}
	canonicalRelative, err := immutableObjectRelative("task-evidence-automatic-review-decisions",
		intentDocumentSHA256, ".json")
	if err != nil {
		return err
	}
	claimInfo, claimErr := store.root.Lstat(claimRelative)
	canonicalInfo, canonicalErr := store.root.Lstat(filepath.FromSlash(canonicalRelative))
	if claimErr != nil || canonicalErr != nil || !claimInfo.Mode().IsRegular() ||
		claimInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(claimInfo, canonicalInfo) {
		return errors.New("automatic review accepted decision lacks its exact hard-linked receipt claim")
	}
	claimBytes, err := store.readImmutable(claimRelative, "automatic review accepted receipt claim",
		maxAutomaticReviewDecisionBytes)
	if err != nil || !bytes.Equal(claimBytes, intentBytes) || digestBytes(claimBytes) != intentDocumentSHA256 {
		return errors.New("automatic review accepted receipt claim differs from its exact intent")
	}
	return nil
}

func requireAutomaticReviewLedgerCapacity(head *AutomaticReviewLedgerHead, required uint64) error {
	sequence := uint64(0)
	if head != nil {
		sequence = head.Sequence
	}
	limit := uint64(maxAutomaticReviewLedgerDepth)
	remaining := uint64(0)
	if sequence < limit {
		remaining = limit - sequence
	}
	if required > remaining {
		return &AutomaticReviewLedgerCapacityError{
			Sequence: sequence, Limit: limit, Remaining: remaining, Required: required,
		}
	}
	return nil
}

func validateAutomaticReviewClock(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead, now time.Time) error {
	if head == nil {
		return nil
	}
	decision, err := readAutomaticReviewDecision(store, head.DecisionDocumentSHA256)
	if err != nil {
		return err
	}
	decidedAt, err := parseCanonicalUTC(decision.DecidedAt)
	if err != nil {
		return err
	}
	if now.Before(decidedAt) {
		return errors.New("automatic review clock precedes the verified ledger head")
	}
	return nil
}

func readAndVerifyAutomaticReviewLedger(rootPath string) (*AutomaticReviewLedgerHead, error) {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.root.Close() }()
	return readAndVerifyAutomaticReviewLedgerBound(store)
}

func openAutomaticReviewLedgerStore(rootPath string) (*automaticReviewLedgerStore, error) {
	abs, err := filepath.Abs(rootPath)
	if err != nil {
		return nil, err
	}
	if err := validateNoSymlinkPath(abs); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		_ = root.Close()
		return nil, errors.New("automatic review output store is unsafe")
	}
	if err := validateAuthorityDirectory(abs, "automatic review output store"); err != nil {
		_ = root.Close()
		return nil, err
	}
	store := &automaticReviewLedgerStore{path: abs, root: root, info: info}
	if err := store.verify(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return store, nil
}

func withAutomaticReviewLedgerLock(rootPath string, operation func(*automaticReviewLedgerStore) error) error {
	if err := validateDirectory(rootPath, "automatic review output store", false); err != nil {
		return err
	}
	abs, err := filepath.Abs(rootPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return err
	}
	if err := validateNoSymlinkPath(abs); err != nil {
		return err
	}
	if err := validateAuthorityDirectory(abs, "automatic review output store"); err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rootInfo, err := root.Stat(".")
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o022 != 0 {
		if err == nil {
			return errors.New("automatic review output store is group- or world-writable")
		}
		return err
	}
	lock, err := root.OpenFile(automaticReviewLedgerLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	lockInfo, lockErr := lock.Stat()
	boundInfo, boundErr := root.Lstat(automaticReviewLedgerLock)
	if lockErr != nil || boundErr != nil || !lockInfo.Mode().IsRegular() || !boundInfo.Mode().IsRegular() ||
		lockInfo.Mode().Perm() != 0o600 || boundInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(lockInfo, boundInfo) {
		return errors.New("automatic review ledger lock is unsafe")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	store := &automaticReviewLedgerStore{path: abs, root: root, info: rootInfo, lock: lock, lockInfo: lockInfo}
	if err := store.verify(); err != nil {
		return err
	}
	if err := operation(store); err != nil {
		return err
	}
	return store.verify()
}

func writeAtomicAutomaticReviewHead(store *automaticReviewLedgerStore, data []byte) error {
	if err := store.verify(); err != nil {
		return err
	}
	if info, err := store.root.Lstat(automaticReviewLedgerHead); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("automatic review ledger head is unsafe")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	temporary := ".task-evidence-automatic-review-head-" + hex.EncodeToString(random) + ".tmp"
	file, err := store.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = store.root.Remove(temporary)
		}
	}()
	if written, err := file.Write(data); err != nil || written != len(data) {
		return errors.New("automatic review ledger head staging write failed")
	}
	if err := file.Chmod(0o444); err != nil || file.Sync() != nil || file.Close() != nil {
		return errors.New("automatic review ledger head staging sync failed")
	}
	if err := store.verify(); err != nil {
		return err
	}
	if err := store.root.Rename(temporary, automaticReviewLedgerHead); err != nil {
		return err
	}
	cleanup = false
	if err := syncRootDirectory(store.root, "."); err != nil {
		return err
	}
	committed, _, err := readRootImmutableObject(store.root, automaticReviewLedgerHead, maxAutomaticReviewDecisionBytes)
	if err != nil || !bytes.Equal(committed, data) {
		return errors.New("automatic review ledger head verification failed")
	}
	return store.verify()
}

func claimAutomaticReviewReceipt(store *automaticReviewLedgerStore, receiptDocumentHash, decisionPath string) error {
	if !validDigest(receiptDocumentHash) {
		return errors.New("automatic review claim digest is invalid")
	}
	hexDigest := strings.TrimPrefix(receiptDocumentHash, "sha256:")
	directory := filepath.Join("task-evidence-automatic-review-claims", "sha256", hexDigest[:2])
	if err := store.verify(); err != nil {
		return err
	}
	if err := ensureRootDirectories(store.root, directory); err != nil {
		return err
	}
	decisionRelative, err := filepath.Rel(store.path, decisionPath)
	if err != nil || strings.HasPrefix(decisionRelative, "..") {
		return errors.New("automatic review intent escaped output store")
	}
	claimRelative := filepath.Join(directory, hexDigest+".json")
	if err := store.root.Link(decisionRelative, claimRelative); err != nil {
		return err
	}
	if err := syncRootDirectoryChain(store.root, directory); err != nil {
		return err
	}
	return store.verify()
}

func readAutomaticReviewClaimBound(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead,
	receiptDocumentHash string) (*AutomaticReviewDecision, error) {
	if !validDigest(receiptDocumentHash) {
		return nil, errors.New("automatic review claim digest is invalid")
	}
	hexDigest := strings.TrimPrefix(receiptDocumentHash, "sha256:")
	relative := filepath.Join("task-evidence-automatic-review-claims", "sha256", hexDigest[:2], hexDigest+".json")
	if _, err := store.root.Lstat(relative); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	data, err := store.readImmutable(relative, "automatic review receipt claim", maxAutomaticReviewDecisionBytes)
	if err != nil {
		return nil, err
	}
	var decision AutomaticReviewDecision
	if err := decodeStrictCanonical(data, &decision); err != nil || validateAutomaticReviewDecision(decision) != nil ||
		decision.State != "intent" || decision.Inputs.ReceiptDocumentSHA256 != receiptDocumentHash {
		return nil, errors.New("automatic review receipt claim is invalid")
	}
	documentHash := digestBytes(data)
	canonicalRelative, err := immutableObjectRelative("task-evidence-automatic-review-decisions", documentHash, ".json")
	if err != nil {
		return nil, errors.New("automatic review receipt claim has no canonical decision object")
	}
	claimInfo, claimErr := store.root.Lstat(relative)
	canonicalInfo, canonicalErr := store.root.Lstat(filepath.FromSlash(canonicalRelative))
	ancestor, ancestorHash, _, found, ancestryErr := findAutomaticReviewDecisionByID(store, head, decision.DecisionID)
	if claimErr != nil || canonicalErr != nil || !os.SameFile(claimInfo, canonicalInfo) || ancestryErr != nil ||
		!found || ancestorHash != documentHash || !reflect.DeepEqual(ancestor, decision) {
		return nil, errors.New("automatic review receipt claim is outside the verified ledger ancestry")
	}
	return &decision, nil
}

func readAutomaticReviewClaim(rootPath, receiptDocumentHash string) (*AutomaticReviewDecision, error) {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.root.Close() }()
	head, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil {
		return nil, err
	}
	return readAutomaticReviewClaimBound(store, head, receiptDocumentHash)
}

func retainedAutomaticPolicyValid(policyBytes, signature, trust []byte, expected AutomaticReviewPolicy) error {
	var policy AutomaticReviewPolicy
	if err := decodeStrictCanonical(policyBytes, &policy); err != nil || validateAutomaticReviewPolicy(policyBytes, policy) != nil || !reflect.DeepEqual(policy, expected) {
		return errors.New("retained automatic review policy is invalid")
	}
	if _, err := exactPrincipalTrustPolicy(trust, policy.PolicyReviewerPrincipal,
		policy.PolicyReviewerKeySHA256); err != nil {
		return errors.New("retained automatic review policy trust is invalid")
	}
	return verifyExactKeySSHSIG(policyBytes, signature, trust, policy.PolicyReviewerPrincipal,
		automaticReviewPolicySignatureNamespace, policy.PolicyReviewerKeySHA256)
}
