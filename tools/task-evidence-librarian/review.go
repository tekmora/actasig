package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

var reviewPrincipalPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{2,127}$`)

type validatedReviewBundle struct {
	overlay                       ReviewOverlay
	receipt                       ReviewReceipt
	overlayBytes                  []byte
	receiptBytes                  []byte
	signatureBytes                []byte
	policyBytes                   []byte
	policyInfo                    os.FileInfo
	automaticPolicy               AutomaticReviewPolicy
	automaticPolicyBytes          []byte
	automaticPolicySignatureBytes []byte
	automaticPolicyTrustBytes     []byte
	automaticPolicyTrustInfo      os.FileInfo
	automaticRequestBytes         []byte
	candidateBytes                []byte
	automaticAuthority            automaticReviewLedgerAuthority
	automaticIssuerAuthority      automaticReviewIssuerAuthority
}

func validateReviewConfig(config CompileConfig) (bool, error) {
	basePaths := map[string]string{
		"review overlay":   config.ReviewOverlayPath,
		"review receipt":   config.ReviewReceiptPath,
		"review signature": config.ReviewSignaturePath,
		"allowed signers":  config.AllowedSignersPath,
	}
	automaticPaths := map[string]string{
		"review policy":                 config.ReviewPolicyPath,
		"review policy signature":       config.ReviewPolicySignaturePath,
		"review policy allowed signers": config.ReviewPolicyAllowedSignersPath,
		"automatic review ledger store": config.AutomaticReviewLedgerStoreRoot,
		"automatic review decision":     config.AutomaticReviewDecisionPath,
	}
	configured := 0
	automaticConfigured := 0
	seen := map[string]string{}
	allPaths := make(map[string]string, len(basePaths)+len(automaticPaths))
	for label, value := range basePaths {
		allPaths[label] = value
	}
	for label, value := range automaticPaths {
		allPaths[label] = value
	}
	for label, candidate := range allPaths {
		if candidate == "" {
			continue
		}
		if _, ok := basePaths[label]; ok {
			configured++
		} else {
			automaticConfigured++
		}
		if !filepath.IsAbs(candidate) {
			return false, fmt.Errorf("%s path must be absolute", label)
		}
		clean := filepath.Clean(candidate)
		if previous, exists := seen[clean]; exists {
			return false, fmt.Errorf("%s and %s must be distinct", previous, label)
		}
		seen[clean] = label
		for _, store := range []string{config.OutputStoreRoot, config.RetrievalStoreRoot, config.EvidenceStoreRoot} {
			if isWithin(store, clean) {
				return false, fmt.Errorf("%s must remain outside compiler and retrieval stores", label)
			}
		}
	}
	if configured == 0 {
		if automaticConfigured != 0 || config.AutomaticReviewDecisionSHA256 != "" ||
			config.AutomaticReviewIssuerLedgerStoreRoot != "" ||
			config.AutomaticReviewIssuerDecisionPath != "" ||
			config.AutomaticReviewIssuerDecisionSHA256 != "" {
			return false, errors.New("automatic review policy evidence requires a complete review admission")
		}
		return false, nil
	}
	if configured != len(basePaths) {
		return false, errors.New("review admission requires overlay, receipt, signature and external allowed-signers together")
	}
	if automaticConfigured != 0 && automaticConfigured != len(automaticPaths) {
		return false, errors.New("automatic review admission requires policy, policy signature, policy trust, ledger store and accepted decision together")
	}
	if automaticConfigured != 0 {
		if !validDigest(config.AutomaticReviewDecisionSHA256) {
			return false, errors.New("automatic review accepted decision whole-document SHA-256 pin is required")
		}
		if err := validateDirectory(config.AutomaticReviewLedgerStoreRoot,
			"automatic review ledger store", true); err != nil {
			return false, err
		}
		if !isWithin(config.AutomaticReviewLedgerStoreRoot, config.AutomaticReviewDecisionPath) {
			return false, errors.New("automatic review accepted decision must be inside its external ledger store")
		}
		for _, store := range []string{config.OutputStoreRoot, config.RetrievalStoreRoot, config.EvidenceStoreRoot} {
			if pathsOverlap(store, config.AutomaticReviewLedgerStoreRoot) {
				return false, errors.New("automatic review ledger store must not overlap compiler or retrieval stores")
			}
		}
	} else if config.AutomaticReviewDecisionSHA256 != "" {
		return false, errors.New("manual review cannot attach an automatic review decision pin")
	}
	issuerPaths := map[string]string{
		"automatic review issuer ledger store": config.AutomaticReviewIssuerLedgerStoreRoot,
		"automatic review issuer decision":     config.AutomaticReviewIssuerDecisionPath,
	}
	issuerConfigured := 0
	for label, candidate := range issuerPaths {
		if candidate == "" {
			continue
		}
		issuerConfigured++
		if !filepath.IsAbs(candidate) {
			return false, fmt.Errorf("%s path must be absolute", label)
		}
		clean := filepath.Clean(candidate)
		if previous, exists := seen[clean]; exists {
			return false, fmt.Errorf("%s and %s must be distinct", previous, label)
		}
		seen[clean] = label
		for _, store := range []string{config.OutputStoreRoot, config.RetrievalStoreRoot, config.EvidenceStoreRoot} {
			if pathsOverlap(store, clean) {
				return false, fmt.Errorf("%s must not overlap compiler and retrieval stores", label)
			}
		}
	}
	if config.AutomaticReviewIssuerDecisionSHA256 != "" {
		issuerConfigured++
	}
	if issuerConfigured != 0 {
		if automaticConfigured == 0 || issuerConfigured != 3 ||
			!validDigest(config.AutomaticReviewIssuerDecisionSHA256) ||
			!isWithin(config.AutomaticReviewIssuerLedgerStoreRoot, config.AutomaticReviewIssuerDecisionPath) {
			return false, errors.New("automatic review issuer ancestry requires ledger root, canonical decision path and SHA-256 pin")
		}
		if err := validateDirectory(config.AutomaticReviewIssuerLedgerStoreRoot,
			"automatic review issuer ledger store", true); err != nil {
			return false, err
		}
		if pathsOverlap(config.AutomaticReviewLedgerStoreRoot, config.AutomaticReviewIssuerLedgerStoreRoot) {
			return false, errors.New("automatic review signer and issuer ledger stores must be distinct")
		}
	}
	return true, nil
}

func validateReviewBundle(config CompileConfig, request TaskEvidenceRequest, candidate TaskEvidenceManifest) (validatedReviewBundle, error) {
	var bundle validatedReviewBundle
	if !candidate.RequiredCoverageComplete {
		return bundle, errors.New("review admission cannot override incomplete required evidence coverage")
	}
	overlayBytes, err := readStableFile(config.ReviewOverlayPath, "review overlay", maxReviewOverlayBytes)
	if err != nil {
		return bundle, err
	}
	receiptBytes, err := readStableFile(config.ReviewReceiptPath, "review receipt", maxReviewReceiptBytes)
	if err != nil {
		return bundle, err
	}
	signatureBytes, err := readStableFile(config.ReviewSignaturePath, "review signature", maxReviewSignatureBytes)
	if err != nil {
		return bundle, err
	}
	policyBytes, policyInfo, err := readExternalAuthorityFile(config.AllowedSignersPath,
		"allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return bundle, err
	}
	bundle.policyInfo = policyInfo

	var overlay ReviewOverlay
	if err := decodeStrictCanonical(overlayBytes, &overlay); err != nil {
		return bundle, fmt.Errorf("review overlay: %w", err)
	}
	if err := validateReviewOverlay(overlay, request, candidate); err != nil {
		return bundle, err
	}
	var receipt ReviewReceipt
	if err := decodeStrictCanonical(receiptBytes, &receipt); err != nil {
		return bundle, fmt.Errorf("review receipt: %w", err)
	}
	if err := validateReviewReceipt(receipt, overlay, overlayBytes, request, candidate); err != nil {
		return bundle, err
	}
	bundle.overlay = overlay
	bundle.receipt = receipt
	bundle.overlayBytes = overlayBytes
	bundle.receiptBytes = receiptBytes
	bundle.signatureBytes = signatureBytes
	bundle.policyBytes = policyBytes
	if receipt.Reviewer == automaticReviewPrincipal {
		if config.ReviewPolicyPath == "" || config.ReviewPolicySignaturePath == "" ||
			config.ReviewPolicyAllowedSignersPath == "" || config.AutomaticReviewLedgerStoreRoot == "" ||
			config.AutomaticReviewDecisionPath == "" || config.AutomaticReviewDecisionSHA256 == "" {
			return bundle, errors.New("automatic review principal requires signed policy and accepted ledger-decision evidence")
		}
		bundle.automaticPolicyBytes, err = readStableFile(config.ReviewPolicyPath,
			"automatic review policy", maxAutomaticReviewPolicyBytes)
		if err != nil {
			return bundle, err
		}
		bundle.automaticPolicySignatureBytes, err = readStableFile(config.ReviewPolicySignaturePath,
			"automatic review policy signature", maxReviewSignatureBytes)
		if err != nil {
			return bundle, err
		}
		bundle.automaticPolicyTrustBytes, bundle.automaticPolicyTrustInfo, err = readExternalAuthorityFile(config.ReviewPolicyAllowedSignersPath,
			"automatic review policy allowed signers", maxAllowedSignersBytes)
		if err != nil {
			return bundle, err
		}
		if err := decodeStrictCanonical(bundle.automaticPolicyBytes, &bundle.automaticPolicy); err != nil ||
			validateAutomaticReviewPolicy(bundle.automaticPolicyBytes, bundle.automaticPolicy) != nil {
			return bundle, errors.New("automatic review policy is not canonical and valid")
		}
		if receipt.ReviewPolicySHA256 != digestBytes(bundle.automaticPolicyBytes) ||
			validateAutomaticReceiptAgainstPolicy(receipt, bundle.automaticPolicy) != nil {
			return bundle, errors.New("automatic review receipt policy binding is invalid")
		}
		requestBytes, _ := marshalDocument(request)
		bundle.automaticRequestBytes = requestBytes
		candidateBytes, _ := marshalDocument(candidate)
		bundle.candidateBytes = candidateBytes
		if err := validateAutomaticReviewPolicyBinding(bundle.automaticPolicy, requestBytes, request,
			candidateBytes, candidate, overlayBytes, overlay, reviewIntentSHA256(receipt.ReviewReceiptCore)); err != nil {
			return bundle, err
		}
		if _, keyErr := exactPrincipalTrustPolicy(bundle.automaticPolicyTrustBytes,
			bundle.automaticPolicy.PolicyReviewerPrincipal,
			bundle.automaticPolicy.PolicyReviewerKeySHA256); keyErr != nil ||
			verifyExactKeySSHSIG(bundle.automaticPolicyBytes, bundle.automaticPolicySignatureBytes,
				bundle.automaticPolicyTrustBytes, bundle.automaticPolicy.PolicyReviewerPrincipal,
				automaticReviewPolicySignatureNamespace,
				bundle.automaticPolicy.PolicyReviewerKeySHA256) != nil {
			return bundle, errors.New("automatic review policy signature or reviewer trust is invalid")
		}
		if _, keyErr := exactPrincipalTrustPolicy(policyBytes, receipt.Reviewer,
			bundle.automaticPolicy.SignerKeySHA256); keyErr != nil {
			return bundle, errors.New("automatic review signer trust differs from reviewed policy")
		}
		binding := automaticReviewAuthorityBindingForBundle(bundle)
		bundle.automaticAuthority, err = readAutomaticReviewLedgerAuthority(
			config.AutomaticReviewLedgerStoreRoot, config.AutomaticReviewDecisionPath,
			config.AutomaticReviewDecisionSHA256, binding)
		if err != nil {
			return bundle, fmt.Errorf("automatic review ledger authority: %w", err)
		}
		issuerConfigured := config.AutomaticReviewIssuerLedgerStoreRoot != "" ||
			config.AutomaticReviewIssuerDecisionPath != "" || config.AutomaticReviewIssuerDecisionSHA256 != ""
		if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			if config.AutomaticReviewIssuerLedgerStoreRoot == "" || config.AutomaticReviewIssuerDecisionPath == "" ||
				config.AutomaticReviewIssuerDecisionSHA256 == "" {
				return bundle, errors.New("automatically issued policy requires exact issuer ledger ancestry")
			}
			signerDecision := bundle.automaticAuthority.Accepted
			if signerDecision.IssuerDecisionID == "" ||
				signerDecision.Inputs.IssuerDecisionDocumentSHA256 != config.AutomaticReviewIssuerDecisionSHA256 {
				return bundle, errors.New("receipt-signer decision does not bind configured issuer decision")
			}
			bundle.automaticIssuerAuthority, err = readAutomaticReviewIssuerAuthority(
				config.AutomaticReviewIssuerLedgerStoreRoot, config.AutomaticReviewIssuerDecisionPath,
				config.AutomaticReviewIssuerDecisionSHA256, bundle.automaticPolicy, receipt,
				digestBytes(bundle.automaticPolicySignatureBytes), automaticReviewIssuerInputDigestsForBundle(bundle),
				signerDecision.Inputs.IssuerLedgerAnchorSHA256)
			if err != nil {
				return bundle, fmt.Errorf("automatic review issuer ledger authority is invalid: %w", err)
			}
			if bundle.automaticIssuerAuthority.Accepted.DecisionID != signerDecision.IssuerDecisionID ||
				bundle.automaticIssuerAuthority.Accepted.DecisionPayloadSHA256 != signerDecision.IssuerDecisionPayloadSHA256 ||
				bundle.automaticIssuerAuthority.Anchor.Sequence != signerDecision.IssuerLedgerHeadSequence ||
				bundle.automaticIssuerAuthority.Anchor.DecisionID != signerDecision.IssuerLedgerAnchorID ||
				bundle.automaticIssuerAuthority.Anchor.DecisionPayloadSHA256 != signerDecision.IssuerLedgerAnchorPayloadSHA256 ||
				bundle.automaticIssuerAuthority.AnchorDocumentSHA256 != signerDecision.Inputs.IssuerLedgerAnchorSHA256 ||
				signerDecision.Inputs.IssuerLedgerHeadDocumentSHA256 == "" {
				return bundle, errors.New("automatic review issuer ledger authority differs from receipt-signer ancestry")
			}
		} else if issuerConfigured {
			return bundle, errors.New("manually reviewed automatic policy cannot attach unattended issuer ancestry")
		}
	} else if config.ReviewPolicyPath != "" || config.ReviewPolicySignaturePath != "" ||
		config.ReviewPolicyAllowedSignersPath != "" || config.AutomaticReviewLedgerStoreRoot != "" ||
		config.AutomaticReviewDecisionPath != "" || config.AutomaticReviewDecisionSHA256 != "" {
		return bundle, errors.New("manual review cannot attach automatic review policy evidence")
	}
	if err := validateAllowedSignersPolicy(policyBytes, receipt.Reviewer); err != nil {
		return bundle, fmt.Errorf("allowed signers: %w", err)
	}
	if !bytes.HasPrefix(signatureBytes, []byte("-----BEGIN SSH SIGNATURE-----\n")) ||
		!bytes.HasSuffix(signatureBytes, []byte("-----END SSH SIGNATURE-----\n")) {
		return bundle, errors.New("review signature is not canonical armored SSHSIG")
	}
	if receipt.Reviewer == automaticReviewPrincipal {
		if err := verifyExactKeySSHSIG(receiptBytes, signatureBytes, policyBytes, receipt.Reviewer,
			reviewSignatureNamespace, bundle.automaticPolicy.SignerKeySHA256); err != nil {
			return bundle, fmt.Errorf("automatic review signature verification failed: %w", err)
		}
	} else if err := verifyReviewSSHSIG(receiptBytes, signatureBytes, policyBytes, receipt.Reviewer); err != nil {
		return bundle, fmt.Errorf("review signature verification failed: %w", err)
	}
	bundle.overlay = overlay
	bundle.receipt = receipt
	bundle.overlayBytes = overlayBytes
	bundle.receiptBytes = receiptBytes
	bundle.signatureBytes = signatureBytes
	bundle.policyBytes = policyBytes
	return bundle, nil
}

func validateReviewOverlay(overlay ReviewOverlay, request TaskEvidenceRequest, candidate TaskEvidenceManifest) error {
	if overlay.SchemaVersion != schemaVersion || overlay.OverlayKind != "task_evidence_review_overlay" {
		return errors.New("review overlay schema or kind is unsupported")
	}
	coreBytes, err := json.Marshal(overlay.ReviewOverlayCore)
	if err != nil {
		return err
	}
	payloadHash := digestBytes(coreBytes)
	if overlay.OverlayPayloadSHA256 != payloadHash || overlay.OverlayID != "task-evidence-overlay:"+strings.TrimPrefix(payloadHash, "sha256:") {
		return errors.New("review overlay immutable identity does not match its canonical payload")
	}
	if overlay.RequestID != request.RequestID || overlay.RequestPayloadSHA256 != request.RequestPayloadSHA256 ||
		overlay.CandidateManifestID != candidate.ManifestID || overlay.CandidateManifestHash != candidate.ManifestHash ||
		overlay.CompilerVersion != compilerVersion || overlay.RegistryGeneration != request.RegistryGeneration ||
		overlay.EvidenceGeneration != request.EvidenceGeneration ||
		overlay.RetrievalExecutableSHA256 != candidate.RetrievalExecutableSHA256 ||
		overlay.RetrievalCandidateSHA256 != candidate.RetrievalCandidateSHA256 ||
		overlay.AdmissionPolicySHA256 != candidate.AdmissionPolicySHA256 {
		return errors.New("review overlay does not bind the exact request, compiler, retrieval pins and candidate manifest")
	}
	if len(overlay.SelectorBindings) != len(candidate.SelectorCoverage) {
		return errors.New("review overlay does not bind every selector result")
	}
	for index, binding := range overlay.SelectorBindings {
		coverage := candidate.SelectorCoverage[index]
		if !validBoundedString(binding.SelectorID, maxIdentifierBytes, false) ||
			binding.SelectorID != coverage.SelectorID || binding.CoverageState != coverage.CoverageState ||
			!reflect.DeepEqual(binding.EvidenceIDs, coverage.EvidenceIDs) ||
			!reflect.DeepEqual(binding.SourceLinkIDs, coverage.SourceLinkIDs) ||
			!reflect.DeepEqual(binding.GapIDs, coverage.GapIDs) {
			return fmt.Errorf("review overlay selector binding %d does not exactly match candidate coverage", index)
		}
		if index > 0 && overlay.SelectorBindings[index-1].SelectorID >= binding.SelectorID {
			return errors.New("review overlay selector bindings must be sorted and unique")
		}
	}
	return nil
}

func validateReviewReceipt(receipt ReviewReceipt, overlay ReviewOverlay, overlayBytes []byte, request TaskEvidenceRequest, candidate TaskEvidenceManifest) error {
	if receipt.SchemaVersion != schemaVersion || receipt.ReceiptKind != "task_evidence_overlay_review" {
		return errors.New("review receipt schema or kind is unsupported")
	}
	coreBytes, err := json.Marshal(receipt.ReviewReceiptCore)
	if err != nil {
		return err
	}
	payloadHash := digestBytes(coreBytes)
	if receipt.ReceiptPayloadSHA256 != payloadHash || receipt.ReceiptID != "task-evidence-review:"+strings.TrimPrefix(payloadHash, "sha256:") {
		return errors.New("review receipt immutable identity does not match its canonical payload")
	}
	if receipt.OverlayID != overlay.OverlayID || receipt.OverlayPayloadSHA256 != overlay.OverlayPayloadSHA256 ||
		receipt.OverlayDocumentSHA256 != digestBytes(overlayBytes) ||
		receipt.CandidateManifestID != candidate.ManifestID || receipt.CandidateManifestHash != candidate.ManifestHash ||
		receipt.RequestID != request.RequestID || receipt.RequestPayloadSHA256 != request.RequestPayloadSHA256 {
		return errors.New("review receipt does not bind the exact overlay, request and candidate manifest")
	}
	if !reviewPrincipalPattern.MatchString(receipt.Reviewer) {
		return errors.New("review receipt reviewer is invalid")
	}
	if receipt.Decision != "accepted" {
		return errors.New("review receipt decision is not accepted")
	}
	if receipt.SignatureNamespace != reviewSignatureNamespace {
		return errors.New("review receipt signature namespace is unsupported")
	}
	if receipt.Reviewer == automaticReviewPrincipal {
		if receipt.AdmissionMethod != automaticReviewAdmissionMethod ||
			!validPrefixedHexDigest(receipt.ReviewPolicyID, "task-evidence-automatic-review-policy:") ||
			!validDigest(receipt.ReviewPolicySHA256) {
			return errors.New("automatic review receipt lacks policy-bound admission evidence")
		}
	} else if receipt.AdmissionMethod != "" || receipt.ReviewPolicyID != "" || receipt.ReviewPolicySHA256 != "" {
		return errors.New("manual review receipt cannot claim automatic policy authority")
	}
	asOf, _ := parseCanonicalUTC(request.RequestedAsOf)
	reviewedAt, err := parseCanonicalUTC(receipt.ReviewedAt)
	if err != nil {
		return fmt.Errorf("reviewed_at: %w", err)
	}
	expiresAt, err := parseCanonicalUTC(receipt.ExpiresAt)
	if err != nil {
		return fmt.Errorf("expires_at: %w", err)
	}
	if reviewedAt.Before(asOf) {
		return errors.New("review receipt predates the requested evidence selection time")
	}
	if !expiresAt.After(reviewedAt) {
		return errors.New("review receipt expiry is not later than review time")
	}
	if receipt.RevokedAt != "" {
		revokedAt, parseErr := parseCanonicalUTC(receipt.RevokedAt)
		if parseErr != nil {
			return fmt.Errorf("revoked_at: %w", parseErr)
		}
		if !revokedAt.After(reviewedAt) {
			return errors.New("review revocation time is not later than review time")
		}
	}
	return nil
}

func validateAllowedSignersPolicy(policy []byte, reviewer string) error {
	found, err := validateAllowedSignersPolicyDocument(policy, reviewer)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("reviewer is absent from the external trust policy")
	}
	return nil
}

func validateAllowedSignersPolicyDocument(policy []byte, expectedPrincipal string) (bool, error) {
	scanner := bufio.NewScanner(bytes.NewReader(policy))
	activeLines := 0
	found := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		activeLines++
		if activeLines > maxAllowedSignerEntries {
			return false, errors.New("policy exceeds the signer entry limit")
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "ssh-ed25519" {
			return false, errors.New("only simple Ed25519 allowed-signers entries are accepted")
		}
		if err := validateEd25519SSHBlob(fields[2]); err != nil {
			return false, err
		}
		principals := strings.Split(fields[0], ",")
		if len(principals) > maxPrincipalsPerSignerLine {
			return false, errors.New("allowed-signers entry exceeds the principal limit")
		}
		for _, principal := range principals {
			if !reviewPrincipalPattern.MatchString(principal) || strings.ContainsAny(principal, "*?!") {
				return false, errors.New("empty, wildcard or invalid reviewer principals are forbidden")
			}
			if expectedPrincipal != "" && principal == expectedPrincipal {
				found = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	if activeLines == 0 {
		return false, errors.New("external trust policy has no active signer entries")
	}
	return found, nil
}

func validateEd25519SSHBlob(encoded string) error {
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	readString := func(data []byte) ([]byte, []byte, error) {
		if len(data) < 4 {
			return nil, nil, errors.New("short SSH key blob")
		}
		length := int(binary.BigEndian.Uint32(data[:4]))
		if length < 0 || len(data) < 4+length {
			return nil, nil, errors.New("invalid SSH key blob length")
		}
		return data[4 : 4+length], data[4+length:], nil
	}
	kind, rest, err := readString(blob)
	if err != nil || string(kind) != "ssh-ed25519" {
		return errors.New("SSH key is not Ed25519")
	}
	key, rest, err := readString(rest)
	if err != nil || len(key) != 32 || len(rest) != 0 {
		return errors.New("invalid Ed25519 SSH key")
	}
	return nil
}

func verifyReviewSSHSIG(receipt, signature, allowedSigners []byte, reviewer string) error {
	return verifySSHSIG(receipt, signature, allowedSigners, reviewer, reviewSignatureNamespace)
}

func verifySSHSIG(payload, signature, allowedSigners []byte, principal, namespace string) error {
	const sshKeygenPath = "/usr/bin/ssh-keygen"
	if err := validateNoSymlinkPath(sshKeygenPath); err != nil {
		return err
	}
	info, err := os.Lstat(sshKeygenPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 || info.Mode()&0o022 != 0 {
		return errors.New("fixed ssh-keygen verifier is unavailable or unsafe")
	}
	directory, err := os.MkdirTemp("", "tel-review-verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	policyPath := filepath.Join(directory, "allowed_signers")
	signaturePath := filepath.Join(directory, "receipt.sshsig")
	if err := os.WriteFile(policyPath, allowedSigners, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(signaturePath, signature, 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// #nosec G204 -- fixed binary path /usr/bin/ssh-keygen, arguments are internal paths and validated identifiers; no shell runs.
	command := exec.CommandContext(ctx, sshKeygenPath, "-Y", "verify", "-f", policyPath, "-I", principal,
		"-n", namespace, "-s", signaturePath)
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "TZ=UTC"}
	command.Stdin = bytes.NewReader(payload)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func commitReviewBundle(config CompileConfig, bundle validatedReviewBundle, candidate TaskEvidenceManifest) (ReviewAdmission, error) {
	type artifact struct {
		role       string
		collection string
		extension  string
		data       []byte
		maximum    int64
	}
	artifacts := []artifact{
		{"overlay", "task-evidence-overlays", ".json", bundle.overlayBytes, maxReviewOverlayBytes},
		{"receipt", "task-evidence-review-receipts", ".json", bundle.receiptBytes, maxReviewReceiptBytes},
		{"signature", "task-evidence-review-signatures", ".sshsig", bundle.signatureBytes, maxReviewSignatureBytes},
		{"signer_trust", "task-evidence-review-trust-policies", ".allowed_signers", bundle.policyBytes, maxAllowedSignersBytes},
	}
	if bundle.receipt.Reviewer == automaticReviewPrincipal {
		artifacts = append(artifacts,
			artifact{"review_policy", "task-evidence-automatic-review-policies", ".json", bundle.automaticPolicyBytes, maxAutomaticReviewPolicyBytes},
			artifact{"review_policy_signature", "task-evidence-automatic-review-policy-signatures", ".sshsig", bundle.automaticPolicySignatureBytes, maxReviewSignatureBytes},
			artifact{"review_policy_trust", "task-evidence-automatic-review-policy-trust", ".allowed_signers", bundle.automaticPolicyTrustBytes, maxAllowedSignersBytes},
			artifact{"review_request", "task-evidence-automatic-review-requests", ".json", bundle.automaticRequestBytes, maxRequestBytes},
			artifact{"automatic_decision", "task-evidence-automatic-review-accepted-decisions", ".json",
				bundle.automaticAuthority.AcceptedBytes, maxAutomaticReviewDecisionBytes},
			artifact{"automatic_intent", "task-evidence-automatic-review-intents", ".json",
				bundle.automaticAuthority.IntentBytes, maxAutomaticReviewDecisionBytes},
		)
		if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			artifacts = append(artifacts,
				artifact{"issuer_policy", "task-evidence-automatic-review-issuer-policies", ".json",
					bundle.automaticIssuerAuthority.StandingPolicyBytes, maxAutomaticReviewIssuerPolicyBytes},
				artifact{"receipt_intent", "task-evidence-automatic-review-receipt-intents", ".json",
					bundle.automaticIssuerAuthority.ReceiptIntentBytes, maxAutomaticReviewIntentBytes},
				artifact{"issuer_decision", "task-evidence-automatic-review-issuer-accepted-decisions", ".json",
					bundle.automaticIssuerAuthority.AcceptedBytes, maxAutomaticReviewIssuerDecisionBytes},
				artifact{"issuer_intent", "task-evidence-automatic-review-issuer-intents", ".json",
					bundle.automaticIssuerAuthority.IntentBytes, maxAutomaticReviewIssuerDecisionBytes},
			)
		}
	}
	paths := make(map[string]string, len(artifacts))
	for _, item := range artifacts {
		absolute, err := writeImmutableObject(config.OutputStoreRoot, item.collection, digestBytes(item.data), item.data, item.maximum, item.extension)
		if err != nil {
			return ReviewAdmission{}, err
		}
		relative, err := filepath.Rel(config.OutputStoreRoot, absolute)
		if err != nil || strings.HasPrefix(relative, "..") {
			return ReviewAdmission{}, errors.New("review artifact escaped output store")
		}
		paths[item.role] = filepath.ToSlash(relative)
	}
	currentPolicy, currentPolicyInfo, err := readExternalAuthorityFile(config.AllowedSignersPath,
		"allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(currentPolicy, bundle.policyBytes) || !os.SameFile(currentPolicyInfo, bundle.policyInfo) {
		return ReviewAdmission{}, errors.New("external review trust root changed before admission")
	}
	if err := validateExternalTrustRootFile(config.AllowedSignersPath,
		filepath.Join(config.OutputStoreRoot, filepath.FromSlash(paths["signer_trust"])), "review"); err != nil {
		return ReviewAdmission{}, err
	}
	if bundle.receipt.Reviewer == automaticReviewPrincipal {
		currentAutomaticTrust, currentAutomaticTrustInfo, err := readExternalAuthorityFile(
			config.ReviewPolicyAllowedSignersPath, "automatic review policy allowed signers", maxAllowedSignersBytes)
		if err != nil || !bytes.Equal(currentAutomaticTrust, bundle.automaticPolicyTrustBytes) ||
			!os.SameFile(currentAutomaticTrustInfo, bundle.automaticPolicyTrustInfo) {
			return ReviewAdmission{}, errors.New("external automatic policy trust root changed before admission")
		}
		if err := validateExternalTrustRootFile(config.ReviewPolicyAllowedSignersPath,
			filepath.Join(config.OutputStoreRoot, filepath.FromSlash(paths["review_policy_trust"])),
			"automatic review policy"); err != nil {
			return ReviewAdmission{}, err
		}
		currentAuthority, authorityErr := readAutomaticReviewLedgerAuthority(
			config.AutomaticReviewLedgerStoreRoot, config.AutomaticReviewDecisionPath,
			config.AutomaticReviewDecisionSHA256, automaticReviewAuthorityBindingForBundle(bundle))
		if authorityErr != nil || !sameAutomaticReviewLedgerAuthority(currentAuthority, bundle.automaticAuthority) {
			return ReviewAdmission{}, errors.New("automatic review ledger authority changed before admission")
		}
		bundle.automaticAuthority = currentAuthority
		if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			signerDecision := bundle.automaticAuthority.Accepted
			currentIssuer, issuerErr := readAutomaticReviewIssuerAuthority(
				config.AutomaticReviewIssuerLedgerStoreRoot, config.AutomaticReviewIssuerDecisionPath,
				config.AutomaticReviewIssuerDecisionSHA256, bundle.automaticPolicy, bundle.receipt,
				digestBytes(bundle.automaticPolicySignatureBytes), automaticReviewIssuerInputDigestsForBundle(bundle),
				signerDecision.Inputs.IssuerLedgerAnchorSHA256)
			if issuerErr != nil || !reflect.DeepEqual(currentIssuer, bundle.automaticIssuerAuthority) {
				return ReviewAdmission{}, errors.New("automatic review issuer ledger authority changed before admission")
			}
			bundle.automaticIssuerAuthority = currentIssuer
		}
		if err := validateAutomaticAuthorityFileSeparation(
			bundle.automaticAuthority.AcceptedExternalObjectPath,
			filepath.Join(config.OutputStoreRoot, filepath.FromSlash(paths["automatic_decision"])),
			"automatic review accepted decision"); err != nil {
			return ReviewAdmission{}, err
		}
		if err := validateAutomaticAuthorityFileSeparation(
			bundle.automaticAuthority.IntentExternalObjectPath,
			filepath.Join(config.OutputStoreRoot, filepath.FromSlash(paths["automatic_intent"])),
			"automatic review intent"); err != nil {
			return ReviewAdmission{}, err
		}
	}
	admission := ReviewAdmission{
		CandidateManifestID: candidate.ManifestID, CandidateManifestHash: candidate.ManifestHash,
		OverlayID: bundle.overlay.OverlayID, OverlayPayloadSHA256: bundle.overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(bundle.overlayBytes), OverlayObjectPath: paths["overlay"],
		ReceiptID: bundle.receipt.ReceiptID, ReceiptPayloadSHA256: bundle.receipt.ReceiptPayloadSHA256,
		ReceiptDocumentSHA256: digestBytes(bundle.receiptBytes), ReceiptObjectPath: paths["receipt"],
		Reviewer: bundle.receipt.Reviewer, Decision: bundle.receipt.Decision,
		ReviewedAt: bundle.receipt.ReviewedAt, ExpiresAt: bundle.receipt.ExpiresAt,
		RevokedAt:       bundle.receipt.RevokedAt,
		SignatureFormat: "sshsig-ed25519", SignatureNamespace: reviewSignatureNamespace,
		SignatureSHA256: digestBytes(bundle.signatureBytes), SignatureObjectPath: paths["signature"],
		TrustPolicySHA256: digestBytes(bundle.policyBytes), TrustPolicyObjectPath: paths["signer_trust"],
	}
	if bundle.receipt.Reviewer == automaticReviewPrincipal {
		admission.AdmissionMethod = automaticReviewAdmissionMethod
		admission.ReviewPolicyID = bundle.automaticPolicy.PolicyID
		admission.ReviewPolicyPayloadSHA256 = bundle.automaticPolicy.PolicyPayloadSHA256
		admission.ReviewPolicyDocumentSHA256 = digestBytes(bundle.automaticPolicyBytes)
		admission.ReviewPolicyObjectPath = paths["review_policy"]
		admission.ReviewPolicySignatureSHA256 = digestBytes(bundle.automaticPolicySignatureBytes)
		admission.ReviewPolicySignatureObjectPath = paths["review_policy_signature"]
		admission.ReviewPolicySignatureNamespace = automaticReviewPolicySignatureNamespace
		admission.ReviewPolicyTrustSHA256 = digestBytes(bundle.automaticPolicyTrustBytes)
		admission.ReviewPolicyTrustObjectPath = paths["review_policy_trust"]
		admission.ReviewRequestDocumentSHA256 = digestBytes(bundle.automaticRequestBytes)
		admission.ReviewRequestObjectPath = paths["review_request"]
		admission.AutomaticReviewDecisionID = bundle.automaticAuthority.Accepted.DecisionID
		admission.AutomaticReviewDecisionPayloadSHA256 = bundle.automaticAuthority.Accepted.DecisionPayloadSHA256
		admission.AutomaticReviewDecisionDocumentSHA256 = bundle.automaticAuthority.AcceptedDocumentSHA256
		admission.AutomaticReviewDecisionObjectPath = paths["automatic_decision"]
		admission.AutomaticReviewDecisionSequence = bundle.automaticAuthority.Accepted.Sequence
		admission.AutomaticReviewIntentID = bundle.automaticAuthority.Intent.DecisionID
		admission.AutomaticReviewIntentPayloadSHA256 = bundle.automaticAuthority.Intent.DecisionPayloadSHA256
		admission.AutomaticReviewIntentDocumentSHA256 = bundle.automaticAuthority.IntentDocumentSHA256
		admission.AutomaticReviewIntentObjectPath = paths["automatic_intent"]
		admission.AutomaticReviewIntentSequence = bundle.automaticAuthority.Intent.Sequence
		admission.AutomaticReviewClaimObjectPath = bundle.automaticAuthority.ClaimObjectPath
		admission.AutomaticReviewClaimDocumentSHA256 = bundle.automaticAuthority.IntentDocumentSHA256
		admission.AutomaticReviewClaimReceiptSHA256 = bundle.automaticAuthority.Accepted.Inputs.ReceiptDocumentSHA256
		admission.AutomaticReviewLedgerAnchorHeadID = bundle.automaticAuthority.Head.HeadID
		admission.AutomaticReviewLedgerAnchorPayloadSHA256 = bundle.automaticAuthority.Head.HeadPayloadSHA256
		admission.AutomaticReviewLedgerAnchorSequence = bundle.automaticAuthority.Head.Sequence
		admission.AutomaticReviewLedgerAnchorDecisionID = bundle.automaticAuthority.AnchorDecision.DecisionID
		admission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256 =
			bundle.automaticAuthority.AnchorDecision.DecisionPayloadSHA256
		admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256 =
			bundle.automaticAuthority.Head.DecisionDocumentSHA256
		if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			issuer := bundle.automaticIssuerAuthority
			signerDecision := bundle.automaticAuthority.Accepted
			admission.AutomaticReviewIssuerPolicyID = issuer.StandingPolicy.PolicyID
			admission.AutomaticReviewIssuerPolicyPayloadSHA256 = issuer.StandingPolicy.PolicyPayloadSHA256
			admission.AutomaticReviewIssuerPolicyDocumentSHA256 = digestBytes(issuer.StandingPolicyBytes)
			admission.AutomaticReviewIssuerPolicyObjectPath = paths["issuer_policy"]
			admission.AutomaticReviewReceiptIntentID = issuer.ReceiptIntent.IntentID
			admission.AutomaticReviewReceiptIntentPayloadSHA256 = issuer.ReceiptIntent.IntentPayloadSHA256
			admission.AutomaticReviewReceiptIntentDocumentSHA256 = digestBytes(issuer.ReceiptIntentBytes)
			admission.AutomaticReviewReceiptIntentObjectPath = paths["receipt_intent"]
			admission.AutomaticReviewIssuerDecisionID = issuer.Accepted.DecisionID
			admission.AutomaticReviewIssuerDecisionPayloadSHA256 = issuer.Accepted.DecisionPayloadSHA256
			admission.AutomaticReviewIssuerDecisionDocumentSHA256 = issuer.AcceptedDocumentSHA256
			admission.AutomaticReviewIssuerDecisionObjectPath = paths["issuer_decision"]
			admission.AutomaticReviewIssuerDecisionSequence = issuer.Accepted.Sequence
			admission.AutomaticReviewIssuerIntentID = issuer.Intent.DecisionID
			admission.AutomaticReviewIssuerIntentPayloadSHA256 = issuer.Intent.DecisionPayloadSHA256
			admission.AutomaticReviewIssuerIntentDocumentSHA256 = issuer.IntentDocumentSHA256
			admission.AutomaticReviewIssuerIntentObjectPath = paths["issuer_intent"]
			admission.AutomaticReviewIssuerIntentSequence = issuer.Intent.Sequence
			admission.AutomaticReviewIssuerLedgerAnchorHeadID = signerDecision.IssuerLedgerHeadID
			admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256 = signerDecision.IssuerLedgerHeadPayloadSHA256
			admission.AutomaticReviewIssuerLedgerAnchorSequence = signerDecision.IssuerLedgerHeadSequence
			admission.AutomaticReviewIssuerLedgerAnchorDecisionID = issuer.Anchor.DecisionID
			admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256 = issuer.Anchor.DecisionPayloadSHA256
			admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256 = issuer.AnchorDocumentSHA256
		}
	}
	return admission, nil
}

func revalidateReviewBundle(config CompileConfig, bundle validatedReviewBundle) error {
	checks := []struct {
		path    string
		label   string
		maximum int64
		exact   []byte
	}{
		{config.ReviewOverlayPath, "review overlay", maxReviewOverlayBytes, bundle.overlayBytes},
		{config.ReviewReceiptPath, "review receipt", maxReviewReceiptBytes, bundle.receiptBytes},
		{config.ReviewSignaturePath, "review signature", maxReviewSignatureBytes, bundle.signatureBytes},
	}
	if bundle.receipt.Reviewer == automaticReviewPrincipal {
		checks = append(checks,
			struct {
				path    string
				label   string
				maximum int64
				exact   []byte
			}{config.ReviewPolicyPath, "automatic review policy", maxAutomaticReviewPolicyBytes, bundle.automaticPolicyBytes},
			struct {
				path    string
				label   string
				maximum int64
				exact   []byte
			}{config.ReviewPolicySignaturePath, "automatic review policy signature", maxReviewSignatureBytes, bundle.automaticPolicySignatureBytes},
			struct {
				path    string
				label   string
				maximum int64
				exact   []byte
			}{config.RequestPath, "automatic review request", maxRequestBytes, bundle.automaticRequestBytes},
		)
	}
	for _, check := range checks {
		data, err := readStableFile(check.path, check.label, check.maximum)
		if err != nil || !bytes.Equal(data, check.exact) {
			return fmt.Errorf("%s changed during reviewed compilation", check.label)
		}
	}
	policy, policyInfo, err := readExternalAuthorityFile(config.AllowedSignersPath,
		"allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(policy, bundle.policyBytes) || !os.SameFile(policyInfo, bundle.policyInfo) {
		return errors.New("allowed signers changed or became unsafe during reviewed compilation")
	}
	if bundle.receipt.Reviewer == automaticReviewPrincipal {
		policy, policyInfo, err := readExternalAuthorityFile(config.ReviewPolicyAllowedSignersPath,
			"automatic review policy allowed signers", maxAllowedSignersBytes)
		if err != nil || !bytes.Equal(policy, bundle.automaticPolicyTrustBytes) ||
			!os.SameFile(policyInfo, bundle.automaticPolicyTrustInfo) {
			return errors.New("automatic review policy trust changed or became unsafe during reviewed compilation")
		}
		currentAuthority, authorityErr := readAutomaticReviewLedgerAuthority(
			config.AutomaticReviewLedgerStoreRoot, config.AutomaticReviewDecisionPath,
			config.AutomaticReviewDecisionSHA256, automaticReviewAuthorityBindingForBundle(bundle))
		if authorityErr != nil || !sameAutomaticReviewLedgerAuthority(currentAuthority, bundle.automaticAuthority) {
			return errors.New("automatic review ledger authority changed during reviewed compilation")
		}
		if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			signerDecision := bundle.automaticAuthority.Accepted
			currentIssuer, issuerErr := readAutomaticReviewIssuerAuthority(
				config.AutomaticReviewIssuerLedgerStoreRoot, config.AutomaticReviewIssuerDecisionPath,
				config.AutomaticReviewIssuerDecisionSHA256, bundle.automaticPolicy, bundle.receipt,
				digestBytes(bundle.automaticPolicySignatureBytes), automaticReviewIssuerInputDigestsForBundle(bundle),
				signerDecision.Inputs.IssuerLedgerAnchorSHA256)
			if issuerErr != nil || !reflect.DeepEqual(currentIssuer, bundle.automaticIssuerAuthority) {
				return errors.New("automatic review issuer ledger authority changed during reviewed compilation")
			}
		}
	}
	return nil
}

func automaticReviewIssuerInputDigestsForBundle(bundle validatedReviewBundle) AutomaticReviewIssuerInputDigests {
	receiptIntent, _ := automaticReviewReceiptIntentFromReceipt(bundle.receipt)
	receiptIntentBytes, _ := marshalDocument(receiptIntent)
	return AutomaticReviewIssuerInputDigests{
		RequestDocumentSHA256:        digestBytes(bundle.automaticRequestBytes),
		CandidateDocumentSHA256:      digestBytes(bundle.candidateBytes),
		OverlayDocumentSHA256:        digestBytes(bundle.overlayBytes),
		IntentDocumentSHA256:         digestBytes(receiptIntentBytes),
		StandingPolicyDocumentSHA256: bundle.automaticPolicy.IssuerPolicyDocumentSHA256,
		IssuerTrustSHA256:            digestBytes(bundle.automaticPolicyTrustBytes),
		ReceiptSignerTrustSHA256:     digestBytes(bundle.policyBytes),
	}
}

func automaticReviewAuthorityBindingForBundle(bundle validatedReviewBundle) automaticReviewAuthorityBinding {
	return automaticReviewAuthorityBinding{
		Receipt: bundle.receipt, Policy: bundle.automaticPolicy,
		SignatureSHA256: digestBytes(bundle.signatureBytes),
		SignerKeySHA256: bundle.automaticPolicy.SignerKeySHA256,
		Inputs: AutomaticReviewInputDigests{
			RequestDocumentSHA256:       digestBytes(bundle.automaticRequestBytes),
			CandidateDocumentSHA256:     digestBytes(bundle.candidateBytes),
			OverlayDocumentSHA256:       digestBytes(bundle.overlayBytes),
			ReceiptDocumentSHA256:       digestBytes(bundle.receiptBytes),
			ReviewPolicyDocumentSHA256:  digestBytes(bundle.automaticPolicyBytes),
			ReviewPolicySignatureSHA256: digestBytes(bundle.automaticPolicySignatureBytes),
			ReviewPolicyTrustSHA256:     digestBytes(bundle.automaticPolicyTrustBytes),
			SignerTrustSHA256:           digestBytes(bundle.policyBytes),
		},
	}
}

func revalidateAutomaticReviewAdmission(config CompileConfig, bundle validatedReviewBundle,
	admission ReviewAdmission) error {
	return withAutomaticReviewAdmissionAuthority(config, bundle, admission, nil)
}

func withAutomaticReviewAdmissionAuthority(config CompileConfig, bundle validatedReviewBundle,
	admission ReviewAdmission, operation func() error) error {
	return withAutomaticReviewLedgerReadLock(config.AutomaticReviewLedgerStoreRoot,
		func(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead) error {
			acceptedBytes, err := readReviewArtifact(config.OutputStoreRoot,
				admission.AutomaticReviewDecisionObjectPath,
				"task-evidence-automatic-review-accepted-decisions",
				admission.AutomaticReviewDecisionDocumentSHA256, ".json",
				maxAutomaticReviewDecisionBytes, "retained automatic review accepted decision")
			if err != nil || !bytes.Equal(acceptedBytes, bundle.automaticAuthority.AcceptedBytes) {
				return errors.New("retained automatic review accepted decision changed before admission")
			}
			intentBytes, err := readReviewArtifact(config.OutputStoreRoot,
				admission.AutomaticReviewIntentObjectPath,
				"task-evidence-automatic-review-intents",
				admission.AutomaticReviewIntentDocumentSHA256, ".json",
				maxAutomaticReviewDecisionBytes, "retained automatic review intent")
			if err != nil || !bytes.Equal(intentBytes, bundle.automaticAuthority.IntentBytes) {
				return errors.New("retained automatic review intent changed before admission")
			}
			current, err := verifyAutomaticReviewLedgerAuthorityBound(store, head,
				config.AutomaticReviewDecisionPath, config.AutomaticReviewDecisionSHA256,
				automaticReviewAuthorityBindingForBundle(bundle))
			if err != nil || !sameAutomaticReviewLedgerAuthority(current, bundle.automaticAuthority) {
				return errors.New("automatic review ledger authority changed before admitted manifest publication")
			}
			if err := verifyAutomaticReviewAdmissionAnchorBound(store, head, admission); err != nil {
				return err
			}
			if err := validateAutomaticAuthorityFileSeparation(
				current.AcceptedExternalObjectPath,
				filepath.Join(config.OutputStoreRoot, filepath.FromSlash(admission.AutomaticReviewDecisionObjectPath)),
				"automatic review accepted decision"); err != nil {
				return err
			}
			if err := validateAutomaticAuthorityFileSeparation(
				current.IntentExternalObjectPath,
				filepath.Join(config.OutputStoreRoot, filepath.FromSlash(admission.AutomaticReviewIntentObjectPath)),
				"automatic review intent"); err != nil {
				return err
			}
			if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
				if err := validateAutomaticReviewIssuerAdmissionAuthority(config, bundle, admission); err != nil {
					return err
				}
			}
			if operation != nil {
				if err := operation(); err != nil {
					return err
				}
				if bundle.automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
					return validateAutomaticReviewIssuerAdmissionAuthority(config, bundle, admission)
				}
			}
			return nil
		})
}

func validateAutomaticReviewIssuerAdmissionAuthority(config CompileConfig, bundle validatedReviewBundle,
	admission ReviewAdmission) error {
	signerDecision := bundle.automaticAuthority.Accepted
	current, err := readAutomaticReviewIssuerAuthority(
		config.AutomaticReviewIssuerLedgerStoreRoot, config.AutomaticReviewIssuerDecisionPath,
		config.AutomaticReviewIssuerDecisionSHA256, bundle.automaticPolicy, bundle.receipt,
		digestBytes(bundle.automaticPolicySignatureBytes), automaticReviewIssuerInputDigestsForBundle(bundle),
		signerDecision.Inputs.IssuerLedgerAnchorSHA256)
	if err != nil || !reflect.DeepEqual(current, bundle.automaticIssuerAuthority) {
		return errors.New("automatic review issuer ledger authority changed before admitted manifest publication")
	}
	for _, item := range []struct {
		external string
		retained string
		label    string
	}{
		{automaticReviewIssuerDecisionPathFromRoot(config.AutomaticReviewIssuerLedgerStoreRoot,
			admission.AutomaticReviewIssuerDecisionDocumentSHA256), admission.AutomaticReviewIssuerDecisionObjectPath,
			"automatic review issuer accepted decision"},
		{automaticReviewIssuerDecisionPathFromRoot(config.AutomaticReviewIssuerLedgerStoreRoot,
			admission.AutomaticReviewIssuerIntentDocumentSHA256), admission.AutomaticReviewIssuerIntentObjectPath,
			"automatic review issuer intent"},
	} {
		if err := validateAutomaticAuthorityFileSeparation(item.external,
			filepath.Join(config.OutputStoreRoot, filepath.FromSlash(item.retained)), item.label); err != nil {
			return err
		}
	}
	return nil
}

func automaticReviewIssuerDecisionPathFromRoot(root, digest string) string {
	relative, _ := immutableObjectRelative("task-evidence-automatic-review-issuer-decisions", digest, ".json")
	return filepath.Join(root, filepath.FromSlash(relative))
}
