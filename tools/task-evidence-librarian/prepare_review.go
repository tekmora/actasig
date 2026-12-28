package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
)

// PrepareReview deterministically creates the exact unsigned overlay and
// accepted-review receipt that an external reviewer may inspect and sign. It
// grants no authority and never creates or uses a signing key.
func PrepareReview(config PrepareReviewConfig) (PrepareReviewResult, error) {
	if err := validatePrepareReviewConfig(config); err != nil {
		return PrepareReviewResult{}, err
	}
	requestBytes, err := readStableFile(config.RequestPath, "task evidence request", maxRequestBytes)
	if err != nil {
		return PrepareReviewResult{}, err
	}
	var request TaskEvidenceRequest
	if err := decodeStrictCanonical(requestBytes, &request); err != nil {
		return PrepareReviewResult{}, fmt.Errorf("task evidence request: %w", err)
	}
	if err := validateRequest(&request); err != nil {
		return PrepareReviewResult{}, fmt.Errorf("task evidence request: %w", err)
	}

	candidateBytes, err := hashPinnedFile(config.CandidateManifestPath, "candidate task evidence manifest", config.CandidateManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return PrepareReviewResult{}, err
	}
	var candidate TaskEvidenceManifest
	if err := decodeStrictCanonical(candidateBytes, &candidate); err != nil {
		return PrepareReviewResult{}, fmt.Errorf("candidate task evidence manifest: %w", err)
	}
	if err := validateTaskEvidenceManifest(candidate); err != nil {
		return PrepareReviewResult{}, fmt.Errorf("candidate task evidence manifest: %w", err)
	}
	if err := validateCandidateAgainstRequest(request, candidate); err != nil {
		return PrepareReviewResult{}, err
	}

	overlay := buildReviewOverlay(request, candidate)
	overlayBytes, err := marshalDocument(overlay)
	if err != nil {
		return PrepareReviewResult{}, err
	}
	var automaticPolicy *AutomaticReviewPolicy
	var automaticPolicyBytes []byte
	if config.Reviewer == automaticReviewPrincipal {
		automaticPolicyBytes, err = readPinnedImmutableInput(config.AutomaticReviewPolicyPath,
			"automatic review policy", config.AutomaticReviewPolicyDocumentSHA256, maxAutomaticReviewPolicyBytes)
		if err != nil {
			return PrepareReviewResult{}, err
		}
		var policy AutomaticReviewPolicy
		if err := decodeStrictCanonical(automaticPolicyBytes, &policy); err != nil ||
			validateAutomaticReviewPolicy(automaticPolicyBytes, policy) != nil {
			return PrepareReviewResult{}, errors.New("automatic review policy is not canonical and valid")
		}
		automaticPolicy = &policy
	}
	receipt := buildReviewReceipt(config, request, candidate, overlay, overlayBytes, automaticPolicy, automaticPolicyBytes)
	if err := validateReviewOverlay(overlay, request, candidate); err != nil {
		return PrepareReviewResult{}, err
	}
	if err := validateReviewReceipt(receipt, overlay, overlayBytes, request, candidate); err != nil {
		return PrepareReviewResult{}, err
	}
	if automaticPolicy != nil {
		if err := validateAutomaticReceiptAgainstPolicy(receipt, *automaticPolicy); err != nil {
			return PrepareReviewResult{}, err
		}
		if err := validateAutomaticReviewPolicyBinding(*automaticPolicy, requestBytes, request,
			candidateBytes, candidate, overlayBytes, overlay, reviewIntentSHA256(receipt.ReviewReceiptCore)); err != nil {
			return PrepareReviewResult{}, err
		}
	}
	receiptBytes, err := marshalDocument(receipt)
	if err != nil {
		return PrepareReviewResult{}, err
	}

	overlayDocumentHash := digestBytes(overlayBytes)
	receiptDocumentHash := digestBytes(receiptBytes)
	overlayPath, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-review-draft-overlays", overlayDocumentHash, overlayBytes, maxReviewOverlayBytes, ".json")
	if err != nil {
		return PrepareReviewResult{}, err
	}
	receiptPath, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-review-draft-receipts", receiptDocumentHash, receiptBytes, maxReviewReceiptBytes, ".json")
	if err != nil {
		return PrepareReviewResult{}, err
	}

	recheckRequest, err := readStableFile(config.RequestPath, "task evidence request", maxRequestBytes)
	if err != nil || !bytes.Equal(requestBytes, recheckRequest) {
		return PrepareReviewResult{}, errors.New("task evidence request changed during review preparation")
	}
	recheckCandidate, err := hashPinnedFile(config.CandidateManifestPath, "candidate task evidence manifest", config.CandidateManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil || !bytes.Equal(candidateBytes, recheckCandidate) {
		return PrepareReviewResult{}, errors.New("candidate task evidence manifest changed during review preparation")
	}
	if automaticPolicy != nil {
		recheckPolicy, readErr := readPinnedImmutableInput(config.AutomaticReviewPolicyPath,
			"automatic review policy", config.AutomaticReviewPolicyDocumentSHA256, maxAutomaticReviewPolicyBytes)
		if readErr != nil || !bytes.Equal(automaticPolicyBytes, recheckPolicy) {
			return PrepareReviewResult{}, errors.New("automatic review policy changed during review preparation")
		}
	}
	return PrepareReviewResult{
		Overlay: overlay, OverlayDocumentSHA256: overlayDocumentHash, OverlayPath: overlayPath,
		Receipt: receipt, ReceiptDocumentSHA256: receiptDocumentHash, ReceiptPath: receiptPath,
	}, nil
}

func validatePrepareReviewConfig(config PrepareReviewConfig) error {
	for label, value := range map[string]string{
		"request": config.RequestPath, "candidate manifest": config.CandidateManifestPath,
		"output store": config.OutputStoreRoot,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if filepath.Clean(config.RequestPath) == filepath.Clean(config.CandidateManifestPath) {
		return errors.New("request and candidate manifest paths must be distinct")
	}
	if !validDigest(config.CandidateManifestDocumentSHA256) {
		return errors.New("candidate manifest whole-document SHA-256 pin is invalid")
	}
	if !reviewPrincipalPattern.MatchString(config.Reviewer) {
		return errors.New("reviewer is invalid")
	}
	if config.Reviewer == automaticReviewPrincipal {
		if !filepath.IsAbs(config.AutomaticReviewPolicyPath) || !validDigest(config.AutomaticReviewPolicyDocumentSHA256) {
			return errors.New("automatic reviewer requires an exact policy path and whole-document SHA-256 pin")
		}
		if isWithin(config.OutputStoreRoot, config.AutomaticReviewPolicyPath) {
			return errors.New("automatic review policy must remain outside the review draft store")
		}
	} else if config.AutomaticReviewPolicyPath != "" || config.AutomaticReviewPolicyDocumentSHA256 != "" {
		return errors.New("manual review preparation cannot attach an automatic review policy")
	}
	if _, err := parseCanonicalUTC(config.ReviewedAt); err != nil {
		return fmt.Errorf("reviewed_at: %w", err)
	}
	if _, err := parseCanonicalUTC(config.ExpiresAt); err != nil {
		return fmt.Errorf("expires_at: %w", err)
	}
	if config.RevokedAt != "" {
		if _, err := parseCanonicalUTC(config.RevokedAt); err != nil {
			return fmt.Errorf("revoked_at: %w", err)
		}
	}
	return validateDirectory(config.OutputStoreRoot, "output store", false)
}

func validateCandidateAgainstRequest(request TaskEvidenceRequest, candidate TaskEvidenceManifest) error {
	if candidate.State != "partial" || candidate.AuthorityState != "candidate_partial" ||
		candidate.ReviewState != "review_required" || candidate.SignatureState != "unsigned" ||
		candidate.ReviewAdmission != nil || len(candidate.OverlayIDs) != 0 {
		return errors.New("review preparation requires an unsigned candidate manifest")
	}
	if !candidate.RequiredCoverageComplete {
		return errors.New("review preparation cannot override incomplete required evidence coverage")
	}
	if candidate.RequestID != request.RequestID || candidate.RequestPayloadSHA256 != request.RequestPayloadSHA256 ||
		candidate.CompiledAt != request.RequestedAsOf || candidate.RegistryGeneration != request.RegistryGeneration ||
		candidate.EvidenceGeneration != request.EvidenceGeneration || candidate.ProjectStateVersion != request.ProjectStateVersion ||
		candidate.TemporalCapsuleID != request.TemporalCapsuleID || candidate.OutputProfile != request.OutputProfile ||
		!reflect.DeepEqual(candidate.PolicyVersions, request.PolicyVersions) {
		return errors.New("candidate manifest does not bind the exact task evidence request")
	}
	if len(candidate.SelectorCoverage) != len(request.Selectors) {
		return errors.New("candidate manifest selector coverage differs from the request")
	}
	for index, selector := range request.Selectors {
		coverage := candidate.SelectorCoverage[index]
		if coverage.SelectorID != selector.SelectorID || coverage.Required != selector.Required ||
			coverage.Purpose != selector.Purpose || coverage.QuerySHA256 != digestBytes([]byte(selector.Query)) {
			return fmt.Errorf("candidate manifest selector %s does not bind the exact request selector", selector.SelectorID)
		}
	}
	return nil
}

func buildReviewOverlay(request TaskEvidenceRequest, candidate TaskEvidenceManifest) ReviewOverlay {
	bindings := make([]SelectorReviewBinding, 0, len(candidate.SelectorCoverage))
	for _, coverage := range candidate.SelectorCoverage {
		bindings = append(bindings, SelectorReviewBinding{
			SelectorID: coverage.SelectorID, CoverageState: coverage.CoverageState,
			EvidenceIDs: append([]string{}, coverage.EvidenceIDs...), SourceLinkIDs: append([]string{}, coverage.SourceLinkIDs...),
			GapIDs: append([]string{}, coverage.GapIDs...),
		})
	}
	overlay := ReviewOverlay{ReviewOverlayCore: ReviewOverlayCore{
		SchemaVersion: schemaVersion, OverlayKind: "task_evidence_review_overlay",
		RequestID: request.RequestID, RequestPayloadSHA256: request.RequestPayloadSHA256,
		CandidateManifestID: candidate.ManifestID, CandidateManifestHash: candidate.ManifestHash,
		CompilerVersion: compilerVersion, RegistryGeneration: request.RegistryGeneration,
		EvidenceGeneration: request.EvidenceGeneration, RetrievalExecutableSHA256: candidate.RetrievalExecutableSHA256,
		RetrievalCandidateSHA256: candidate.RetrievalCandidateSHA256, AdmissionPolicySHA256: candidate.AdmissionPolicySHA256,
		SelectorBindings: bindings,
	}}
	core, _ := json.Marshal(overlay.ReviewOverlayCore)
	overlay.OverlayPayloadSHA256 = digestBytes(core)
	overlay.OverlayID = "task-evidence-overlay:" + strings.TrimPrefix(overlay.OverlayPayloadSHA256, "sha256:")
	return overlay
}

func buildReviewReceipt(config PrepareReviewConfig, request TaskEvidenceRequest, candidate TaskEvidenceManifest,
	overlay ReviewOverlay, overlayBytes []byte, automaticPolicy *AutomaticReviewPolicy, automaticPolicyBytes []byte) ReviewReceipt {
	receipt := ReviewReceipt{ReviewReceiptCore: ReviewReceiptCore{
		SchemaVersion: schemaVersion, ReceiptKind: "task_evidence_overlay_review",
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), CandidateManifestID: candidate.ManifestID,
		CandidateManifestHash: candidate.ManifestHash, RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, Reviewer: config.Reviewer, Decision: "accepted",
		ReviewedAt: config.ReviewedAt, ExpiresAt: config.ExpiresAt, RevokedAt: config.RevokedAt,
		SignatureNamespace: reviewSignatureNamespace,
	}}
	if automaticPolicy != nil {
		receipt.AdmissionMethod = automaticReviewAdmissionMethod
		receipt.ReviewPolicyID = automaticPolicy.PolicyID
		receipt.ReviewPolicySHA256 = digestBytes(automaticPolicyBytes)
	}
	core, _ := json.Marshal(receipt.ReviewReceiptCore)
	receipt.ReceiptPayloadSHA256 = digestBytes(core)
	receipt.ReceiptID = "task-evidence-review:" + strings.TrimPrefix(receipt.ReceiptPayloadSHA256, "sha256:")
	return receipt
}
