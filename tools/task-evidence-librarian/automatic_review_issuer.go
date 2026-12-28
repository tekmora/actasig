package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

const automaticReviewIssuerLedgerHead = "task-evidence-automatic-review-issuer-head.json"

type automaticReviewIssuerInputs struct {
	requestBytes    []byte
	request         TaskEvidenceRequest
	candidateBytes  []byte
	candidate       TaskEvidenceManifest
	overlayBytes    []byte
	overlay         ReviewOverlay
	intentBytes     []byte
	intent          AutomaticReviewReceiptIntent
	standingBytes   []byte
	standing        AutomaticReviewIssuerPolicy
	standingInfo    fs.FileInfo
	issuerTrust     []byte
	issuerTrustInfo fs.FileInfo
	signerTrust     []byte
	signerTrustInfo fs.FileInfo
	privateKey      []byte
	privateKeyInfo  fs.FileInfo
	issuerKeySHA256 string
	digests         AutomaticReviewIssuerInputDigests
}

// MaterializeAutomaticReviewIssuerPolicy seals the one-time, versioned GitOps
// authority. It is deliberately separate from per-task issuance.
func MaterializeAutomaticReviewIssuerPolicy(config MaterializeAutomaticReviewIssuerPolicyConfig) (MaterializeAutomaticReviewIssuerPolicyResult, error) {
	var zero MaterializeAutomaticReviewIssuerPolicyResult
	if !filepath.IsAbs(config.PolicyCorePath) || !filepath.IsAbs(config.OutputStoreRoot) {
		return zero, errors.New("automatic review issuer policy core and output store paths must be absolute")
	}
	if isWithin(config.OutputStoreRoot, config.PolicyCorePath) {
		return zero, errors.New("automatic review issuer policy core must remain outside its output store")
	}
	coreBytes, err := readStableFile(config.PolicyCorePath, "automatic review issuer policy core", maxAutomaticReviewIssuerPolicyBytes)
	if err != nil {
		return zero, err
	}
	var core AutomaticReviewIssuerPolicyCore
	if err := decodeStrictCanonical(coreBytes, &core); err != nil {
		return zero, fmt.Errorf("automatic review issuer policy core: %w", err)
	}
	policy, err := newAutomaticReviewIssuerPolicy(core)
	if err != nil {
		return zero, err
	}
	policyBytes, err := marshalDocument(policy)
	if err != nil || validateAutomaticReviewIssuerPolicy(policyBytes, policy) != nil {
		return zero, errors.New("automatic review issuer policy is invalid")
	}
	documentHash := digestBytes(policyBytes)
	path, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-automatic-review-issuer-policies",
		documentHash, policyBytes, maxAutomaticReviewIssuerPolicyBytes, ".json")
	if err != nil {
		return zero, err
	}
	recheck, err := readStableFile(config.PolicyCorePath, "automatic review issuer policy core", maxAutomaticReviewIssuerPolicyBytes)
	if err != nil || !bytes.Equal(recheck, coreBytes) {
		return zero, errors.New("automatic review issuer policy core changed during materialization")
	}
	return MaterializeAutomaticReviewIssuerPolicyResult{Policy: policy, PolicyDocumentSHA256: documentHash, PolicyPath: path}, nil
}

func newAutomaticReviewIssuerPolicy(core AutomaticReviewIssuerPolicyCore) (AutomaticReviewIssuerPolicy, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return AutomaticReviewIssuerPolicy{}, err
	}
	hash := digestBytes(data)
	return AutomaticReviewIssuerPolicy{
		PolicyID:            "task-evidence-automatic-review-issuer-policy:" + strings.TrimPrefix(hash, "sha256:"),
		PolicyPayloadSHA256: hash, AutomaticReviewIssuerPolicyCore: core,
	}, nil
}

func validateAutomaticReviewIssuerPolicy(document []byte, policy AutomaticReviewIssuerPolicy) error {
	canonical, err := marshalDocument(policy)
	if err != nil || !bytes.Equal(canonical, document) {
		return errors.New("automatic review issuer policy is not strict canonical JSON")
	}
	core, _ := json.Marshal(policy.AutomaticReviewIssuerPolicyCore)
	payloadHash := digestBytes(core)
	if policy.PolicyPayloadSHA256 != payloadHash ||
		policy.PolicyID != "task-evidence-automatic-review-issuer-policy:"+strings.TrimPrefix(payloadHash, "sha256:") {
		return errors.New("automatic review issuer policy immutable identity is invalid")
	}
	if policy.SchemaVersion != schemaVersion || policy.PolicyKind != automaticReviewIssuerPolicyKind ||
		policy.State != "accepted" || policy.ValidationProfile != automaticReviewIssuerValidationProfile ||
		policy.IssuerPrincipal != automaticReviewPolicyIssuerPrincipal ||
		policy.ReceiptSignerPrincipal != automaticReviewPrincipal ||
		policy.PolicySignatureNamespace != automaticReviewPolicySignatureNamespace ||
		policy.ReceiptSignatureNamespace != reviewSignatureNamespace {
		return errors.New("automatic review issuer policy fixed contract is invalid")
	}
	if !validDigest(policy.IssuerKeySHA256) || !validDigest(policy.ReceiptSignerKeySHA256) ||
		policy.IssuerKeySHA256 == policy.ReceiptSignerKeySHA256 || policy.IssuerPrincipal == policy.ReceiptSignerPrincipal {
		return errors.New("automatic review issuer and receipt signer separation is invalid")
	}
	from, err := parseCanonicalUTC(policy.EffectiveFrom)
	if err != nil {
		return err
	}
	to, err := parseCanonicalUTC(policy.EffectiveTo)
	if err != nil || !to.After(from) {
		return errors.New("automatic review issuer policy effective interval is invalid")
	}
	if policy.RevokedAt != "" {
		revoked, parseErr := parseCanonicalUTC(policy.RevokedAt)
		if parseErr != nil || !revoked.After(from) {
			return errors.New("automatic review issuer policy revocation is invalid")
		}
	}
	if policy.MaximumReceiptValiditySeconds < 1 || policy.MaximumReceiptValiditySeconds > maxAutomaticReviewReceiptValidity ||
		policy.MaximumDecisionLagSeconds < 0 || policy.MaximumDecisionLagSeconds > maxAutomaticReviewDecisionLagSeconds ||
		policy.MaximumIntentAgeSeconds < 0 || policy.MaximumIntentAgeSeconds > maxAutomaticReviewIntentAgeSeconds ||
		policy.MaximumFutureSkewSeconds < 0 || policy.MaximumFutureSkewSeconds > maxAutomaticReviewFutureSkewSeconds {
		return errors.New("automatic review issuer policy temporal ceilings are invalid")
	}
	if !filepath.IsAbs(policy.CandidateManifestStoreRoot) || filepath.Clean(policy.CandidateManifestStoreRoot) != policy.CandidateManifestStoreRoot {
		return errors.New("automatic review issuer policy candidate manifest store root is invalid")
	}
	lists := []struct {
		label  string
		values []string
	}{
		{"allowed admission policies", policy.AllowedAdmissionPolicySHA256},
		{"allowed compiler versions", policy.AllowedCompilerVersions},
		{"allowed retrieval executables", policy.AllowedRetrievalExecutableSHA256},
		{"allowed retrieval candidates", policy.AllowedRetrievalCandidateSHA256},
		{"allowed registry generations", policy.AllowedRegistryGenerations},
		{"allowed evidence generations", policy.AllowedEvidenceGenerations},
		{"allowed principal scopes", policy.AllowedPrincipalScopes},
		{"allowed stages", policy.AllowedStages},
		{"allowed classifications", policy.AllowedClassifications},
		{"allowed rights uses", policy.AllowedRightsUses},
		{"allowed output profiles", policy.AllowedOutputProfiles},
	}
	for _, list := range lists {
		if len(list.values) == 0 || validateSortedUnique(list.label, list.values, 256) != nil {
			return fmt.Errorf("automatic review issuer policy %s are invalid", list.label)
		}
	}
	for _, digest := range policy.AllowedAdmissionPolicySHA256 {
		if !validDigest(digest) {
			return errors.New("automatic review issuer policy admission-policy allowlist contains an invalid digest")
		}
	}
	for _, digests := range [][]string{policy.AllowedRetrievalExecutableSHA256, policy.AllowedRetrievalCandidateSHA256} {
		for _, digest := range digests {
			if !validDigest(digest) {
				return errors.New("automatic review issuer policy retrieval allowlist contains an invalid digest")
			}
		}
	}
	return nil
}

func containsExact(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// PrepareAutomaticReviewIntent creates only policy-neutral, non-authoritative
// objects. It cannot attach policy authority or produce a signable receipt.
func PrepareAutomaticReviewIntent(config PrepareAutomaticReviewIntentConfig) (PrepareAutomaticReviewIntentResult, error) {
	var zero PrepareAutomaticReviewIntentResult
	if !filepath.IsAbs(config.RequestPath) || !filepath.IsAbs(config.CandidateManifestPath) ||
		!filepath.IsAbs(config.OutputStoreRoot) || !validDigest(config.RequestDocumentSHA256) ||
		!validDigest(config.CandidateManifestDocumentSHA256) {
		return zero, errors.New("automatic review intent requires absolute paths and an exact candidate SHA-256 pin")
	}
	if filepath.Clean(config.RequestPath) == filepath.Clean(config.CandidateManifestPath) ||
		isWithin(config.OutputStoreRoot, config.RequestPath) || isWithin(config.OutputStoreRoot, config.CandidateManifestPath) {
		return zero, errors.New("automatic review intent inputs must be distinct and outside its output store")
	}
	requestBytes, err := hashPinnedFile(config.RequestPath, "task evidence request", config.RequestDocumentSHA256, maxRequestBytes)
	if err != nil {
		return zero, err
	}
	var request TaskEvidenceRequest
	if err := decodeStrictCanonical(requestBytes, &request); err != nil || validateRequest(&request) != nil {
		return zero, errors.New("task evidence request is not canonical and valid")
	}
	candidateBytes, err := readPinnedImmutableInput(config.CandidateManifestPath, "candidate task evidence manifest",
		config.CandidateManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return zero, err
	}
	var candidate TaskEvidenceManifest
	if err := decodeStrictCanonical(candidateBytes, &candidate); err != nil || validateTaskEvidenceManifest(candidate) != nil ||
		validateCandidateAgainstRequest(request, candidate) != nil {
		return zero, errors.New("candidate task evidence manifest is not eligible for automatic review")
	}
	overlay := buildReviewOverlay(request, candidate)
	overlayBytes, _ := marshalDocument(overlay)
	if validateReviewOverlay(overlay, request, candidate) != nil {
		return zero, errors.New("derived automatic review overlay is invalid")
	}
	intentCore := AutomaticReviewReceiptIntentCore{
		SchemaVersion: schemaVersion, IntentKind: automaticReviewIntentKind,
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), CandidateManifestID: candidate.ManifestID,
		CandidateManifestHash: candidate.ManifestHash, RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, Reviewer: automaticReviewPrincipal,
		Decision: "accepted", ReviewedAt: config.ReviewedAt, ExpiresAt: config.ExpiresAt,
		SignatureNamespace: reviewSignatureNamespace,
	}
	intent, err := newAutomaticReviewReceiptIntent(intentCore)
	if err != nil {
		return zero, err
	}
	intentBytes, _ := marshalDocument(intent)
	if validateAutomaticReviewReceiptIntent(intentBytes, intent, overlay, overlayBytes, request, candidate) != nil {
		return zero, errors.New("automatic review receipt intent is invalid")
	}
	overlayHash, intentHash := digestBytes(overlayBytes), digestBytes(intentBytes)
	overlayPath, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-automatic-review-intent-overlays",
		overlayHash, overlayBytes, maxReviewOverlayBytes, ".json")
	if err != nil {
		return zero, err
	}
	intentPath, err := writeImmutableObject(config.OutputStoreRoot, "task-evidence-automatic-review-intents",
		intentHash, intentBytes, maxAutomaticReviewIntentBytes, ".json")
	if err != nil {
		return zero, err
	}
	if current, readErr := hashPinnedFile(config.RequestPath, "task evidence request", config.RequestDocumentSHA256, maxRequestBytes); readErr != nil || !bytes.Equal(current, requestBytes) {
		return zero, errors.New("task evidence request changed during automatic review intent preparation")
	}
	if current, readErr := readPinnedImmutableInput(config.CandidateManifestPath, "candidate task evidence manifest",
		config.CandidateManifestDocumentSHA256, maxTaskManifestBytes); readErr != nil || !bytes.Equal(current, candidateBytes) {
		return zero, errors.New("candidate task evidence manifest changed during automatic review intent preparation")
	}
	return PrepareAutomaticReviewIntentResult{Overlay: overlay, OverlayDocumentSHA256: overlayHash, OverlayPath: overlayPath,
		Intent: intent, IntentDocumentSHA256: intentHash, IntentPath: intentPath}, nil
}

func newAutomaticReviewReceiptIntent(core AutomaticReviewReceiptIntentCore) (AutomaticReviewReceiptIntent, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return AutomaticReviewReceiptIntent{}, err
	}
	hash := digestBytes(data)
	return AutomaticReviewReceiptIntent{IntentID: "task-evidence-automatic-review-intent:" + strings.TrimPrefix(hash, "sha256:"),
		IntentPayloadSHA256: hash, AutomaticReviewReceiptIntentCore: core}, nil
}

func automaticReviewReceiptIntentFromReceipt(receipt ReviewReceipt) (AutomaticReviewReceiptIntent, error) {
	return newAutomaticReviewReceiptIntent(AutomaticReviewReceiptIntentCore{
		SchemaVersion: schemaVersion, IntentKind: automaticReviewIntentKind,
		OverlayID: receipt.OverlayID, OverlayPayloadSHA256: receipt.OverlayPayloadSHA256,
		OverlayDocumentSHA256: receipt.OverlayDocumentSHA256, CandidateManifestID: receipt.CandidateManifestID,
		CandidateManifestHash: receipt.CandidateManifestHash, RequestID: receipt.RequestID,
		RequestPayloadSHA256: receipt.RequestPayloadSHA256, Reviewer: receipt.Reviewer,
		Decision: receipt.Decision, ReviewedAt: receipt.ReviewedAt, ExpiresAt: receipt.ExpiresAt,
		RevokedAt: receipt.RevokedAt, SignatureNamespace: receipt.SignatureNamespace,
	})
}

func (intent AutomaticReviewReceiptIntent) receiptCore() ReviewReceiptCore {
	return ReviewReceiptCore{
		SchemaVersion: schemaVersion, ReceiptKind: "task_evidence_overlay_review",
		OverlayID: intent.OverlayID, OverlayPayloadSHA256: intent.OverlayPayloadSHA256,
		OverlayDocumentSHA256: intent.OverlayDocumentSHA256, CandidateManifestID: intent.CandidateManifestID,
		CandidateManifestHash: intent.CandidateManifestHash, RequestID: intent.RequestID,
		RequestPayloadSHA256: intent.RequestPayloadSHA256, Reviewer: intent.Reviewer,
		Decision: intent.Decision, ReviewedAt: intent.ReviewedAt, ExpiresAt: intent.ExpiresAt,
		RevokedAt: intent.RevokedAt, SignatureNamespace: intent.SignatureNamespace,
	}
}

func validateAutomaticReviewReceiptIntent(document []byte, intent AutomaticReviewReceiptIntent, overlay ReviewOverlay,
	overlayBytes []byte, request TaskEvidenceRequest, candidate TaskEvidenceManifest) error {
	canonical, err := marshalDocument(intent)
	if err != nil || !bytes.Equal(canonical, document) {
		return errors.New("automatic review receipt intent is not strict canonical JSON")
	}
	core, _ := json.Marshal(intent.AutomaticReviewReceiptIntentCore)
	payloadHash := digestBytes(core)
	if intent.IntentPayloadSHA256 != payloadHash ||
		intent.IntentID != "task-evidence-automatic-review-intent:"+strings.TrimPrefix(payloadHash, "sha256:") {
		return errors.New("automatic review receipt intent immutable identity is invalid")
	}
	if intent.SchemaVersion != schemaVersion || intent.IntentKind != automaticReviewIntentKind ||
		intent.Reviewer != automaticReviewPrincipal || intent.Decision != "accepted" ||
		intent.SignatureNamespace != reviewSignatureNamespace || intent.RevokedAt != "" {
		return errors.New("automatic review receipt intent fixed contract is invalid")
	}
	if intent.OverlayID != overlay.OverlayID || intent.OverlayPayloadSHA256 != overlay.OverlayPayloadSHA256 ||
		intent.OverlayDocumentSHA256 != digestBytes(overlayBytes) || intent.CandidateManifestID != candidate.ManifestID ||
		intent.CandidateManifestHash != candidate.ManifestHash || intent.RequestID != request.RequestID ||
		intent.RequestPayloadSHA256 != request.RequestPayloadSHA256 {
		return errors.New("automatic review receipt intent does not bind the exact request, candidate and overlay")
	}
	requested, _ := parseCanonicalUTC(request.RequestedAsOf)
	reviewed, err := parseCanonicalUTC(intent.ReviewedAt)
	if err != nil || reviewed.Before(requested) {
		return errors.New("automatic review receipt intent review time is invalid")
	}
	expires, err := parseCanonicalUTC(intent.ExpiresAt)
	if err != nil || !expires.After(reviewed) {
		return errors.New("automatic review receipt intent expiry is invalid")
	}
	return nil
}

func automaticReviewIssuerNow(config AutomaticReviewPolicyIssuerConfig) time.Time {
	clock := config.clock
	if clock == nil {
		clock = time.Now
	}
	return clock().UTC().Truncate(time.Second)
}

func AutomaticAuthorizeReviewPolicy(config AutomaticReviewPolicyIssuerConfig) (AutomaticReviewPolicyIssuerResult, error) {
	config.clock = time.Now
	return automaticAuthorizeReviewPolicy(config)
}

func automaticAuthorizeReviewPolicyAt(config AutomaticReviewPolicyIssuerConfig, now time.Time) (AutomaticReviewPolicyIssuerResult, error) {
	config.clock = func() time.Time { return now }
	return automaticAuthorizeReviewPolicy(config)
}

func validateAutomaticReviewPolicyIssuerConfig(config AutomaticReviewPolicyIssuerConfig) error {
	paths := []struct{ label, value string }{
		{"request", config.RequestPath}, {"candidate", config.CandidateManifestPath},
		{"overlay", config.ReviewOverlayPath}, {"intent", config.ReviewIntentPath},
		{"standing issuer policy", config.StandingIssuerPolicyPath}, {"issuer trust", config.IssuerAllowedSignersPath},
		{"issuer private key", config.IssuerPrivateKeyPath}, {"receipt signer trust", config.ReceiptSignerAllowedSignersPath},
		{"output store", config.OutputStoreRoot},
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
		if path.label != "output store" && pathsOverlap(config.OutputStoreRoot, path.value) {
			return fmt.Errorf("%s must remain outside the automatic review issuer output store", path.label)
		}
	}
	for label, digest := range map[string]string{
		"request": config.RequestDocumentSHA256, "candidate": config.CandidateManifestDocumentSHA256,
		"overlay": config.ReviewOverlayDocumentSHA256, "intent": config.ReviewIntentDocumentSHA256,
		"standing issuer policy": config.StandingIssuerPolicyDocumentSHA256,
	} {
		if !validDigest(digest) {
			return fmt.Errorf("%s whole-document SHA-256 pin is invalid", label)
		}
	}
	return validateDirectory(config.OutputStoreRoot, "automatic review issuer output store", false)
}

func loadAutomaticReviewIssuerInputs(config AutomaticReviewPolicyIssuerConfig) (automaticReviewIssuerInputs, error) {
	var inputs automaticReviewIssuerInputs
	var err error
	inputs.requestBytes, err = hashPinnedFile(config.RequestPath, "task evidence request", config.RequestDocumentSHA256, maxRequestBytes)
	if err != nil {
		return inputs, err
	}
	inputs.candidateBytes, err = readPinnedImmutableInput(config.CandidateManifestPath, "candidate task evidence manifest",
		config.CandidateManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return inputs, err
	}
	inputs.overlayBytes, err = readPinnedImmutableInput(config.ReviewOverlayPath, "automatic review overlay",
		config.ReviewOverlayDocumentSHA256, maxReviewOverlayBytes)
	if err != nil {
		return inputs, err
	}
	inputs.intentBytes, err = readPinnedImmutableInput(config.ReviewIntentPath, "automatic review receipt intent",
		config.ReviewIntentDocumentSHA256, maxAutomaticReviewIntentBytes)
	if err != nil {
		return inputs, err
	}
	inputs.standingBytes, inputs.standingInfo, err = readExternalAuthorityFile(config.StandingIssuerPolicyPath,
		"standing automatic review issuer policy", maxAutomaticReviewIssuerPolicyBytes)
	if err != nil {
		return inputs, err
	}
	if digestBytes(inputs.standingBytes) != config.StandingIssuerPolicyDocumentSHA256 ||
		inputs.standingInfo.Mode().Perm() != 0o444 {
		return inputs, errors.New("standing automatic review issuer policy differs from deployment pin or is not immutable")
	}
	if decodeStrictCanonical(inputs.requestBytes, &inputs.request) != nil || validateRequest(&inputs.request) != nil {
		return inputs, errors.New("task evidence request is not canonical and valid")
	}
	if decodeStrictCanonical(inputs.candidateBytes, &inputs.candidate) != nil || validateTaskEvidenceManifest(inputs.candidate) != nil ||
		validateCandidateAgainstRequest(inputs.request, inputs.candidate) != nil {
		return inputs, errors.New("candidate task evidence manifest is not eligible for automatic issuance")
	}
	if decodeStrictCanonical(inputs.overlayBytes, &inputs.overlay) != nil || validateReviewOverlay(inputs.overlay, inputs.request, inputs.candidate) != nil {
		return inputs, errors.New("automatic review overlay is not canonical and valid")
	}
	derivedOverlay := buildReviewOverlay(inputs.request, inputs.candidate)
	derivedOverlayBytes, _ := marshalDocument(derivedOverlay)
	if !bytes.Equal(derivedOverlayBytes, inputs.overlayBytes) {
		return inputs, errors.New("automatic review overlay differs from deterministic derivation")
	}
	if decodeStrictCanonical(inputs.intentBytes, &inputs.intent) != nil ||
		validateAutomaticReviewReceiptIntent(inputs.intentBytes, inputs.intent, inputs.overlay, inputs.overlayBytes,
			inputs.request, inputs.candidate) != nil {
		return inputs, errors.New("automatic review receipt intent is not canonical and valid")
	}
	if decodeStrictCanonical(inputs.standingBytes, &inputs.standing) != nil ||
		validateAutomaticReviewIssuerPolicy(inputs.standingBytes, inputs.standing) != nil {
		return inputs, errors.New("standing automatic review issuer policy is not canonical and valid")
	}
	if err := validateDirectory(inputs.standing.CandidateManifestStoreRoot,
		"standing automatic review candidate manifest store", true); err != nil {
		return inputs, err
	}
	if err := validateAuthorityDirectory(inputs.standing.CandidateManifestStoreRoot,
		"standing automatic review candidate manifest store"); err != nil {
		return inputs, err
	}
	if pathsOverlap(inputs.standing.CandidateManifestStoreRoot, config.OutputStoreRoot) {
		return inputs, errors.New("candidate manifest store must remain outside the automatic review issuer output store")
	}
	expectedCandidatePath, err := immutableObjectPath(inputs.standing.CandidateManifestStoreRoot,
		"task-evidence-manifests", inputs.candidate.ManifestHash, ".json")
	if err != nil || filepath.Clean(config.CandidateManifestPath) != filepath.Clean(expectedCandidatePath) {
		return inputs, errors.New("candidate manifest is outside the deployment-pinned canonical compiler CAS")
	}
	if err := validateCanonicalCompilerCASObject(inputs.standing.CandidateManifestStoreRoot,
		config.CandidateManifestPath); err != nil {
		return inputs, err
	}
	inputs.issuerKeySHA256 = inputs.standing.IssuerKeySHA256
	inputs.digests = AutomaticReviewIssuerInputDigests{
		RequestDocumentSHA256: digestBytes(inputs.requestBytes), CandidateDocumentSHA256: digestBytes(inputs.candidateBytes),
		OverlayDocumentSHA256: digestBytes(inputs.overlayBytes), IntentDocumentSHA256: digestBytes(inputs.intentBytes),
		StandingPolicyDocumentSHA256: digestBytes(inputs.standingBytes),
	}
	inputs.issuerTrust, inputs.issuerTrustInfo, err = readExternalAuthorityFile(config.IssuerAllowedSignersPath,
		"automatic review issuer allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return inputs, err
	}
	inputs.digests.IssuerTrustSHA256 = digestBytes(inputs.issuerTrust)
	inputs.signerTrust, inputs.signerTrustInfo, err = readExternalAuthorityFile(config.ReceiptSignerAllowedSignersPath,
		"automatic review receipt signer allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return inputs, err
	}
	inputs.digests.ReceiptSignerTrustSHA256 = digestBytes(inputs.signerTrust)
	inputs.privateKey, inputs.privateKeyInfo, err = readPrivateSignerKey(config.IssuerPrivateKeyPath, config.OutputStoreRoot)
	if err != nil {
		return inputs, err
	}
	if os.SameFile(inputs.standingInfo, inputs.issuerTrustInfo) || os.SameFile(inputs.standingInfo, inputs.signerTrustInfo) ||
		os.SameFile(inputs.standingInfo, inputs.privateKeyInfo) || os.SameFile(inputs.issuerTrustInfo, inputs.signerTrustInfo) ||
		os.SameFile(inputs.issuerTrustInfo, inputs.privateKeyInfo) || os.SameFile(inputs.signerTrustInfo, inputs.privateKeyInfo) {
		return inputs, errors.New("automatic review issuer authority files must use distinct inodes")
	}
	if _, err := exactPrincipalTrustPolicy(inputs.issuerTrust, automaticReviewPolicyIssuerPrincipal,
		inputs.standing.IssuerKeySHA256); err != nil {
		return inputs, errors.New("automatic review issuer key differs from external trust")
	}
	if _, err := exactPrincipalTrustPolicy(inputs.signerTrust, automaticReviewPrincipal,
		inputs.standing.ReceiptSignerKeySHA256); err != nil {
		return inputs, errors.New("automatic review receipt signer differs from external trust")
	}
	inputs.issuerKeySHA256, err = publicDigestFromPrivateKey(inputs.privateKey)
	if err != nil || inputs.issuerKeySHA256 != inputs.standing.IssuerKeySHA256 {
		return inputs, errors.New("automatic review issuer private key differs from standing authority")
	}
	return inputs, nil
}

func validateAutomaticIssuerEligibility(inputs automaticReviewIssuerInputs, now time.Time) error {
	standing := inputs.standing
	from, _ := parseCanonicalUTC(standing.EffectiveFrom)
	to, _ := parseCanonicalUTC(standing.EffectiveTo)
	if now.Before(from) || !now.Before(to) {
		return errors.New("standing automatic review issuer policy is not effective")
	}
	if standing.RevokedAt != "" {
		revoked, _ := parseCanonicalUTC(standing.RevokedAt)
		if !now.Before(revoked) {
			return errors.New("standing automatic review issuer policy is revoked")
		}
	}
	reviewed, _ := parseCanonicalUTC(inputs.intent.ReviewedAt)
	expires, _ := parseCanonicalUTC(inputs.intent.ExpiresAt)
	if reviewed.Before(from) || expires.After(to) {
		return errors.New("automatic review receipt intent is not contained by standing issuer validity")
	}
	if standing.RevokedAt != "" {
		revoked, _ := parseCanonicalUTC(standing.RevokedAt)
		if expires.After(revoked) {
			return errors.New("automatic review receipt intent outlives standing issuer revocation")
		}
	}
	if reviewed.After(now.Add(time.Duration(standing.MaximumFutureSkewSeconds)*time.Second)) ||
		now.Sub(reviewed) > time.Duration(standing.MaximumIntentAgeSeconds)*time.Second || !now.Before(expires) ||
		expires.Sub(reviewed) > time.Duration(standing.MaximumReceiptValiditySeconds)*time.Second {
		return errors.New("automatic review receipt intent is outside standing temporal bounds")
	}
	if !containsExact(standing.AllowedAdmissionPolicySHA256, inputs.candidate.AdmissionPolicySHA256) ||
		!containsExact(standing.AllowedCompilerVersions, inputs.candidate.CompilerVersion) ||
		!containsExact(standing.AllowedRetrievalExecutableSHA256, inputs.candidate.RetrievalExecutableSHA256) ||
		!containsExact(standing.AllowedRetrievalCandidateSHA256, inputs.candidate.RetrievalCandidateSHA256) ||
		!containsExact(standing.AllowedRegistryGenerations, inputs.candidate.RegistryGeneration) ||
		!containsExact(standing.AllowedEvidenceGenerations, inputs.candidate.EvidenceGeneration) ||
		!containsExact(standing.AllowedPrincipalScopes, inputs.request.PrincipalScope) ||
		!containsExact(standing.AllowedStages, inputs.request.Stage) ||
		!containsExact(standing.AllowedClassifications, inputs.request.Classification) ||
		!containsExact(standing.AllowedRightsUses, inputs.request.RightsUse) ||
		!containsExact(standing.AllowedOutputProfiles, inputs.request.OutputProfile) {
		return errors.New("automatic review task scope is outside standing issuer gates")
	}
	return nil
}

func deriveAutomaticReviewAuthorization(inputs automaticReviewIssuerInputs, now time.Time) (AutomaticReviewPolicy, []byte, ReviewReceipt, []byte, error) {
	reviewed, _ := parseCanonicalUTC(inputs.intent.ReviewedAt)
	expires, _ := parseCanonicalUTC(inputs.intent.ExpiresAt)
	validity := int(expires.Sub(reviewed) / time.Second)
	decisionLag := inputs.standing.MaximumDecisionLagSeconds
	if decisionLag > validity {
		decisionLag = validity
	}
	core := AutomaticReviewPolicyCore{
		SchemaVersion: schemaVersion, PolicyKind: automaticReviewPolicyKind, State: "accepted",
		ValidationProfile:       automaticReviewValidationProfile,
		PolicyReviewerPrincipal: automaticReviewPolicyIssuerPrincipal,
		PolicyReviewerKeySHA256: inputs.standing.IssuerKeySHA256,
		SignerPrincipal:         automaticReviewPrincipal, SignerKeySHA256: inputs.standing.ReceiptSignerKeySHA256,
		SignatureNamespace: automaticReviewPolicySignatureNamespace,
		EffectiveFrom:      inputs.intent.ReviewedAt, EffectiveTo: inputs.intent.ExpiresAt,
		MaximumReceiptValiditySeconds: validity, MaximumDecisionLagSeconds: decisionLag,
		RequestDocumentSHA256: digestBytes(inputs.requestBytes), RequestID: inputs.request.RequestID,
		RequestPayloadSHA256:            inputs.request.RequestPayloadSHA256,
		CandidateManifestDocumentSHA256: digestBytes(inputs.candidateBytes),
		CandidateManifestID:             inputs.candidate.ManifestID, CandidateManifestHash: inputs.candidate.ManifestHash,
		OverlayDocumentSHA256: digestBytes(inputs.overlayBytes), OverlayID: inputs.overlay.OverlayID,
		OverlayPayloadSHA256:  inputs.overlay.OverlayPayloadSHA256,
		ReviewIntentSHA256:    reviewIntentSHA256(inputs.intent.receiptCore()),
		EvidenceBindingSHA256: automaticEvidenceBindingSHA256(inputs.overlay),
		AdmissionPolicySHA256: inputs.candidate.AdmissionPolicySHA256,
		Principal:             inputs.request.Principal, PrincipalScope: inputs.request.PrincipalScope,
		Workspace: inputs.request.Workspace, RoleJob: inputs.request.RoleJob, ProjectID: inputs.request.ProjectID,
		Stage: inputs.request.Stage, Classification: inputs.request.Classification, RightsUse: inputs.request.RightsUse,
		OutputProfile:  inputs.request.OutputProfile,
		IssuerPolicyID: inputs.standing.PolicyID, IssuerPolicyPayloadSHA256: inputs.standing.PolicyPayloadSHA256,
		IssuerPolicyDocumentSHA256: digestBytes(inputs.standingBytes), IssuedAt: now.Format("2006-01-02T15:04:05Z"),
	}
	policy, err := newAutomaticReviewPolicy(core)
	if err != nil {
		return AutomaticReviewPolicy{}, nil, ReviewReceipt{}, nil, err
	}
	policyBytes, _ := marshalDocument(policy)
	if err := validateAutomaticReviewPolicy(policyBytes, policy); err != nil {
		return AutomaticReviewPolicy{}, nil, ReviewReceipt{}, nil, err
	}
	receiptCore := inputs.intent.receiptCore()
	receiptCore.AdmissionMethod = automaticReviewAdmissionMethod
	receiptCore.ReviewPolicyID = policy.PolicyID
	receiptCore.ReviewPolicySHA256 = digestBytes(policyBytes)
	coreBytes, _ := json.Marshal(receiptCore)
	payloadHash := digestBytes(coreBytes)
	receipt := ReviewReceipt{ReceiptID: "task-evidence-review:" + strings.TrimPrefix(payloadHash, "sha256:"),
		ReceiptPayloadSHA256: payloadHash, ReviewReceiptCore: receiptCore}
	receiptBytes, _ := marshalDocument(receipt)
	if validateReviewReceipt(receipt, inputs.overlay, inputs.overlayBytes, inputs.request, inputs.candidate) != nil ||
		validateAutomaticReceiptAgainstPolicy(receipt, policy) != nil ||
		validateAutomaticReviewPolicyBinding(policy, inputs.requestBytes, inputs.request, inputs.candidateBytes,
			inputs.candidate, inputs.overlayBytes, inputs.overlay, reviewIntentSHA256(receipt.ReviewReceiptCore)) != nil ||
		reviewIntentSHA256(receipt.ReviewReceiptCore) != reviewIntentSHA256(inputs.intent.receiptCore()) {
		return AutomaticReviewPolicy{}, nil, ReviewReceipt{}, nil, errors.New("derived automatic authorization is invalid")
	}
	return policy, policyBytes, receipt, receiptBytes, nil
}

func revalidateAutomaticReviewIssuerInputs(config AutomaticReviewPolicyIssuerConfig, inputs automaticReviewIssuerInputs) error {
	checks := []struct {
		path, label string
		maximum     int64
		exact       []byte
	}{
		{config.RequestPath, "task evidence request", maxRequestBytes, inputs.requestBytes},
		{config.CandidateManifestPath, "candidate task evidence manifest", maxTaskManifestBytes, inputs.candidateBytes},
		{config.ReviewOverlayPath, "automatic review overlay", maxReviewOverlayBytes, inputs.overlayBytes},
		{config.ReviewIntentPath, "automatic review receipt intent", maxAutomaticReviewIntentBytes, inputs.intentBytes},
	}
	for _, check := range checks {
		data, err := readStableFile(check.path, check.label, check.maximum)
		if err != nil || !bytes.Equal(data, check.exact) {
			return errors.New("automatic review issuer input changed during authorization")
		}
	}
	standing, standingInfo, err := readExternalAuthorityFile(config.StandingIssuerPolicyPath,
		"standing automatic review issuer policy", maxAutomaticReviewIssuerPolicyBytes)
	if err != nil || !bytes.Equal(standing, inputs.standingBytes) || !os.SameFile(standingInfo, inputs.standingInfo) ||
		standingInfo.Mode().Perm() != 0o444 {
		return errors.New("standing automatic review issuer policy changed during authorization")
	}
	if err := validateDirectory(inputs.standing.CandidateManifestStoreRoot,
		"standing automatic review candidate manifest store", true); err != nil {
		return err
	}
	if err := validateAuthorityDirectory(inputs.standing.CandidateManifestStoreRoot,
		"standing automatic review candidate manifest store"); err != nil {
		return err
	}
	expectedCandidatePath, err := immutableObjectPath(inputs.standing.CandidateManifestStoreRoot,
		"task-evidence-manifests", inputs.candidate.ManifestHash, ".json")
	if err != nil || filepath.Clean(expectedCandidatePath) != filepath.Clean(config.CandidateManifestPath) {
		return errors.New("candidate manifest left the deployment-pinned canonical compiler CAS")
	}
	if err := validateCanonicalCompilerCASObject(inputs.standing.CandidateManifestStoreRoot,
		config.CandidateManifestPath); err != nil {
		return err
	}
	issuerTrust, issuerInfo, err := readExternalAuthorityFile(config.IssuerAllowedSignersPath,
		"automatic review issuer allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(issuerTrust, inputs.issuerTrust) || !os.SameFile(issuerInfo, inputs.issuerTrustInfo) {
		return errors.New("automatic review issuer trust changed during authorization")
	}
	signerTrust, signerInfo, err := readExternalAuthorityFile(config.ReceiptSignerAllowedSignersPath,
		"automatic review receipt signer allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(signerTrust, inputs.signerTrust) || !os.SameFile(signerInfo, inputs.signerTrustInfo) {
		return errors.New("automatic review receipt signer trust changed during authorization")
	}
	key, keyInfo, err := readPrivateSignerKey(config.IssuerPrivateKeyPath, config.OutputStoreRoot)
	if err != nil || !bytes.Equal(key, inputs.privateKey) || !os.SameFile(keyInfo, inputs.privateKeyInfo) {
		return errors.New("automatic review issuer private key changed during authorization")
	}
	return nil
}

func validateCanonicalCompilerCASObject(storeRoot, candidatePath string) error {
	const label = "standing automatic review candidate manifest"
	root, err := filepath.Abs(storeRoot)
	if err != nil {
		return errors.New("canonical compiler CAS root is invalid")
	}
	candidate, err := filepath.Abs(candidatePath)
	if err != nil || !isWithin(root, candidate) || candidate == root {
		return errors.New("candidate manifest is outside the canonical compiler CAS authority root")
	}
	if err := validateAuthorityDirectory(root, "canonical compiler CAS root"); err != nil {
		return err
	}
	if err := validateNoSymlinkPath(candidate); err != nil {
		return fmt.Errorf("%s authority ancestry is unsafe: %w", label, err)
	}
	for directory := filepath.Dir(candidate); ; directory = filepath.Dir(directory) {
		info, statErr := os.Lstat(directory)
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s canonical directory is unsafe", label)
		}
		if err := validateAuthorityLeafOwner(info, label+" canonical directory"); err != nil {
			return err
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s canonical directory is group- or world-writable", label)
		}
		if directory == root {
			break
		}
		if !isWithin(root, directory) || directory == filepath.Dir(directory) {
			return errors.New("candidate manifest authority ancestry escaped the canonical compiler CAS")
		}
	}
	info, err := os.Lstat(candidate)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o444 {
		return fmt.Errorf("%s canonical object is unsafe", label)
	}
	if err := validateAuthorityLeafOwner(info, label+" canonical object"); err != nil {
		return err
	}
	return nil
}

func auditableAutomaticReviewIssuerInputs(inputs automaticReviewIssuerInputs) bool {
	if inputs.intent.IntentID == "" || inputs.standing.PolicyID == "" || inputs.issuerKeySHA256 == "" {
		return false
	}
	for _, digest := range []string{inputs.digests.RequestDocumentSHA256, inputs.digests.CandidateDocumentSHA256,
		inputs.digests.OverlayDocumentSHA256, inputs.digests.IntentDocumentSHA256,
		inputs.digests.StandingPolicyDocumentSHA256, inputs.digests.IssuerTrustSHA256,
		inputs.digests.ReceiptSignerTrustSHA256} {
		if !validDigest(digest) {
			return false
		}
	}
	return true
}

func issuerRejectionReason(cause error) string {
	message := cause.Error()
	switch {
	case strings.Contains(message, "scope"):
		return "scope_not_allowed"
	case strings.Contains(message, "outlives"):
		return "intent_time_invalid"
	case strings.Contains(message, "revok"), strings.Contains(message, "revoc"):
		return "standing_policy_revoked"
	case strings.Contains(message, "temporal"), strings.Contains(message, "expired"), strings.Contains(message, "validity"):
		return "intent_time_invalid"
	case strings.Contains(message, "private key"), strings.Contains(message, "external trust"):
		return "authority_key_invalid"
	default:
		return "issuer_validation_failed"
	}
}

func recordAutomaticReviewIssuerRejection(store *automaticReviewLedgerStore, head *AutomaticReviewIssuerLedgerHead,
	inputs automaticReviewIssuerInputs, now time.Time, cause error) error {
	if !auditableAutomaticReviewIssuerInputs(inputs) {
		return cause
	}
	// A crash-recovered open intent must be closed, never bypassed by a second
	// intent. Its issuance time and exact derived IDs remain frozen.
	if head != nil {
		current, err := readAutomaticReviewIssuerDecision(store, head.DecisionDocumentSHA256)
		if err != nil {
			return err
		}
		if current.State == "intent" {
			if current.ReviewIntentID != inputs.intent.IntentID || current.StandingIssuerPolicyID != inputs.standing.PolicyID ||
				!reflect.DeepEqual(current.Inputs, inputs.digests) {
				return errors.New("automatic review issuer has a different unresolved intent")
			}
			issuedAt, _ := parseCanonicalUTC(current.DecidedAt)
			policy, _, receipt, _, deriveErr := deriveAutomaticReviewAuthorization(inputs, issuedAt)
			if deriveErr != nil {
				return fmt.Errorf("automatic review issuer rejection could not rederive its open intent: %w", deriveErr)
			}
			if err := requireAutomaticReviewIssuerLedgerCapacity(head, 1); err != nil {
				return err
			}
			terminal := newAutomaticReviewIssuerDecisionCore(head, inputs, policy, receipt, now, "rejected",
				issuerRejectionReason(cause), "", current.DecisionID)
			if _, _, path, appendErr := appendAutomaticReviewIssuerDecision(store, head, terminal); appendErr != nil {
				return appendErr
			} else {
				return fmt.Errorf("automatic review issuer rejected (%s), decision %s: %w",
					issuerRejectionReason(cause), path, cause)
			}
		}
	}
	issuedAt, parseErr := parseCanonicalUTC(inputs.intent.ReviewedAt)
	if parseErr != nil {
		return cause
	}
	policy, _, receipt, _, deriveErr := deriveAutomaticReviewAuthorization(inputs, issuedAt)
	if deriveErr != nil {
		return cause
	}
	if err := requireAutomaticReviewIssuerLedgerCapacity(head, 2); err != nil {
		return err
	}
	intentCore := newAutomaticReviewIssuerDecisionCore(head, inputs, policy, receipt, now, "intent",
		"evaluated_for_policy_issuance", "", "")
	intent, _, _, err := appendAutomaticReviewIssuerDecision(store, head, intentCore)
	if err != nil {
		return err
	}
	currentHead, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
	if err != nil || currentHead == nil || currentHead.DecisionID != intent.DecisionID {
		return errors.New("automatic review issuer rejection intent did not become current")
	}
	terminal := newAutomaticReviewIssuerDecisionCore(currentHead, inputs, policy, receipt, now, "rejected",
		issuerRejectionReason(cause), "", intent.DecisionID)
	if _, _, path, err := appendAutomaticReviewIssuerDecision(store, currentHead, terminal); err != nil {
		return err
	} else {
		return fmt.Errorf("automatic review issuer rejected (%s), decision %s: %w",
			issuerRejectionReason(cause), path, cause)
	}
}

func automaticAuthorizeReviewPolicy(config AutomaticReviewPolicyIssuerConfig) (AutomaticReviewPolicyIssuerResult, error) {
	var result AutomaticReviewPolicyIssuerResult
	if err := validateAutomaticReviewPolicyIssuerConfig(config); err != nil {
		return result, err
	}
	err := withAutomaticReviewLedgerLock(config.OutputStoreRoot, func(store *automaticReviewLedgerStore) error {
		now := automaticReviewIssuerNow(config)
		head, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
		if err != nil {
			return err
		}
		if err := validateAutomaticReviewIssuerClock(store, head, now); err != nil {
			return err
		}
		inputs, loadErr := loadAutomaticReviewIssuerInputs(config)
		if loadErr != nil {
			if auditableAutomaticReviewIssuerInputs(inputs) {
				return recordAutomaticReviewIssuerRejection(store, head, inputs, now, loadErr)
			}
			return loadErr
		}
		if existing, intentDecision, found, err := findAutomaticReviewIssuerAcceptedForInputs(store, head, inputs); err != nil {
			return err
		} else if found {
			issuedAt, parseErr := parseCanonicalUTC(intentDecision.DecidedAt)
			if parseErr != nil {
				return parseErr
			}
			policy, policyBytes, receipt, receiptBytes, deriveErr := deriveAutomaticReviewAuthorization(inputs, issuedAt)
			if deriveErr != nil {
				return deriveErr
			}
			return recoverAutomaticReviewIssuerResult(store, existing, inputs, policy, policyBytes, receipt, receiptBytes, config, &result)
		}
		if eligibilityErr := validateAutomaticIssuerEligibility(inputs, now); eligibilityErr != nil {
			return recordAutomaticReviewIssuerRejection(store, head, inputs, now, eligibilityErr)
		}
		if head != nil {
			current, readErr := readAutomaticReviewIssuerDecision(store, head.DecisionDocumentSHA256)
			if readErr != nil {
				return readErr
			}
			if current.State == "intent" && current.ReviewIntentID == inputs.intent.IntentID &&
				current.StandingIssuerPolicyID == inputs.standing.PolicyID && reflect.DeepEqual(current.Inputs, inputs.digests) {
				issuedAt, parseErr := parseCanonicalUTC(current.DecidedAt)
				if parseErr != nil {
					return parseErr
				}
				policy, policyBytes, receipt, receiptBytes, deriveErr := deriveAutomaticReviewAuthorization(inputs, issuedAt)
				if deriveErr != nil {
					return deriveErr
				}
				attempt := newAutomaticReviewIssuerDecisionCore(head, inputs, policy, receipt, issuedAt, "intent",
					"validated_for_policy_issuance", "", "")
				if !sameAutomaticReviewIssuerAttempt(current, attempt) {
					return errors.New("automatic review issuer open intent differs from deterministic recovery")
				}
				return completeAutomaticReviewIssuerIntent(store, current, inputs, policy, policyBytes, receipt, receiptBytes, config, &result)
			}
		}
		policy, policyBytes, receipt, receiptBytes, err := deriveAutomaticReviewAuthorization(inputs, now)
		if err != nil {
			return err
		}
		attempt := newAutomaticReviewIssuerDecisionCore(head, inputs, policy, receipt, now, "intent",
			"validated_for_policy_issuance", "", "")
		if err := requireAutomaticReviewIssuerLedgerCapacity(head, 2); err != nil {
			return err
		}
		intent, _, _, err := appendAutomaticReviewIssuerDecision(store, head, attempt)
		if err != nil {
			return err
		}
		if config.afterIntent != nil {
			if err := config.afterIntent(); err != nil {
				return err
			}
		}
		return completeAutomaticReviewIssuerIntent(store, intent, inputs, policy, policyBytes, receipt, receiptBytes, config, &result)
	})
	return result, err
}

func completeAutomaticReviewIssuerIntent(store *automaticReviewLedgerStore, intent AutomaticReviewIssuerDecision,
	inputs automaticReviewIssuerInputs, policy AutomaticReviewPolicy, policyBytes []byte, receipt ReviewReceipt,
	receiptBytes []byte, config AutomaticReviewPolicyIssuerConfig, result *AutomaticReviewPolicyIssuerResult) error {
	head, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
	if err != nil || head == nil || head.DecisionID != intent.DecisionID {
		return errors.New("automatic review issuer intent is not the current verified head")
	}
	if err := requireAutomaticReviewIssuerLedgerCapacity(head, 1); err != nil {
		return err
	}
	reject := func(cause error, observed time.Time) error {
		intentAt, _ := parseCanonicalUTC(intent.DecidedAt)
		if observed.Before(intentAt) {
			observed = intentAt
		}
		current, _ := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
		return recordAutomaticReviewIssuerRejection(store, current, inputs, observed, cause)
	}
	now := automaticReviewIssuerNow(config)
	if err := validateAutomaticIssuerEligibility(inputs, now); err != nil {
		return reject(err, now)
	}
	if config.beforeSign != nil {
		config.beforeSign()
	}
	if err := revalidateAutomaticReviewIssuerInputs(config, inputs); err != nil {
		return reject(err, now)
	}
	now2 := automaticReviewIssuerNow(config)
	if now2.Before(now) {
		return reject(errors.New("automatic review issuer clock regressed during authorization"), now2)
	}
	if err := validateAutomaticIssuerEligibility(inputs, now2); err != nil {
		return reject(err, now2)
	}
	signature, err := signAutomaticPayload(inputs.privateKey, policyBytes, automaticReviewPolicySignatureNamespace,
		"automatic review policy")
	if err != nil {
		return reject(err, now2)
	}
	if config.afterSign != nil {
		config.afterSign()
	}
	if verifyExactKeySSHSIG(policyBytes, signature, inputs.issuerTrust, automaticReviewPolicyIssuerPrincipal,
		automaticReviewPolicySignatureNamespace, inputs.standing.IssuerKeySHA256) != nil {
		return reject(errors.New("automatic review policy signature failed independent verification"), now2)
	}
	if config.afterPolicySign != nil {
		if err := config.afterPolicySign(); err != nil {
			return err
		}
	}
	if err := revalidateAutomaticReviewIssuerInputs(config, inputs); err != nil {
		return reject(err, now2)
	}
	now3 := automaticReviewIssuerNow(config)
	if now3.Before(now2) {
		return reject(errors.New("automatic review issuer clock regressed after signing"), now3)
	}
	if err := validateAutomaticIssuerEligibility(inputs, now3); err != nil {
		return reject(err, now3)
	}
	if config.beforePublish != nil {
		config.beforePublish()
	}
	if err := revalidateAutomaticReviewIssuerInputs(config, inputs); err != nil {
		return reject(err, now3)
	}
	policyHash, receiptHash, signatureHash := digestBytes(policyBytes), digestBytes(receiptBytes), digestBytes(signature)
	policyPath, err := store.writeImmutable("task-evidence-automatic-review-policies", policyHash,
		policyBytes, maxAutomaticReviewPolicyBytes, ".json")
	if err != nil {
		return err
	}
	receiptPath, err := store.writeImmutable("task-evidence-automatic-review-receipts", receiptHash,
		receiptBytes, maxReviewReceiptBytes, ".json")
	if err != nil {
		return err
	}
	standingHash := digestBytes(inputs.standingBytes)
	if _, err := store.writeImmutable("task-evidence-automatic-review-issuer-policies", standingHash,
		inputs.standingBytes, maxAutomaticReviewIssuerPolicyBytes, ".json"); err != nil {
		return err
	}
	if _, err := store.writeImmutable("task-evidence-automatic-review-intents", digestBytes(inputs.intentBytes),
		inputs.intentBytes, maxAutomaticReviewIntentBytes, ".json"); err != nil {
		return err
	}
	currentHead, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
	if err != nil || currentHead == nil || currentHead.DecisionID != intent.DecisionID {
		return errors.New("automatic review issuer ledger changed before acceptance")
	}
	accepted, acceptedHash, acceptedPath, err := appendAutomaticReviewIssuerDecision(store, currentHead,
		newAutomaticReviewIssuerDecisionCore(currentHead, inputs, policy, receipt, now3, "accepted",
			"derived_policy_and_signature_verified", signatureHash, intent.DecisionID))
	if err != nil {
		return err
	}
	// The detached signature is the authority bit and is published only after
	// the exact accepted terminal is durable.
	signaturePath, err := store.writeImmutable("task-evidence-automatic-review-policy-signatures", signatureHash,
		signature, maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return fmt.Errorf("automatic review issuer signature publication failed after accepted audit %s: %w", accepted.DecisionID, err)
	}
	*result = AutomaticReviewPolicyIssuerResult{State: "accepted", StandingIssuerPolicyID: inputs.standing.PolicyID,
		Policy: policy, PolicyDocumentSHA256: policyHash, PolicyPath: policyPath,
		PolicySignatureSHA256: signatureHash, PolicySignaturePath: signaturePath,
		Receipt: receipt, ReceiptDocumentSHA256: receiptHash, ReceiptPath: receiptPath,
		Decision: accepted, DecisionDocumentSHA256: acceptedHash, DecisionPath: acceptedPath}
	return nil
}

func recoverAutomaticReviewIssuerResult(store *automaticReviewLedgerStore, accepted AutomaticReviewIssuerDecision,
	inputs automaticReviewIssuerInputs, policy AutomaticReviewPolicy, policyBytes []byte, receipt ReviewReceipt,
	receiptBytes []byte, config AutomaticReviewPolicyIssuerConfig, result *AutomaticReviewPolicyIssuerResult) error {
	if accepted.ReviewPolicyID != policy.PolicyID || accepted.ReceiptID != receipt.ReceiptID ||
		accepted.StandingIssuerPolicyID != inputs.standing.PolicyID || !reflect.DeepEqual(accepted.Inputs, inputs.digests) {
		return errors.New("automatic review issuer replay differs from accepted authorization")
	}
	if err := revalidateAutomaticReviewIssuerInputs(config, inputs); err != nil {
		return err
	}
	signature, err := signAutomaticPayload(inputs.privateKey, policyBytes, automaticReviewPolicySignatureNamespace,
		"automatic review policy")
	if err != nil || digestBytes(signature) != accepted.PolicySignatureSHA256 ||
		verifyExactKeySSHSIG(policyBytes, signature, inputs.issuerTrust, automaticReviewPolicyIssuerPrincipal,
			automaticReviewPolicySignatureNamespace, inputs.standing.IssuerKeySHA256) != nil {
		return errors.New("accepted automatic review issuer signature cannot be recovered")
	}
	policyHash, receiptHash := digestBytes(policyBytes), digestBytes(receiptBytes)
	policyPath, err := store.writeImmutable("task-evidence-automatic-review-policies", policyHash, policyBytes,
		maxAutomaticReviewPolicyBytes, ".json")
	if err != nil {
		return err
	}
	receiptPath, err := store.writeImmutable("task-evidence-automatic-review-receipts", receiptHash, receiptBytes,
		maxReviewReceiptBytes, ".json")
	if err != nil {
		return err
	}
	signaturePath, err := store.writeImmutable("task-evidence-automatic-review-policy-signatures",
		accepted.PolicySignatureSHA256, signature, maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return err
	}
	acceptedPath := automaticReviewIssuerDecisionPath(store, digestDecisionDocument(accepted))
	*result = AutomaticReviewPolicyIssuerResult{State: "accepted", StandingIssuerPolicyID: inputs.standing.PolicyID,
		Policy: policy, PolicyDocumentSHA256: policyHash, PolicyPath: policyPath,
		PolicySignatureSHA256: accepted.PolicySignatureSHA256, PolicySignaturePath: signaturePath,
		Receipt: receipt, ReceiptDocumentSHA256: receiptHash, ReceiptPath: receiptPath,
		Decision: accepted, DecisionDocumentSHA256: digestDecisionDocument(accepted), DecisionPath: acceptedPath}
	return nil
}

func digestDecisionDocument(decision AutomaticReviewIssuerDecision) string {
	data, _ := marshalDocument(decision)
	return digestBytes(data)
}

func automaticReviewIssuerDecisionPath(store *automaticReviewLedgerStore, documentHash string) string {
	relative, _ := immutableObjectRelative("task-evidence-automatic-review-issuer-decisions", documentHash, ".json")
	return filepath.Join(store.path, filepath.FromSlash(relative))
}

func newAutomaticReviewIssuerDecisionCore(head *AutomaticReviewIssuerLedgerHead, inputs automaticReviewIssuerInputs,
	policy AutomaticReviewPolicy, receipt ReviewReceipt, now time.Time, state, reason, signatureHash, relatedIntent string) AutomaticReviewIssuerDecisionCore {
	sequence := uint64(1)
	previousID, previousHash := "", ""
	if head != nil {
		sequence, previousID, previousHash = head.Sequence+1, head.DecisionID, head.DecisionDocumentSHA256
	}
	attemptData, _ := json.Marshal(struct {
		Inputs    AutomaticReviewIssuerInputDigests `json:"inputs"`
		IntentID  string                            `json:"intent_id"`
		PolicyID  string                            `json:"policy_id"`
		ReceiptID string                            `json:"receipt_id"`
	}{inputs.digests, inputs.intent.IntentID, policy.PolicyID, receipt.ReceiptID})
	return AutomaticReviewIssuerDecisionCore{SchemaVersion: schemaVersion, DecisionKind: automaticReviewIssuerDecisionKind,
		Sequence: sequence, PreviousDecisionID: previousID, PreviousDocumentSHA256: previousHash,
		State: state, ReasonCode: reason, DecidedAt: now.Format("2006-01-02T15:04:05Z"),
		AttemptID:      "task-evidence-automatic-review-issuer-attempt:" + strings.TrimPrefix(digestBytes(attemptData), "sha256:"),
		ReviewIntentID: inputs.intent.IntentID, StandingIssuerPolicyID: inputs.standing.PolicyID,
		ReviewPolicyID: policy.PolicyID, ReceiptID: receipt.ReceiptID,
		IssuerPrincipal: automaticReviewPolicyIssuerPrincipal, IssuerKeySHA256: inputs.issuerKeySHA256,
		PolicySignatureSHA256: signatureHash, RelatedIntentID: relatedIntent, Inputs: inputs.digests}
}

func sealAutomaticReviewIssuerDecision(core AutomaticReviewIssuerDecisionCore) (AutomaticReviewIssuerDecision, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return AutomaticReviewIssuerDecision{}, err
	}
	hash := digestBytes(data)
	return AutomaticReviewIssuerDecision{DecisionID: "task-evidence-automatic-review-issuer-decision:" + strings.TrimPrefix(hash, "sha256:"),
		DecisionPayloadSHA256: hash, AutomaticReviewIssuerDecisionCore: core}, nil
}

func validateAutomaticReviewIssuerDecision(decision AutomaticReviewIssuerDecision) error {
	data, _ := json.Marshal(decision.AutomaticReviewIssuerDecisionCore)
	if decision.DecisionPayloadSHA256 != digestBytes(data) ||
		decision.DecisionID != "task-evidence-automatic-review-issuer-decision:"+strings.TrimPrefix(decision.DecisionPayloadSHA256, "sha256:") ||
		decision.SchemaVersion != schemaVersion || decision.DecisionKind != automaticReviewIssuerDecisionKind ||
		decision.Sequence < 1 || !oneOf(decision.State, "intent", "accepted", "rejected") ||
		decision.IssuerPrincipal != automaticReviewPolicyIssuerPrincipal || !validDigest(decision.IssuerKeySHA256) ||
		!validPrefixedHexDigest(decision.AttemptID, "task-evidence-automatic-review-issuer-attempt:") ||
		!validPrefixedHexDigest(decision.ReviewIntentID, "task-evidence-automatic-review-intent:") ||
		!validPrefixedHexDigest(decision.StandingIssuerPolicyID, "task-evidence-automatic-review-issuer-policy:") ||
		!validPrefixedHexDigest(decision.ReviewPolicyID, "task-evidence-automatic-review-policy:") ||
		!validPrefixedHexDigest(decision.ReceiptID, "task-evidence-review:") ||
		!validBoundedString(decision.ReasonCode, 128, false) {
		return errors.New("automatic review issuer decision contract is invalid")
	}
	if _, err := parseCanonicalUTC(decision.DecidedAt); err != nil {
		return err
	}
	for _, digest := range []string{decision.Inputs.RequestDocumentSHA256, decision.Inputs.CandidateDocumentSHA256,
		decision.Inputs.OverlayDocumentSHA256, decision.Inputs.IntentDocumentSHA256,
		decision.Inputs.StandingPolicyDocumentSHA256, decision.Inputs.IssuerTrustSHA256,
		decision.Inputs.ReceiptSignerTrustSHA256} {
		if !validDigest(digest) {
			return errors.New("automatic review issuer decision input digest is invalid")
		}
	}
	if decision.Sequence == 1 {
		if decision.PreviousDecisionID != "" || decision.PreviousDocumentSHA256 != "" {
			return errors.New("automatic review issuer genesis has prior state")
		}
	} else if !validPrefixedHexDigest(decision.PreviousDecisionID, "task-evidence-automatic-review-issuer-decision:") ||
		!validDigest(decision.PreviousDocumentSHA256) {
		return errors.New("automatic review issuer prior link is invalid")
	}
	if decision.State == "intent" && (decision.PolicySignatureSHA256 != "" || decision.RelatedIntentID != "") {
		return errors.New("automatic review issuer intent carries terminal authority")
	}
	if decision.State == "accepted" && (!validDigest(decision.PolicySignatureSHA256) ||
		!validPrefixedHexDigest(decision.RelatedIntentID, "task-evidence-automatic-review-issuer-decision:")) {
		return errors.New("automatic review issuer acceptance is incomplete")
	}
	if decision.State == "rejected" && (decision.PolicySignatureSHA256 != "" ||
		!validPrefixedHexDigest(decision.RelatedIntentID, "task-evidence-automatic-review-issuer-decision:")) {
		return errors.New("automatic review issuer rejection is incomplete")
	}
	return nil
}

func sameAutomaticReviewIssuerAttempt(intent AutomaticReviewIssuerDecision, terminal AutomaticReviewIssuerDecisionCore) bool {
	return intent.AttemptID == terminal.AttemptID && intent.ReviewIntentID == terminal.ReviewIntentID &&
		intent.StandingIssuerPolicyID == terminal.StandingIssuerPolicyID && intent.ReviewPolicyID == terminal.ReviewPolicyID &&
		intent.ReceiptID == terminal.ReceiptID && intent.IssuerPrincipal == terminal.IssuerPrincipal &&
		intent.IssuerKeySHA256 == terminal.IssuerKeySHA256 && reflect.DeepEqual(intent.Inputs, terminal.Inputs)
}

func appendAutomaticReviewIssuerDecision(store *automaticReviewLedgerStore, current *AutomaticReviewIssuerLedgerHead,
	core AutomaticReviewIssuerDecisionCore) (AutomaticReviewIssuerDecision, string, string, error) {
	var zero AutomaticReviewIssuerDecision
	if err := requireAutomaticReviewIssuerLedgerCapacity(current, 1); err != nil {
		return zero, "", "", err
	}
	observed, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
	if err != nil || (current == nil) != (observed == nil) || (current != nil && !reflect.DeepEqual(*current, *observed)) {
		return zero, "", "", errors.New("automatic review issuer append does not extend current verified head")
	}
	if current == nil {
		if core.Sequence != 1 || core.PreviousDecisionID != "" || core.PreviousDocumentSHA256 != "" {
			return zero, "", "", errors.New("automatic review issuer genesis link is invalid")
		}
	} else {
		if core.Sequence != current.Sequence+1 || core.PreviousDecisionID != current.DecisionID ||
			core.PreviousDocumentSHA256 != current.DecisionDocumentSHA256 {
			return zero, "", "", errors.New("automatic review issuer prior link is invalid")
		}
		prior, err := readAutomaticReviewIssuerDecision(store, current.DecisionDocumentSHA256)
		if err != nil {
			return zero, "", "", err
		}
		priorAt, _ := parseCanonicalUTC(prior.DecidedAt)
		coreAt, _ := parseCanonicalUTC(core.DecidedAt)
		if coreAt.Before(priorAt) {
			return zero, "", "", errors.New("automatic review issuer decision time regressed")
		}
		if prior.State == "intent" && core.RelatedIntentID == "" {
			return zero, "", "", errors.New("automatic review issuer cannot bypass an unresolved intent")
		}
	}
	if core.RelatedIntentID != "" {
		intent, _, found, err := findAutomaticReviewIssuerDecisionByID(store, current, core.RelatedIntentID)
		if err != nil || !found || intent.State != "intent" || current == nil || current.DecisionID != intent.DecisionID ||
			!sameAutomaticReviewIssuerAttempt(intent, core) {
			return zero, "", "", errors.New("automatic review issuer terminal does not immediately close exact intent")
		}
	}
	decision, err := sealAutomaticReviewIssuerDecision(core)
	if err != nil || validateAutomaticReviewIssuerDecision(decision) != nil {
		return zero, "", "", errors.New("automatic review issuer decision could not be sealed")
	}
	data, _ := marshalDocument(decision)
	documentHash := digestBytes(data)
	path, err := store.writeImmutable("task-evidence-automatic-review-issuer-decisions", documentHash,
		data, maxAutomaticReviewIssuerDecisionBytes, ".json")
	if err != nil {
		return zero, "", "", err
	}
	headCore := AutomaticReviewIssuerLedgerHeadCore{SchemaVersion: schemaVersion, HeadKind: automaticReviewIssuerLedgerHeadKind,
		Sequence: decision.Sequence, DecisionID: decision.DecisionID, DecisionPayloadSHA256: decision.DecisionPayloadSHA256,
		DecisionDocumentSHA256: documentHash}
	headData, _ := json.Marshal(headCore)
	headHash := digestBytes(headData)
	head := AutomaticReviewIssuerLedgerHead{HeadID: "task-evidence-automatic-review-issuer-head:" + strings.TrimPrefix(headHash, "sha256:"),
		HeadPayloadSHA256: headHash, AutomaticReviewIssuerLedgerHeadCore: headCore}
	serialized, _ := marshalDocument(head)
	if err := writeAtomicAuthorityHead(store, automaticReviewIssuerLedgerHead,
		".task-evidence-automatic-review-issuer-head-", serialized); err != nil {
		return zero, "", "", err
	}
	return decision, documentHash, path, nil
}

func requireAutomaticReviewIssuerLedgerCapacity(head *AutomaticReviewIssuerLedgerHead, required uint64) error {
	sequence := uint64(0)
	if head != nil {
		sequence = head.Sequence
	}
	limit := uint64(maxAutomaticReviewLedgerDepth)
	if sequence > limit || required > limit-sequence {
		return &AutomaticReviewLedgerCapacityError{Sequence: sequence, Limit: limit,
			Remaining: limit - min(sequence, limit), Required: required}
	}
	return nil
}

func readAutomaticReviewIssuerDecision(store *automaticReviewLedgerStore, documentHash string) (AutomaticReviewIssuerDecision, error) {
	var zero AutomaticReviewIssuerDecision
	relative, err := immutableObjectRelative("task-evidence-automatic-review-issuer-decisions", documentHash, ".json")
	if err != nil {
		return zero, err
	}
	data, err := store.readImmutable(filepath.FromSlash(relative), "automatic review issuer decision", maxAutomaticReviewIssuerDecisionBytes)
	if err != nil || digestBytes(data) != documentHash {
		return zero, errors.New("automatic review issuer decision is missing or changed")
	}
	var decision AutomaticReviewIssuerDecision
	if decodeStrictCanonical(data, &decision) != nil || validateAutomaticReviewIssuerDecision(decision) != nil {
		return zero, errors.New("automatic review issuer decision is invalid")
	}
	return decision, nil
}

func findAutomaticReviewIssuerDecisionByID(store *automaticReviewLedgerStore, head *AutomaticReviewIssuerLedgerHead,
	decisionID string) (AutomaticReviewIssuerDecision, string, bool, error) {
	var zero AutomaticReviewIssuerDecision
	if head == nil {
		return zero, "", false, nil
	}
	documentHash := head.DecisionDocumentSHA256
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewIssuerDecision(store, documentHash)
		if err != nil {
			return zero, "", false, err
		}
		if decision.DecisionID == decisionID {
			return decision, documentHash, true, nil
		}
		if decision.Sequence == 1 {
			return zero, "", false, nil
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	return zero, "", false, errors.New("automatic review issuer lookup exceeds ledger bound")
}

func findAutomaticReviewIssuerAcceptedForInputs(store *automaticReviewLedgerStore, head *AutomaticReviewIssuerLedgerHead,
	inputs automaticReviewIssuerInputs) (AutomaticReviewIssuerDecision, AutomaticReviewIssuerDecision, bool, error) {
	var zero AutomaticReviewIssuerDecision
	if head == nil {
		return zero, zero, false, nil
	}
	documentHash := head.DecisionDocumentSHA256
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewIssuerDecision(store, documentHash)
		if err != nil {
			return zero, zero, false, err
		}
		if decision.State == "accepted" && decision.ReviewIntentID == inputs.intent.IntentID &&
			decision.StandingIssuerPolicyID == inputs.standing.PolicyID && reflect.DeepEqual(decision.Inputs, inputs.digests) {
			intent, _, found, findErr := findAutomaticReviewIssuerDecisionByID(store, head, decision.RelatedIntentID)
			if findErr != nil || !found {
				return zero, zero, false, errors.New("accepted automatic review issuer decision lost its intent")
			}
			return decision, intent, true, nil
		}
		if decision.Sequence == 1 {
			return zero, zero, false, nil
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	return zero, zero, false, errors.New("automatic review issuer recovery exceeds ledger bound")
}

func readAndVerifyAutomaticReviewIssuerLedgerBound(store *automaticReviewLedgerStore) (*AutomaticReviewIssuerLedgerHead, error) {
	if _, err := store.root.Lstat(automaticReviewIssuerLedgerHead); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	data, err := store.readImmutable(automaticReviewIssuerLedgerHead, "automatic review issuer ledger head", maxAutomaticReviewIssuerDecisionBytes)
	if err != nil {
		return nil, err
	}
	var head AutomaticReviewIssuerLedgerHead
	if decodeStrictCanonical(data, &head) != nil {
		return nil, errors.New("automatic review issuer ledger head is invalid")
	}
	core, _ := json.Marshal(head.AutomaticReviewIssuerLedgerHeadCore)
	hash := digestBytes(core)
	if head.HeadPayloadSHA256 != hash || head.HeadID != "task-evidence-automatic-review-issuer-head:"+strings.TrimPrefix(hash, "sha256:") ||
		head.SchemaVersion != schemaVersion || head.HeadKind != automaticReviewIssuerLedgerHeadKind || head.Sequence < 1 ||
		!validPrefixedHexDigest(head.DecisionID, "task-evidence-automatic-review-issuer-decision:") ||
		!validDigest(head.DecisionPayloadSHA256) || !validDigest(head.DecisionDocumentSHA256) {
		return nil, errors.New("automatic review issuer ledger head contract is invalid")
	}
	expectedID, expectedPayload, expectedDocument, expectedSequence := head.DecisionID, head.DecisionPayloadSHA256,
		head.DecisionDocumentSHA256, head.Sequence
	pending := map[string][]AutomaticReviewIssuerDecision{}
	var later time.Time
	for depth := 0; ; depth++ {
		if depth >= maxAutomaticReviewLedgerDepth {
			return nil, errors.New("automatic review issuer ledger exceeds traversal bound")
		}
		decision, err := readAutomaticReviewIssuerDecision(store, expectedDocument)
		if err != nil || decision.DecisionID != expectedID || decision.DecisionPayloadSHA256 != expectedPayload ||
			decision.Sequence != expectedSequence {
			return nil, errors.New("automatic review issuer ledger chain is invalid")
		}
		if decision.RelatedIntentID != "" {
			pending[decision.RelatedIntentID] = append(pending[decision.RelatedIntentID], decision)
		}
		if terminals := pending[decision.DecisionID]; len(terminals) != 0 {
			if decision.State != "intent" || len(terminals) != 1 || !sameAutomaticReviewIssuerAttempt(decision, terminals[0].AutomaticReviewIssuerDecisionCore) {
				return nil, errors.New("automatic review issuer intent has an invalid terminal")
			}
			delete(pending, decision.DecisionID)
		}
		at, _ := parseCanonicalUTC(decision.DecidedAt)
		if !later.IsZero() && at.After(later) {
			return nil, errors.New("automatic review issuer ledger chronology regresses")
		}
		later = at
		if expectedSequence == 1 {
			if len(pending) != 0 {
				return nil, errors.New("automatic review issuer terminal has no intent")
			}
			break
		}
		expectedID, expectedDocument, expectedSequence = decision.PreviousDecisionID, decision.PreviousDocumentSHA256, expectedSequence-1
		previous, err := readAutomaticReviewIssuerDecision(store, expectedDocument)
		if err != nil {
			return nil, err
		}
		expectedPayload = previous.DecisionPayloadSHA256
	}
	return &head, nil
}

func validateAutomaticReviewIssuerClock(store *automaticReviewLedgerStore, head *AutomaticReviewIssuerLedgerHead, now time.Time) error {
	if head == nil {
		return nil
	}
	decision, err := readAutomaticReviewIssuerDecision(store, head.DecisionDocumentSHA256)
	if err != nil {
		return err
	}
	decided, _ := parseCanonicalUTC(decision.DecidedAt)
	if now.Before(decided) {
		return errors.New("automatic review issuer clock precedes verified ledger head")
	}
	return nil
}

type automaticReviewIssuerAuthority struct {
	Head                   AutomaticReviewIssuerLedgerHead
	Accepted               AutomaticReviewIssuerDecision
	AcceptedBytes          []byte
	AcceptedDocumentSHA256 string
	Intent                 AutomaticReviewIssuerDecision
	IntentBytes            []byte
	IntentDocumentSHA256   string
	ReceiptIntent          AutomaticReviewReceiptIntent
	ReceiptIntentBytes     []byte
	StandingPolicy         AutomaticReviewIssuerPolicy
	StandingPolicyBytes    []byte
	Anchor                 AutomaticReviewIssuerDecision
	AnchorDocumentSHA256   string
}

func readAutomaticReviewIssuerAuthority(rootPath, acceptedPath, acceptedDocumentSHA256 string,
	policy AutomaticReviewPolicy, receipt ReviewReceipt, policySignatureSHA256 string,
	expectedInputs AutomaticReviewIssuerInputDigests, expectedAnchorDocumentSHA256 string) (automaticReviewIssuerAuthority, error) {
	var result automaticReviewIssuerAuthority
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return result, err
	}
	defer func() { _ = store.root.Close() }()
	lock, err := store.root.OpenFile(automaticReviewLedgerLock, os.O_RDWR, 0)
	if err != nil {
		return result, errors.New("automatic review issuer ledger lock is unavailable")
	}
	defer func() { _ = lock.Close() }()
	lockInfo, lockErr := lock.Stat()
	boundInfo, boundErr := store.root.Lstat(automaticReviewLedgerLock)
	if lockErr != nil || boundErr != nil || !lockInfo.Mode().IsRegular() || !boundInfo.Mode().IsRegular() ||
		lockInfo.Mode().Perm() != 0o600 || boundInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(lockInfo, boundInfo) {
		return result, errors.New("automatic review issuer ledger lock is unsafe")
	}
	if err := syscallFlockShared(lock); err != nil {
		return result, err
	}
	defer syscallFlockUnlock(lock)
	store.lock, store.lockInfo = lock, lockInfo
	head, err := readAndVerifyAutomaticReviewIssuerLedgerBound(store)
	if err != nil || head == nil {
		return result, errors.New("automatic review issuer ledger is empty or invalid")
	}
	if !validDigest(acceptedDocumentSHA256) {
		return result, errors.New("automatic review issuer accepted decision pin is invalid")
	}
	expectedPath := automaticReviewIssuerDecisionPath(store, acceptedDocumentSHA256)
	acceptedAbs, _ := filepath.Abs(acceptedPath)
	if filepath.Clean(acceptedAbs) != filepath.Clean(expectedPath) {
		return result, errors.New("automatic review issuer accepted decision path is not canonical")
	}
	accepted, err := readAutomaticReviewIssuerDecision(store, acceptedDocumentSHA256)
	if err != nil || accepted.State != "accepted" || accepted.ReasonCode != "derived_policy_and_signature_verified" ||
		accepted.ReviewPolicyID != policy.PolicyID ||
		accepted.ReceiptID != receipt.ReceiptID || accepted.StandingIssuerPolicyID != policy.IssuerPolicyID ||
		accepted.PolicySignatureSHA256 != policySignatureSHA256 ||
		accepted.Inputs.StandingPolicyDocumentSHA256 != policy.IssuerPolicyDocumentSHA256 ||
		!reflect.DeepEqual(accepted.Inputs, expectedInputs) {
		return result, errors.New("automatic review issuer accepted decision does not bind exact authorization")
	}
	acceptedRelative, _ := immutableObjectRelative("task-evidence-automatic-review-issuer-decisions",
		acceptedDocumentSHA256, ".json")
	acceptedBytes, err := store.readImmutable(filepath.FromSlash(acceptedRelative),
		"automatic review issuer accepted decision", maxAutomaticReviewIssuerDecisionBytes)
	if err != nil || digestBytes(acceptedBytes) != acceptedDocumentSHA256 {
		return result, errors.New("automatic review issuer accepted decision bytes are missing")
	}
	ancestor, ancestorHash, found, err := findAutomaticReviewIssuerDecisionByID(store, head, accepted.DecisionID)
	if err != nil || !found || ancestorHash != acceptedDocumentSHA256 || !reflect.DeepEqual(ancestor, accepted) {
		return result, errors.New("automatic review issuer accepted decision is outside verified ancestry")
	}
	intent, intentHash, found, err := findAutomaticReviewIssuerDecisionByID(store, head, accepted.RelatedIntentID)
	if err != nil || !found || intent.State != "intent" || intent.ReasonCode != "validated_for_policy_issuance" ||
		accepted.Sequence != intent.Sequence+1 ||
		accepted.PreviousDecisionID != intent.DecisionID || !sameAutomaticReviewIssuerAttempt(intent, accepted.AutomaticReviewIssuerDecisionCore) {
		return result, errors.New("automatic review issuer acceptance lacks exact immediate intent")
	}
	intentRelative, _ := immutableObjectRelative("task-evidence-automatic-review-issuer-decisions", intentHash, ".json")
	intentDecisionBytes, err := store.readImmutable(filepath.FromSlash(intentRelative),
		"automatic review issuer intent decision", maxAutomaticReviewIssuerDecisionBytes)
	if err != nil || digestBytes(intentDecisionBytes) != intentHash {
		return result, errors.New("automatic review issuer intent decision bytes are missing")
	}
	if err := requireSoleAutomaticReviewIssuerTerminal(store, head, intent.DecisionID, accepted.DecisionID); err != nil {
		return result, err
	}
	receiptIntentRelative, _ := immutableObjectRelative("task-evidence-automatic-review-intents",
		accepted.Inputs.IntentDocumentSHA256, ".json")
	intentBytes, err := store.readImmutable(filepath.FromSlash(receiptIntentRelative), "retained automatic review receipt intent",
		maxAutomaticReviewIntentBytes)
	if err != nil || digestBytes(intentBytes) != accepted.Inputs.IntentDocumentSHA256 {
		return result, errors.New("automatic review issuer retained receipt intent is missing or changed")
	}
	var receiptIntent AutomaticReviewReceiptIntent
	if decodeStrictCanonical(intentBytes, &receiptIntent) != nil {
		return result, errors.New("automatic review issuer retained receipt intent is invalid")
	}
	expectedIntent, _ := automaticReviewReceiptIntentFromReceipt(receipt)
	if !reflect.DeepEqual(receiptIntent, expectedIntent) ||
		reviewIntentSHA256(receipt.ReviewReceiptCore) != policy.ReviewIntentSHA256 {
		return result, errors.New("automatic review issuer retained intent differs from finalized receipt")
	}
	standingRelative, _ := immutableObjectRelative("task-evidence-automatic-review-issuer-policies",
		policy.IssuerPolicyDocumentSHA256, ".json")
	standingBytes, err := store.readImmutable(filepath.FromSlash(standingRelative), "retained standing issuer policy",
		maxAutomaticReviewIssuerPolicyBytes)
	var standing AutomaticReviewIssuerPolicy
	if err != nil || digestBytes(standingBytes) != policy.IssuerPolicyDocumentSHA256 ||
		decodeStrictCanonical(standingBytes, &standing) != nil || validateAutomaticReviewIssuerPolicy(standingBytes, standing) != nil ||
		standing.PolicyID != policy.IssuerPolicyID || standing.PolicyPayloadSHA256 != policy.IssuerPolicyPayloadSHA256 ||
		standing.IssuerKeySHA256 != policy.PolicyReviewerKeySHA256 ||
		standing.ReceiptSignerKeySHA256 != policy.SignerKeySHA256 {
		return result, errors.New("automatic review issuer standing authority ancestry is invalid")
	}
	signatureRelative, err := immutableObjectRelative("task-evidence-automatic-review-policy-signatures",
		policySignatureSHA256, ".sshsig")
	if err != nil {
		return result, err
	}
	publishedSignature, err := store.readImmutable(filepath.FromSlash(signatureRelative), "automatic review issued policy signature",
		maxReviewSignatureBytes)
	if err != nil || digestBytes(publishedSignature) != policySignatureSHA256 {
		return result, errors.New("automatic review issuer accepted authority signature is not published")
	}
	anchorDocumentSHA256 := head.DecisionDocumentSHA256
	if expectedAnchorDocumentSHA256 != "" {
		if !validDigest(expectedAnchorDocumentSHA256) {
			return result, errors.New("automatic review issuer ledger anchor pin is invalid")
		}
		anchorDocumentSHA256 = expectedAnchorDocumentSHA256
	}
	anchor, err := readAutomaticReviewIssuerDecision(store, anchorDocumentSHA256)
	if err != nil {
		return result, err
	}
	anchorAncestor, anchorHash, found, err := findAutomaticReviewIssuerDecisionByID(store, head, anchor.DecisionID)
	if err != nil || !found || anchorHash != anchorDocumentSHA256 || !reflect.DeepEqual(anchorAncestor, anchor) {
		return result, errors.New("automatic review issuer ledger anchor is outside current ancestry")
	}
	result = automaticReviewIssuerAuthority{Head: *head, Accepted: accepted, AcceptedBytes: acceptedBytes,
		AcceptedDocumentSHA256: acceptedDocumentSHA256, Intent: intent, IntentBytes: intentDecisionBytes,
		IntentDocumentSHA256: intentHash, ReceiptIntent: receiptIntent, ReceiptIntentBytes: intentBytes,
		StandingPolicy: standing, StandingPolicyBytes: standingBytes,
		Anchor: anchor, AnchorDocumentSHA256: anchorDocumentSHA256}
	return result, store.verify()
}

func requireSoleAutomaticReviewIssuerTerminal(store *automaticReviewLedgerStore, head *AutomaticReviewIssuerLedgerHead,
	intentID, acceptedID string) error {
	count := 0
	documentHash := head.DecisionDocumentSHA256
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewIssuerDecision(store, documentHash)
		if err != nil {
			return err
		}
		if decision.RelatedIntentID == intentID {
			count++
			if decision.DecisionID != acceptedID || decision.State != "accepted" {
				return errors.New("automatic review issuer intent has a conflicting terminal")
			}
		}
		if decision.Sequence == 1 {
			break
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	if count != 1 {
		return errors.New("automatic review issuer intent lacks one exact accepted terminal")
	}
	return nil
}

func validateRetainedAutomaticReviewIssuerAuthority(admission ReviewAdmission, policy AutomaticReviewPolicy,
	receipt ReviewReceipt, policySignatureSHA256 string, expectedInputs AutomaticReviewIssuerInputDigests,
	standingBytes, receiptIntentBytes, acceptedBytes, intentBytes []byte,
	receiptSignerDecision AutomaticReviewDecision) error {
	var standing AutomaticReviewIssuerPolicy
	if decodeStrictCanonical(standingBytes, &standing) != nil ||
		validateAutomaticReviewIssuerPolicy(standingBytes, standing) != nil ||
		digestBytes(standingBytes) != admission.AutomaticReviewIssuerPolicyDocumentSHA256 ||
		standing.PolicyID != admission.AutomaticReviewIssuerPolicyID ||
		standing.PolicyPayloadSHA256 != admission.AutomaticReviewIssuerPolicyPayloadSHA256 ||
		standing.PolicyID != policy.IssuerPolicyID ||
		standing.PolicyPayloadSHA256 != policy.IssuerPolicyPayloadSHA256 ||
		standing.IssuerKeySHA256 != policy.PolicyReviewerKeySHA256 ||
		standing.ReceiptSignerKeySHA256 != policy.SignerKeySHA256 {
		return errors.New("retained automatic review issuer standing policy is invalid")
	}
	var receiptIntent AutomaticReviewReceiptIntent
	expectedReceiptIntent, _ := automaticReviewReceiptIntentFromReceipt(receipt)
	if decodeStrictCanonical(receiptIntentBytes, &receiptIntent) != nil ||
		digestBytes(receiptIntentBytes) != admission.AutomaticReviewReceiptIntentDocumentSHA256 ||
		receiptIntent.IntentID != admission.AutomaticReviewReceiptIntentID ||
		receiptIntent.IntentPayloadSHA256 != admission.AutomaticReviewReceiptIntentPayloadSHA256 ||
		!reflect.DeepEqual(receiptIntent, expectedReceiptIntent) {
		return errors.New("retained automatic review receipt intent is invalid")
	}
	var accepted AutomaticReviewIssuerDecision
	if decodeStrictCanonical(acceptedBytes, &accepted) != nil || validateAutomaticReviewIssuerDecision(accepted) != nil ||
		digestBytes(acceptedBytes) != admission.AutomaticReviewIssuerDecisionDocumentSHA256 ||
		accepted.DecisionID != admission.AutomaticReviewIssuerDecisionID ||
		accepted.DecisionPayloadSHA256 != admission.AutomaticReviewIssuerDecisionPayloadSHA256 ||
		accepted.Sequence != admission.AutomaticReviewIssuerDecisionSequence || accepted.State != "accepted" ||
		accepted.ReasonCode != "derived_policy_and_signature_verified" ||
		accepted.ReviewPolicyID != policy.PolicyID || accepted.ReceiptID != receipt.ReceiptID ||
		accepted.StandingIssuerPolicyID != standing.PolicyID || accepted.PolicySignatureSHA256 != policySignatureSHA256 ||
		!reflect.DeepEqual(accepted.Inputs, expectedInputs) {
		return errors.New("retained automatic review issuer accepted decision is invalid")
	}
	var intent AutomaticReviewIssuerDecision
	if decodeStrictCanonical(intentBytes, &intent) != nil || validateAutomaticReviewIssuerDecision(intent) != nil ||
		digestBytes(intentBytes) != admission.AutomaticReviewIssuerIntentDocumentSHA256 ||
		intent.DecisionID != admission.AutomaticReviewIssuerIntentID ||
		intent.DecisionPayloadSHA256 != admission.AutomaticReviewIssuerIntentPayloadSHA256 ||
		intent.Sequence != admission.AutomaticReviewIssuerIntentSequence || intent.State != "intent" ||
		intent.ReasonCode != "validated_for_policy_issuance" || accepted.RelatedIntentID != intent.DecisionID ||
		accepted.PreviousDecisionID != intent.DecisionID ||
		accepted.PreviousDocumentSHA256 != admission.AutomaticReviewIssuerIntentDocumentSHA256 ||
		accepted.Sequence != intent.Sequence+1 || !sameAutomaticReviewIssuerAttempt(intent, accepted.AutomaticReviewIssuerDecisionCore) {
		return errors.New("retained automatic review issuer intent is invalid")
	}
	if receiptSignerDecision.IssuerDecisionID != accepted.DecisionID ||
		receiptSignerDecision.IssuerDecisionPayloadSHA256 != accepted.DecisionPayloadSHA256 ||
		receiptSignerDecision.Inputs.IssuerDecisionDocumentSHA256 != admission.AutomaticReviewIssuerDecisionDocumentSHA256 ||
		receiptSignerDecision.IssuerLedgerAnchorID != admission.AutomaticReviewIssuerLedgerAnchorDecisionID ||
		receiptSignerDecision.IssuerLedgerAnchorPayloadSHA256 != admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256 ||
		receiptSignerDecision.Inputs.IssuerLedgerAnchorSHA256 != admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256 ||
		receiptSignerDecision.IssuerLedgerHeadID != admission.AutomaticReviewIssuerLedgerAnchorHeadID ||
		receiptSignerDecision.IssuerLedgerHeadPayloadSHA256 != admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256 ||
		receiptSignerDecision.IssuerLedgerHeadSequence != admission.AutomaticReviewIssuerLedgerAnchorSequence {
		return errors.New("receipt-signer decision does not bind retained issuer ancestry")
	}
	headCore := AutomaticReviewIssuerLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewIssuerLedgerHeadKind,
		Sequence:               admission.AutomaticReviewIssuerLedgerAnchorSequence,
		DecisionID:             admission.AutomaticReviewIssuerLedgerAnchorDecisionID,
		DecisionPayloadSHA256:  admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256,
		DecisionDocumentSHA256: admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256,
	}
	headCoreBytes, _ := json.Marshal(headCore)
	headPayload := digestBytes(headCoreBytes)
	head := AutomaticReviewIssuerLedgerHead{
		HeadID:            "task-evidence-automatic-review-issuer-head:" + strings.TrimPrefix(headPayload, "sha256:"),
		HeadPayloadSHA256: headPayload, AutomaticReviewIssuerLedgerHeadCore: headCore,
	}
	headBytes, _ := marshalDocument(head)
	if admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256 != headPayload ||
		admission.AutomaticReviewIssuerLedgerAnchorHeadID != head.HeadID ||
		digestBytes(headBytes) != receiptSignerDecision.Inputs.IssuerLedgerHeadDocumentSHA256 ||
		admission.AutomaticReviewIssuerLedgerAnchorSequence < accepted.Sequence {
		return errors.New("retained automatic review issuer ledger head anchor is invalid")
	}
	return nil
}

// Kept tiny so the issuer authority reader does not expose another mutation
// helper while still using the same advisory lock discipline as the signer.
func syscallFlockShared(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_SH)
}

func syscallFlockUnlock(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}

func writeAtomicAuthorityHead(store *automaticReviewLedgerStore, name, temporaryPrefix string, data []byte) error {
	if err := store.verify(); err != nil {
		return err
	}
	if info, err := store.root.Lstat(name); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("authority ledger head is unsafe")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	temporary := temporaryPrefix + hex.EncodeToString(random) + ".tmp"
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
		return errors.New("authority ledger head staging write failed")
	}
	if err := file.Chmod(0o444); err != nil || file.Sync() != nil || file.Close() != nil {
		return errors.New("authority ledger head staging sync failed")
	}
	if err := store.root.Rename(temporary, name); err != nil {
		return err
	}
	cleanup = false
	if err := syncRootDirectory(store.root, "."); err != nil {
		return err
	}
	committed, _, err := readRootImmutableObject(store.root, name, maxAutomaticReviewIssuerDecisionBytes)
	if err != nil || !bytes.Equal(committed, data) {
		return errors.New("authority ledger head verification failed")
	}
	return store.verify()
}
