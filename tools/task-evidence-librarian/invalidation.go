package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

type impactScanResult struct {
	Impacted []ImpactedEvidencePack
	Metrics  ImpactTraversalMetrics
}

type impactClosureBinding struct {
	PackID             string `json:"pack_id"`
	PackDocumentSHA256 string `json:"pack_document_sha256"`
	PackDocumentBytes  int64  `json:"pack_document_bytes"`
}

type impactPackAncestry struct {
	Manifest TaskEvidenceManifest
	Receipt  ReviewReceipt
}

func AssessEvidenceImpact(config ImpactConfig) (ImpactResult, error) {
	var zero ImpactResult
	if err := validateImpactConfig(config); err != nil {
		return zero, err
	}
	revocationPolicyBytes, err := readStableFile(config.ExternalRevocationAllowedSignersPath,
		"external revocation allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if _, err := validateAllowedSignersPolicyDocument(revocationPolicyBytes, ""); err != nil {
		return zero, fmt.Errorf("external revocation allowed signers: %w", err)
	}
	requestBytes, err := readStableFile(config.RequestPath, "impact request", maxImpactRequestBytes)
	if err != nil {
		return zero, err
	}
	var request ImpactAssessmentRequest
	if err := decodeStrictCanonical(requestBytes, &request); err != nil {
		return zero, fmt.Errorf("impact request: %w", err)
	}
	if err := validateImpactRequest(request); err != nil {
		return zero, fmt.Errorf("impact request: %w", err)
	}

	manifestBytes, err := hashPinnedFile(config.TaskManifestPath, "task evidence manifest",
		config.TaskManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return zero, err
	}
	immutableManifestBytes, err := readImmutableObject(config.TaskManifestPath, "task evidence manifest", maxTaskManifestBytes)
	if err != nil || !reflect.DeepEqual(immutableManifestBytes, manifestBytes) {
		return zero, errors.New("task evidence manifest is not an exact immutable object")
	}
	var manifest TaskEvidenceManifest
	if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
		return zero, fmt.Errorf("task evidence manifest: %w", err)
	}
	if err := validateTaskEvidenceManifest(manifest); err != nil {
		return zero, fmt.Errorf("task evidence manifest: %w", err)
	}
	expectedManifestRelative, _ := immutableObjectRelative("task-evidence-manifests", manifest.ManifestHash, ".json")
	manifestRelative, err := filepath.Rel(config.TaskManifestStoreRoot, config.TaskManifestPath)
	if err != nil || filepath.ToSlash(manifestRelative) != expectedManifestRelative {
		return zero, errors.New("task evidence manifest is not at its canonical content-addressed path")
	}
	if request.TaskEvidenceManifestID != manifest.ManifestID ||
		request.TaskEvidenceManifestHash != manifest.ManifestHash ||
		request.TaskEvidenceManifestDocumentSHA256 != config.TaskManifestDocumentSHA256 {
		return zero, errors.New("impact request does not bind the exact task evidence manifest")
	}
	receipt, err := validateReviewedManifestReference(
		config.TaskManifestStoreRoot,
		config.ExternalAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
		manifest,
	)
	if err != nil {
		return zero, fmt.Errorf("reviewed manifest reference: %w", err)
	}
	assessedAt, _ := parseCanonicalUTC(request.AssessedAt)
	reviewedAt, _ := parseCanonicalUTC(receipt.ReviewedAt)
	if assessedAt.Before(reviewedAt) {
		return zero, errors.New("impact assessment predates the reviewed manifest authority")
	}
	if err := validateChangesAgainstReference(request.Changes, manifest, receipt); err != nil {
		return zero, err
	}
	firstRevocations, err := scanPostReviewRevocationRegistry(config, request.AssessedAt)
	if err != nil {
		return zero, err
	}

	referenceReasons, err := assessReferenceState(config.EvidenceStoreRoot, request, manifest, receipt,
		config.TaskManifestDocumentSHA256, firstRevocations.ByAncestry)
	if err != nil {
		return zero, err
	}
	firstScan, err := scanEvidencePackImpact(config, request, manifest, receipt, firstRevocations.ByAncestry)
	if err != nil {
		return zero, err
	}
	if len(referenceReasons)+firstScan.Metrics.ImpactReasonCount > request.Budgets.MaximumImpactReasons {
		return zero, errors.New("impact closure exceeds its reason budget")
	}
	firstScan.Metrics.ImpactReasonCount += len(referenceReasons)

	if err := revalidateImpactInputs(config, requestBytes, manifestBytes, revocationPolicyBytes, manifest, receipt); err != nil {
		return zero, err
	}
	secondRevocations, err := scanPostReviewRevocationRegistry(config, request.AssessedAt)
	if err != nil {
		return zero, err
	}
	secondReferenceReasons, err := assessReferenceState(config.EvidenceStoreRoot, request, manifest, receipt,
		config.TaskManifestDocumentSHA256, secondRevocations.ByAncestry)
	if err != nil {
		return zero, err
	}
	secondScan, err := scanEvidencePackImpact(config, request, manifest, receipt, secondRevocations.ByAncestry)
	if err != nil {
		return zero, err
	}
	secondScan.Metrics.ImpactReasonCount += len(secondReferenceReasons)
	if !revocationScansEqual(firstRevocations, secondRevocations) ||
		!reflect.DeepEqual(referenceReasons, secondReferenceReasons) || !reflect.DeepEqual(firstScan, secondScan) {
		return zero, errors.New("reviewed evidence or evidence-pack closure changed during impact assessment")
	}

	impacted := len(referenceReasons) > 0 || len(firstScan.Impacted) > 0
	state := "clear"
	referenceState := "active"
	changeAuthority := "state_derived_only"
	if len(request.Changes) > 0 {
		changeAuthority = "caller_declared_hash_references_only"
	}
	if impacted {
		state = "impact_detected"
		referenceState = "invalidated"
	}
	core := ImpactManifestCore{
		SchemaVersion: schemaVersion, ManifestKind: "task_evidence_impact_manifest",
		State: state, AuthorityState: "reviewed_reference_verified", ChangeAuthorityState: changeAuthority,
		ClosureState: "bounded_complete", ReferenceState: referenceState,
		CurrentProjectionEligible: !impacted, HistoricalDeletionEligible: false, RebuildRequired: impacted,
		ImpactRequestID: request.ImpactRequestID, ImpactRequestPayloadSHA256: request.ImpactRequestPayloadSHA256,
		ImpactRequestDocumentSHA256: digestBytes(requestBytes),
		TaskEvidenceManifestID:      manifest.ManifestID, TaskEvidenceManifestHash: manifest.ManifestHash,
		TaskEvidenceManifestDocumentSHA256: config.TaskManifestDocumentSHA256,
		ReviewReceiptID:                    receipt.ReceiptID, ReviewTrustPolicySHA256: manifest.ReviewAdmission.TrustPolicySHA256,
		RevocationTrustPolicySHA256: digestBytes(revocationPolicyBytes),
		RevocationRegistry:          firstRevocations.Metrics,
		CompilerVersion:             impactCompilerVersion, AssessedAt: request.AssessedAt, TimeSource: "explicit_assessment_time",
		ReferenceReasons: referenceReasons, ImpactedPacks: firstScan.Impacted,
		Traversal: firstScan.Metrics, Budgets: request.Budgets,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return zero, err
	}
	payloadHash := digestBytes(coreBytes)
	impact := ImpactManifest{
		ImpactManifestID:            "impact-manifest:" + strings.TrimPrefix(payloadHash, "sha256:"),
		ImpactManifestPayloadSHA256: payloadHash,
		ImpactManifestCore:          core,
	}
	if err := validateImpactManifest(impact, request); err != nil {
		return zero, fmt.Errorf("generated impact manifest: %w", err)
	}
	document, err := marshalDocument(impact)
	if err != nil {
		return zero, err
	}
	if len(document) > request.Budgets.MaximumManifestBytes {
		return zero, errors.New("impact manifest exceeds its request byte budget")
	}
	if err := revalidateImpactInputs(config, requestBytes, manifestBytes, revocationPolicyBytes, manifest, receipt); err != nil {
		return zero, err
	}
	manifestPath, err := writeImmutableImpactManifest(config.OutputStoreRoot, payloadHash, document)
	if err != nil {
		return zero, err
	}
	return ImpactResult{Manifest: impact, ManifestPath: manifestPath, ManifestDocumentSHA256: digestBytes(document)}, nil
}

func assessReferenceState(
	evidenceStoreRoot string,
	request ImpactAssessmentRequest,
	manifest TaskEvidenceManifest,
	receipt ReviewReceipt,
	manifestDocumentSHA256 string,
	revocations map[string]verifiedPostReviewRevocation,
) ([]ImpactReason, error) {
	assessedAt, _ := parseCanonicalUTC(request.AssessedAt)
	reasons := make([]ImpactReason, 0, len(request.Changes)+len(manifest.SourceLinks)+2)
	for _, change := range request.Changes {
		effectiveAt, _ := parseCanonicalUTC(change.EffectiveAt)
		if !effectiveAt.After(assessedAt) {
			reasons = append(reasons, reasonFromChange(change))
		}
	}
	expiresAt, _ := parseCanonicalUTC(receipt.ExpiresAt)
	if !expiresAt.After(assessedAt) {
		reasons = append(reasons, ImpactReason{
			ReasonCode: "review_expired", TargetKind: "review_receipt", TargetID: receipt.ReceiptID,
			EffectiveAt: receipt.ExpiresAt, Origin: "reference_state", ObservedState: "expired",
		})
	}
	if receipt.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(receipt.RevokedAt)
		if !revokedAt.After(assessedAt) {
			reasons = append(reasons, ImpactReason{
				ReasonCode: "review_revoked", TargetKind: "review_receipt", TargetID: receipt.ReceiptID,
				EffectiveAt: receipt.RevokedAt, Origin: "reference_state", ObservedState: "revoked",
			})
		}
	}
	key := revocationAncestryKey(manifest.ManifestID, manifest.ManifestHash, manifestDocumentSHA256, receipt.ReceiptID)
	if revocation, exists := revocations[key]; exists {
		reasons = append(reasons, postReviewRevocationReason(revocation))
	}
	for _, link := range manifest.SourceLinks {
		freshUntil, _ := parseCanonicalUTC(link.FreshUntil)
		if !freshUntil.After(assessedAt) {
			reasons = append(reasons, ImpactReason{
				ReasonCode: "freshness_expired", TargetKind: "source_link_id", TargetID: link.SourceLinkID,
				EffectiveAt: link.FreshUntil, Origin: "reference_state", ObservedState: "stale",
			})
		}
	}
	evidenceReasons := inspectReviewedEvidenceReference(evidenceStoreRoot, request.AssessedAt, manifest)
	reasons = append(reasons, evidenceReasons...)
	return sortCompactImpactReasons(reasons), nil
}

func inspectReviewedEvidenceReference(evidenceStoreRoot, assessedAt string, manifest TaskEvidenceManifest) []ImpactReason {
	evidenceHash := strings.TrimPrefix(manifest.EvidenceGeneration, "evidence-manifest:")
	evidencePath, err := immutableObjectPath(evidenceStoreRoot, "evidence-manifests", evidenceHash, ".json")
	if err != nil {
		return []ImpactReason{missingEvidenceReason("evidence_manifest", manifest.EvidenceGeneration, assessedAt, "invalid")}
	}
	evidenceBytes, err := readImmutableObject(evidencePath, "normalized evidence manifest", maxEvidenceManifestBytes)
	if err != nil {
		return []ImpactReason{missingEvidenceReason("evidence_manifest", manifest.EvidenceGeneration, assessedAt, "missing_or_invalid")}
	}
	var evidenceManifest normalizedEvidenceManifest
	if err := decodeStrictCanonical(evidenceBytes, &evidenceManifest); err != nil {
		return []ImpactReason{missingEvidenceReason("evidence_manifest", manifest.EvidenceGeneration, assessedAt, "missing_or_invalid")}
	}
	bindings, err := validateNormalizedEvidenceManifest(evidenceManifest)
	if err != nil || evidenceManifest.ManifestID != manifest.EvidenceGeneration {
		return []ImpactReason{missingEvidenceReason("evidence_manifest", manifest.EvidenceGeneration, assessedAt, "missing_or_invalid")}
	}
	reasons := make([]ImpactReason, 0)
	checkedPayloads := map[string]struct{}{}
	for _, link := range manifest.SourceLinks {
		binding, exists := bindings[link.EvidenceID]
		if !exists || validateSourceLinkEvidenceBinding(link, evidenceManifest, binding) != nil {
			reasons = append(reasons, missingEvidenceReason("evidence_id", link.EvidenceID, assessedAt, "missing_or_invalid"))
			continue
		}
		if _, checked := checkedPayloads[binding.Span.PayloadSHA256]; checked {
			continue
		}
		checkedPayloads[binding.Span.PayloadSHA256] = struct{}{}
		if inspectPayloadState(evidenceStoreRoot, EvidencePackPayload{
			PayloadSHA256: binding.Span.PayloadSHA256, PayloadObjectPath: binding.Span.ObjectPath,
			PayloadByteSize: binding.Span.ByteSize,
		}) != "present_verified" {
			reasons = append(reasons, missingEvidenceReason("normalized_payload", binding.Span.PayloadSHA256, assessedAt, "missing_or_invalid"))
		}
	}
	return sortCompactImpactReasons(reasons)
}

func scanEvidencePackImpact(
	config ImpactConfig,
	request ImpactAssessmentRequest,
	referenceManifest TaskEvidenceManifest,
	receipt ReviewReceipt,
	revocations map[string]verifiedPostReviewRevocation,
) (impactScanResult, error) {
	var result impactScanResult
	closure := make([]impactClosureBinding, 0)
	ancestryByBinding := map[string]impactPackAncestry{
		impactPackAncestryKey(referenceManifest.ManifestID, referenceManifest.ManifestHash,
			request.TaskEvidenceManifestDocumentSHA256): {Manifest: referenceManifest, Receipt: receipt},
	}
	collection := filepath.Join(config.OutputStoreRoot, "evidence-packs")
	info, err := os.Lstat(collection)
	if errors.Is(err, fs.ErrNotExist) {
		result.Metrics.ScannedClosureSHA256 = impactClosureSHA256(closure)
		return result, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return result, errors.New("evidence-pack collection is not a safe directory")
	}
	if err := validateNoSymlinkPath(collection); err != nil {
		return result, err
	}
	result.Metrics.TraversalEntryCount = 1
	rootEntries, err := readBoundedDirectoryEntries(collection, request.Budgets.MaximumTraversalEntries-1)
	if err != nil {
		return impactScanResult{}, err
	}
	if len(rootEntries) == 0 {
		result.Metrics.ScannedClosureSHA256 = impactClosureSHA256(closure)
		return result, nil
	}
	if len(rootEntries) != 1 || rootEntries[0].Name() != "sha256" || !rootEntries[0].IsDir() {
		return impactScanResult{}, errors.New("evidence-pack traversal encountered a non-canonical root entry")
	}
	if err := addTraversalEntry(&result.Metrics, request.Budgets, 1); err != nil {
		return impactScanResult{}, err
	}
	shaRoot := filepath.Join(collection, "sha256")
	prefixEntries, err := readBoundedDirectoryEntries(shaRoot,
		request.Budgets.MaximumTraversalEntries-result.Metrics.TraversalEntryCount)
	if err != nil {
		return impactScanResult{}, err
	}
	for _, prefixEntry := range prefixEntries {
		if err := addTraversalEntry(&result.Metrics, request.Budgets, 2); err != nil {
			return impactScanResult{}, err
		}
		if !prefixEntry.IsDir() || !validHexPrefix(prefixEntry.Name()) {
			return impactScanResult{}, errors.New("evidence-pack traversal encountered a non-canonical prefix directory")
		}
		prefixPath := filepath.Join(shaRoot, prefixEntry.Name())
		objectEntries, err := readBoundedDirectoryEntries(prefixPath,
			request.Budgets.MaximumTraversalEntries-result.Metrics.TraversalEntryCount)
		if err != nil {
			return impactScanResult{}, err
		}
		for _, objectEntry := range objectEntries {
			if err := addTraversalEntry(&result.Metrics, request.Budgets, 3); err != nil {
				return impactScanResult{}, err
			}
			if objectEntry.IsDir() || objectEntry.Type()&os.ModeSymlink != 0 {
				return impactScanResult{}, errors.New("evidence-pack traversal encountered a non-canonical object")
			}
			relative := filepath.ToSlash(filepath.Join("sha256", prefixEntry.Name(), objectEntry.Name()))
			hexDigest, canonical := evidencePackFilenameDigest(relative)
			entryInfo, infoErr := objectEntry.Info()
			if infoErr != nil || !canonical || !entryInfo.Mode().IsRegular() || entryInfo.Mode().Perm() != 0o444 ||
				entryInfo.Size() < 1 || entryInfo.Size() > maxEvidencePackBytes {
				return impactScanResult{}, errors.New("evidence-pack traversal encountered an invalid object identity, mode or size")
			}
			result.Metrics.ScannedPackCount++
			result.Metrics.ScannedPackBytes += entryInfo.Size()
			if result.Metrics.ScannedPackCount > request.Budgets.MaximumPackCount ||
				result.Metrics.ScannedPackBytes > request.Budgets.MaximumPackBytes {
				return impactScanResult{}, errors.New("evidence-pack traversal exceeds its pack count or byte budget")
			}
			path := filepath.Join(prefixPath, objectEntry.Name())
			packBytes, readErr := readImmutableObject(path, "evidence pack", maxEvidencePackBytes)
			if readErr != nil {
				return impactScanResult{}, readErr
			}
			var pack EvidencePack
			if err := decodeStrictCanonical(packBytes, &pack); err != nil {
				return impactScanResult{}, fmt.Errorf("evidence pack %s: %w", relative, err)
			}
			if err := validateEvidencePack(pack); err != nil {
				return impactScanResult{}, fmt.Errorf("evidence pack %s: %w", relative, err)
			}
			if pack.PackPayloadSHA256 != "sha256:"+hexDigest {
				return impactScanResult{}, errors.New("evidence-pack object path does not match its payload identity")
			}
			closure = append(closure, impactClosureBinding{
				PackID: pack.PackID, PackDocumentSHA256: digestBytes(packBytes), PackDocumentBytes: int64(len(packBytes)),
			})
			if pack.TaskEvidenceManifestID == referenceManifest.ManifestID &&
				(pack.TaskEvidenceManifestHash != referenceManifest.ManifestHash ||
					pack.TaskEvidenceManifestDocumentSHA256 != request.TaskEvidenceManifestDocumentSHA256) {
				return impactScanResult{}, errors.New("evidence pack has a conflicting binding for the reviewed reference manifest")
			}
			ancestryKey := impactPackAncestryKey(pack.TaskEvidenceManifestID, pack.TaskEvidenceManifestHash,
				pack.TaskEvidenceManifestDocumentSHA256)
			ancestry, exists := ancestryByBinding[ancestryKey]
			if !exists {
				ancestry, err = loadImpactPackAncestry(config.TaskManifestStoreRoot,
					config.ExternalAllowedSignersPath, pack)
				if err != nil {
					return impactScanResult{}, fmt.Errorf("evidence pack %s reviewed ancestry: %w", relative, err)
				}
				ancestryByBinding[ancestryKey] = ancestry
			}
			if err := validateImpactPackManifestBinding(pack, ancestry.Manifest, ancestry.Receipt, request.AssessedAt); err != nil {
				return impactScanResult{}, fmt.Errorf("evidence pack %s reviewed ancestry: %w", relative, err)
			}
			reasons := assessPackReasons(pack, config.EvidenceStoreRoot, request, ancestry.Receipt, revocations)
			if len(reasons) == 0 {
				continue
			}
			result.Metrics.ImpactReasonCount += len(reasons)
			if result.Metrics.ImpactReasonCount > request.Budgets.MaximumImpactReasons {
				return impactScanResult{}, errors.New("evidence-pack impact exceeds its reason budget")
			}
			result.Metrics.ImpactedPackBytes += int64(len(packBytes))
			result.Impacted = append(result.Impacted, ImpactedEvidencePack{
				PackID: pack.PackID, PackPayloadSHA256: pack.PackPayloadSHA256,
				PackDocumentSHA256: digestBytes(packBytes), PackDocumentBytes: int64(len(packBytes)),
				TaskEvidenceManifestID:             pack.TaskEvidenceManifestID,
				TaskEvidenceManifestHash:           pack.TaskEvidenceManifestHash,
				TaskEvidenceManifestDocumentSHA256: pack.TaskEvidenceManifestDocumentSHA256,
				Reasons:                            reasons,
				Rebuild: ImpactRebuildContract{
					HistoricalPackState: "retained_immutable", CurrentProjectionAction: "quarantine_required",
					SupersessionState: "pending_immutable_successor", RebuildState: "required",
					RequiredSuccessorAuthority: "new_reviewed_manifest_and_evaluated_current_materialization",
				},
			})
		}
	}
	sort.Slice(result.Impacted, func(first, second int) bool { return result.Impacted[first].PackID < result.Impacted[second].PackID })
	sort.Slice(closure, func(first, second int) bool { return closure[first].PackID < closure[second].PackID })
	result.Metrics.ScannedClosureSHA256 = impactClosureSHA256(closure)
	result.Metrics.ImpactedPackCount = len(result.Impacted)
	result.Metrics.UnaffectedPackCount = result.Metrics.ScannedPackCount - result.Metrics.ImpactedPackCount
	return result, nil
}

func impactPackAncestryKey(manifestID, manifestHash, documentSHA256 string) string {
	return manifestID + "\x00" + manifestHash + "\x00" + documentSHA256
}

func loadImpactPackAncestry(
	taskManifestStoreRoot string,
	externalAllowedSignersPath string,
	pack EvidencePack,
) (impactPackAncestry, error) {
	var zero impactPackAncestry
	manifestPath, err := immutableObjectPath(taskManifestStoreRoot, "task-evidence-manifests",
		pack.TaskEvidenceManifestHash, ".json")
	if err != nil {
		return zero, err
	}
	manifestBytes, err := readImmutableObject(manifestPath, "evidence pack task evidence manifest", maxTaskManifestBytes)
	if err != nil {
		return zero, err
	}
	if digestBytes(manifestBytes) != pack.TaskEvidenceManifestDocumentSHA256 {
		return zero, errors.New("task evidence manifest document differs from the pack binding")
	}
	var manifest TaskEvidenceManifest
	if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
		return zero, fmt.Errorf("task evidence manifest: %w", err)
	}
	if err := validateTaskEvidenceManifest(manifest); err != nil {
		return zero, fmt.Errorf("task evidence manifest: %w", err)
	}
	if manifest.ManifestID != pack.TaskEvidenceManifestID || manifest.ManifestHash != pack.TaskEvidenceManifestHash {
		return zero, errors.New("task evidence manifest identity differs from the pack binding")
	}
	receipt, err := validateReviewedManifestReference(taskManifestStoreRoot, externalAllowedSignersPath, "", manifest)
	if err != nil {
		return zero, err
	}
	return impactPackAncestry{Manifest: manifest, Receipt: receipt}, nil
}

func impactClosureSHA256(bindings []impactClosureBinding) string {
	data, _ := json.Marshal(bindings)
	return digestBytes(data)
}

func readBoundedDirectoryEntries(directory string, maximum int) ([]fs.DirEntry, error) {
	if maximum < 0 || maximum > maxImpactTraversalEntries {
		return nil, errors.New("evidence-pack directory read bound is invalid")
	}
	cleanDirectory := filepath.Clean(directory)
	if cleanDirectory != directory || !filepath.IsAbs(cleanDirectory) {
		return nil, errors.New("evidence-pack traversal directory must be absolute and clean")
	}
	if err := validateNoSymlinkPath(cleanDirectory); err != nil {
		return nil, err
	}
	before, err := os.Lstat(cleanDirectory)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
		return nil, errors.New("evidence-pack traversal directory is unsafe")
	}
	handle, err := os.Open(cleanDirectory)
	if err != nil {
		return nil, err
	}
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(before, opened) {
		_ = handle.Close()
		return nil, errors.New("evidence-pack traversal directory changed before read")
	}
	entries, readErr := handle.ReadDir(maximum + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		_ = handle.Close()
		return nil, readErr
	}
	if len(entries) > maximum {
		_ = handle.Close()
		return nil, errors.New("evidence-pack traversal exceeds its entry budget")
	}
	more, moreErr := handle.ReadDir(1)
	afterHandle, handleStatErr := handle.Stat()
	afterPath, pathStatErr := os.Lstat(cleanDirectory)
	closeErr := handle.Close()
	if len(more) != 0 || (moreErr != nil && !errors.Is(moreErr, io.EOF)) || handleStatErr != nil ||
		pathStatErr != nil || closeErr != nil || !os.SameFile(opened, afterHandle) ||
		!os.SameFile(afterHandle, afterPath) || afterPath.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("evidence-pack traversal directory changed or exceeded its bound during read")
	}
	sort.Slice(entries, func(first, second int) bool { return entries[first].Name() < entries[second].Name() })
	return entries, nil
}

func addTraversalEntry(metrics *ImpactTraversalMetrics, budgets ImpactTraversalBudget, depth int) error {
	metrics.TraversalEntryCount++
	if metrics.TraversalEntryCount > budgets.MaximumTraversalEntries {
		return errors.New("evidence-pack traversal exceeds its entry budget")
	}
	if depth > budgets.MaximumTraversalDepth {
		return errors.New("evidence-pack traversal exceeds its depth budget")
	}
	if depth > metrics.MaximumDepthObserved {
		metrics.MaximumDepthObserved = depth
	}
	return nil
}

func validHexPrefix(value string) bool {
	decoded, err := hex.DecodeString(value)
	return len(value) == 2 && len(decoded) == 1 && err == nil && strings.ToLower(value) == value
}

func assessPackReasons(
	pack EvidencePack,
	evidenceStoreRoot string,
	request ImpactAssessmentRequest,
	receipt ReviewReceipt,
	revocations map[string]verifiedPostReviewRevocation,
) []ImpactReason {
	assessedAt, _ := parseCanonicalUTC(request.AssessedAt)
	reasons := make([]ImpactReason, 0)
	for _, change := range request.Changes {
		effectiveAt, _ := parseCanonicalUTC(change.EffectiveAt)
		if !effectiveAt.After(assessedAt) && changeMatchesPack(change, pack, receipt) {
			reasons = append(reasons, reasonFromChange(change))
		}
	}
	expiresAt, _ := parseCanonicalUTC(receipt.ExpiresAt)
	if !expiresAt.After(assessedAt) {
		reasons = append(reasons, ImpactReason{ReasonCode: "review_expired", TargetKind: "review_receipt",
			TargetID: receipt.ReceiptID, EffectiveAt: receipt.ExpiresAt, Origin: "pack_state", ObservedState: "expired"})
	}
	if receipt.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(receipt.RevokedAt)
		if !revokedAt.After(assessedAt) {
			reasons = append(reasons, ImpactReason{ReasonCode: "review_revoked", TargetKind: "review_receipt",
				TargetID: receipt.ReceiptID, EffectiveAt: receipt.RevokedAt, Origin: "pack_state", ObservedState: "revoked"})
		}
	}
	key := revocationAncestryKey(pack.TaskEvidenceManifestID, pack.TaskEvidenceManifestHash,
		pack.TaskEvidenceManifestDocumentSHA256, receipt.ReceiptID)
	if revocation, exists := revocations[key]; exists {
		reasons = append(reasons, postReviewRevocationReason(revocation))
	}
	for _, item := range pack.Items {
		freshUntil, _ := parseCanonicalUTC(item.FreshUntil)
		if !freshUntil.After(assessedAt) {
			reasons = append(reasons, ImpactReason{ReasonCode: "freshness_expired", TargetKind: "source_link_id",
				TargetID: item.SourceLinkID, EffectiveAt: item.FreshUntil, Origin: "pack_state", ObservedState: "stale"})
		}
	}
	for _, payload := range pack.Payloads {
		if inspectPayloadState(evidenceStoreRoot, payload) != "present_verified" {
			reasons = append(reasons, ImpactReason{ReasonCode: "evidence_missing", TargetKind: "normalized_payload",
				TargetID: payload.PayloadSHA256, EffectiveAt: request.AssessedAt, Origin: "pack_state",
				ObservedState: "missing_or_invalid"})
		}
	}
	return sortCompactImpactReasons(reasons)
}

func postReviewRevocationReason(revocation verifiedPostReviewRevocation) ImpactReason {
	return ImpactReason{
		ReasonCode: "review_revoked", TargetKind: "review_receipt",
		TargetID: revocation.Statement.ReviewReceiptID, EffectiveAt: revocation.Statement.EffectiveAt,
		Origin: "governed_revocation_registry", ChangeID: revocation.Statement.StatementID,
		ObservedState: "post_review_revocation_effective",
	}
}

func inspectPayloadState(evidenceStoreRoot string, payload EvidencePackPayload) string {
	if !validDigest(payload.PayloadSHA256) || payload.PayloadObjectPath != normalizedPayloadPath(payload.PayloadSHA256) ||
		payload.PayloadByteSize < 1 || payload.PayloadByteSize > maxEvidencePayloadBytes {
		return "missing_or_invalid"
	}
	absolute := filepath.Join(evidenceStoreRoot, filepath.FromSlash(payload.PayloadObjectPath))
	if !isWithin(evidenceStoreRoot, absolute) {
		return "missing_or_invalid"
	}
	data, err := readImmutableObject(absolute, "normalized evidence payload", maxEvidencePayloadBytes)
	if err != nil || int64(len(data)) != payload.PayloadByteSize || digestBytes(data) != payload.PayloadSHA256 {
		return "missing_or_invalid"
	}
	return "present_verified"
}

func changeMatchesPack(change InvalidationChange, pack EvidencePack, receipt ReviewReceipt) bool {
	switch change.TargetKind {
	case "admission_policy_sha256":
		return pack.AdmissionPolicySHA256 == change.TargetID
	case "review_receipt":
		return receipt.ReceiptID == change.TargetID
	case "evidence_manifest":
		return pack.EvidenceGeneration == change.TargetID
	case "normalized_payload":
		for _, payload := range pack.Payloads {
			if payload.PayloadSHA256 == change.TargetID {
				return true
			}
		}
	case "source_id", "source_link_id", "evidence_id", "component_version_id":
		for _, item := range pack.Items {
			if (change.TargetKind == "source_id" && item.SourceID == change.TargetID) ||
				(change.TargetKind == "source_link_id" && item.SourceLinkID == change.TargetID) ||
				(change.TargetKind == "evidence_id" && item.EvidenceID == change.TargetID) ||
				(change.TargetKind == "component_version_id" && item.ComponentVersionID == change.TargetID) {
				return true
			}
		}
	}
	return false
}

func reasonFromChange(change InvalidationChange) ImpactReason {
	return ImpactReason{
		ReasonCode: change.ReasonCode, TargetKind: change.TargetKind, TargetID: change.TargetID,
		EffectiveAt: change.EffectiveAt, Origin: "request_change", ChangeID: change.ChangeID,
		ObservedState: "effective_hash_pinned_change", SuccessorReference: change.SuccessorReference,
	}
}

func missingEvidenceReason(targetKind, targetID, effectiveAt, observed string) ImpactReason {
	return ImpactReason{ReasonCode: "evidence_missing", TargetKind: targetKind, TargetID: targetID,
		EffectiveAt: effectiveAt, Origin: "reference_state", ObservedState: observed}
}

func evidencePackFilenameDigest(relative string) (string, bool) {
	parts := strings.Split(filepath.ToSlash(relative), "/")
	if len(parts) != 3 || parts[0] != "sha256" || len(parts[1]) != 2 ||
		!strings.HasSuffix(parts[2], ".json") {
		return "", false
	}
	digest := strings.TrimSuffix(parts[2], ".json")
	decoded, err := hex.DecodeString(digest)
	return digest, err == nil && len(decoded) == 32 && strings.ToLower(digest) == digest && strings.HasPrefix(digest, parts[1])
}

func revalidateImpactInputs(
	config ImpactConfig,
	requestBytes []byte,
	manifestBytes []byte,
	revocationPolicyBytes []byte,
	manifest TaskEvidenceManifest,
	receipt ReviewReceipt,
) error {
	currentRequest, err := readStableFile(config.RequestPath, "impact request", maxImpactRequestBytes)
	if err != nil || !reflect.DeepEqual(currentRequest, requestBytes) {
		return errors.New("impact request changed during assessment")
	}
	currentRevocationPolicy, err := readStableFile(config.ExternalRevocationAllowedSignersPath,
		"external revocation allowed signers", maxAllowedSignersBytes)
	if err != nil || !reflect.DeepEqual(currentRevocationPolicy, revocationPolicyBytes) {
		return errors.New("external revocation trust root changed during impact assessment")
	}
	currentManifest, err := readImmutableObject(config.TaskManifestPath, "task evidence manifest", maxTaskManifestBytes)
	if err != nil || !reflect.DeepEqual(currentManifest, manifestBytes) || digestBytes(currentManifest) != config.TaskManifestDocumentSHA256 {
		return errors.New("task evidence manifest changed during impact assessment")
	}
	currentReceipt, err := validateReviewedManifestReference(
		config.TaskManifestStoreRoot,
		config.ExternalAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
		manifest,
	)
	if err != nil || !reflect.DeepEqual(currentReceipt, receipt) {
		return errors.New("reviewed manifest reference changed during impact assessment")
	}
	return nil
}
