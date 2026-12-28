package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
)

func validateImpactConfig(config ImpactConfig) error {
	for label, value := range map[string]string{
		"impact request":                      config.RequestPath,
		"task evidence manifest":              config.TaskManifestPath,
		"task manifest store":                 config.TaskManifestStoreRoot,
		"evidence store":                      config.EvidenceStoreRoot,
		"output store":                        config.OutputStoreRoot,
		"external allowed signers":            config.ExternalAllowedSignersPath,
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
	if err := validateDirectory(config.EvidenceStoreRoot, "evidence store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "output store", false); err != nil {
		return err
	}
	if !isWithin(config.TaskManifestStoreRoot, config.TaskManifestPath) {
		return errors.New("task evidence manifest must be inside its immutable store")
	}
	if pathsOverlap(config.OutputStoreRoot, config.EvidenceStoreRoot) {
		return errors.New("impact output store must not overlap the immutable evidence store")
	}
	for label, path := range map[string]string{
		"external allowed signers":            config.ExternalAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	for _, store := range []string{config.TaskManifestStoreRoot, config.EvidenceStoreRoot, config.OutputStoreRoot} {
		if isWithin(store, config.ExternalAllowedSignersPath) ||
			isWithin(store, config.ExternalRevocationAllowedSignersPath) {
			return errors.New("external trust roots must remain outside impact stores")
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if !filepath.IsAbs(path) {
			return errors.New("external automatic review policy allowed signers path must be absolute")
		}
		if err := validateNoSymlinkPath(path); err != nil {
			return fmt.Errorf("external automatic review policy allowed signers: %w", err)
		}
		for _, store := range []string{config.TaskManifestStoreRoot, config.EvidenceStoreRoot, config.OutputStoreRoot} {
			if isWithin(store, path) {
				return errors.New("external automatic review policy trust root must remain outside impact stores")
			}
		}
	}
	return nil
}

func validateImpactRequest(request ImpactAssessmentRequest) error {
	if request.SchemaVersion != schemaVersion || request.RequestKind != "task_evidence_impact_request" {
		return errors.New("impact request schema or kind is unsupported")
	}
	if _, err := parseCanonicalUTC(request.AssessedAt); err != nil {
		return fmt.Errorf("assessed_at: %w", err)
	}
	if !validPrefixedHexDigest(request.TaskEvidenceManifestID, "task-evidence-manifest:") ||
		!validDigest(request.TaskEvidenceManifestHash) || !validDigest(request.TaskEvidenceManifestDocumentSHA256) {
		return errors.New("impact request task manifest identity is invalid")
	}
	if len(request.Changes) > maxImpactChanges {
		return errors.New("impact request exceeds its change bound")
	}
	for index, change := range request.Changes {
		if err := validateInvalidationChange(change); err != nil {
			return fmt.Errorf("change %d: %w", index, err)
		}
		if index > 0 && request.Changes[index-1].ChangeID >= change.ChangeID {
			return errors.New("impact request changes must be sorted and unique by change_id")
		}
	}
	budget := request.Budgets
	if budget.MaximumTraversalEntries < 4 || budget.MaximumTraversalEntries > maxImpactTraversalEntries ||
		budget.MaximumTraversalDepth != maxImpactTraversalDepth ||
		budget.MaximumPackCount < 1 || budget.MaximumPackCount > maxImpactPackCount ||
		budget.MaximumPackBytes < 1 || budget.MaximumPackBytes > maxImpactTraversalBytes ||
		budget.MaximumImpactReasons < 1 || budget.MaximumImpactReasons > maxImpactReasons ||
		budget.MaximumManifestBytes < 1024 || int64(budget.MaximumManifestBytes) > maxImpactManifestBytes {
		return errors.New("impact traversal or output budget is invalid")
	}
	core, err := json.Marshal(request.ImpactAssessmentRequestCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if request.ImpactRequestPayloadSHA256 != hash || request.ImpactRequestID != "impact-request:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("impact request immutable identity does not match its canonical payload")
	}
	return nil
}

func validateInvalidationChange(change InvalidationChange) error {
	if !validBoundedString(change.TargetID, maxIdentifierBytes*2, false) ||
		!validDigest(change.ChangeEvidenceSHA256) {
		return errors.New("change target or evidence hash is invalid")
	}
	if _, err := parseCanonicalUTC(change.EffectiveAt); err != nil {
		return errors.New("change effective_at is invalid")
	}
	requiresSuccessor := false
	switch change.ReasonCode {
	case "source_changed":
		requiresSuccessor = true
		if !oneOf(change.TargetKind, "source_id", "source_link_id", "evidence_id", "normalized_payload") {
			return errors.New("source change target kind is unsupported")
		}
	case "source_withdrawn":
		if !oneOf(change.TargetKind, "source_id", "source_link_id", "evidence_id", "normalized_payload") {
			return errors.New("source withdrawal target kind is unsupported")
		}
	case "policy_changed":
		requiresSuccessor = true
		if change.TargetKind != "admission_policy_sha256" || !validDigest(change.TargetID) {
			return errors.New("policy change target is unsupported")
		}
	case "version_superseded":
		requiresSuccessor = true
		if change.TargetKind != "component_version_id" {
			return errors.New("version supersession target is unsupported")
		}
	case "freshness_expired":
		if !oneOf(change.TargetKind, "source_link_id", "evidence_id") {
			return errors.New("freshness change target is unsupported")
		}
	case "review_expired", "review_revoked":
		if change.TargetKind != "review_receipt" {
			return errors.New("review time change target is unsupported")
		}
	case "evidence_missing":
		if !oneOf(change.TargetKind, "evidence_manifest", "evidence_id", "normalized_payload") {
			return errors.New("missing evidence target is unsupported")
		}
	default:
		return errors.New("change reason code is unsupported")
	}
	if requiresSuccessor {
		if !validBoundedString(change.SuccessorReference, maxIdentifierBytes*2, false) || change.SuccessorReference == change.TargetID {
			return errors.New("change requires a distinct bounded successor reference")
		}
		if change.ReasonCode == "policy_changed" && !validDigest(change.SuccessorReference) {
			return errors.New("policy successor must be an exact SHA-256")
		}
	} else if change.SuccessorReference != "" {
		return errors.New("change reason forbids a successor reference")
	}
	core, err := json.Marshal(change.InvalidationChangeCore)
	if err != nil {
		return err
	}
	expected := "impact-change:" + digestBytes(core)
	if change.ChangeID != expected {
		return errors.New("change immutable identity does not match its canonical payload")
	}
	return nil
}

func validateChangesAgainstReference(changes []InvalidationChange, manifest TaskEvidenceManifest, receipt ReviewReceipt) error {
	sources := map[string]struct{}{}
	links := map[string]struct{}{}
	evidence := map[string]struct{}{}
	payloads := map[string]struct{}{}
	versions := map[string]struct{}{}
	freshByLink := map[string]string{}
	freshByEvidence := map[string]string{}
	for _, link := range manifest.SourceLinks {
		sources[link.SourceID] = struct{}{}
		links[link.SourceLinkID] = struct{}{}
		evidence[link.EvidenceID] = struct{}{}
		payloads[link.PayloadSHA256] = struct{}{}
		versions[link.ComponentVersionID] = struct{}{}
		freshByLink[link.SourceLinkID] = link.FreshUntil
		if existing, seen := freshByEvidence[link.EvidenceID]; seen && existing != link.FreshUntil {
			freshByEvidence[link.EvidenceID] = "ambiguous"
		} else if !seen {
			freshByEvidence[link.EvidenceID] = link.FreshUntil
		}
	}
	for _, change := range changes {
		targetExists := false
		switch change.TargetKind {
		case "source_id":
			_, targetExists = sources[change.TargetID]
		case "source_link_id":
			_, targetExists = links[change.TargetID]
		case "evidence_id":
			_, targetExists = evidence[change.TargetID]
		case "normalized_payload":
			_, targetExists = payloads[change.TargetID]
		case "component_version_id":
			_, targetExists = versions[change.TargetID]
		case "admission_policy_sha256":
			targetExists = change.TargetID == manifest.AdmissionPolicySHA256
		case "review_receipt":
			targetExists = change.TargetID == receipt.ReceiptID
		case "evidence_manifest":
			targetExists = change.TargetID == manifest.EvidenceGeneration
		}
		if !targetExists {
			return fmt.Errorf("change %s target is absent from the exact reviewed manifest reference", change.ChangeID)
		}
		switch change.ReasonCode {
		case "freshness_expired":
			expected := freshByLink[change.TargetID]
			if expected == "" {
				expected = freshByEvidence[change.TargetID]
			}
			if expected == "ambiguous" {
				return fmt.Errorf("change %s evidence target has ambiguous freshness horizons", change.ChangeID)
			}
			if change.EffectiveAt != expected {
				return fmt.Errorf("change %s does not bind the exact reference freshness horizon", change.ChangeID)
			}
		case "review_expired":
			if change.EffectiveAt != receipt.ExpiresAt {
				return fmt.Errorf("change %s does not bind the exact signed review expiry", change.ChangeID)
			}
		case "review_revoked":
			if receipt.RevokedAt == "" || change.EffectiveAt != receipt.RevokedAt {
				return fmt.Errorf("change %s does not bind an exact signed review revocation", change.ChangeID)
			}
		}
	}
	return nil
}

func validateImpactPackManifestBinding(
	pack EvidencePack,
	manifest TaskEvidenceManifest,
	receipt ReviewReceipt,
	assessedAtText string,
) error {
	if pack.TaskEvidenceManifestID != manifest.ManifestID || pack.TaskEvidenceManifestHash != manifest.ManifestHash ||
		pack.TaskEvidenceRequestID != manifest.RequestID ||
		pack.TaskEvidenceRequestPayloadSHA256 != manifest.RequestPayloadSHA256 ||
		pack.RegistryGeneration != manifest.RegistryGeneration || pack.EvidenceGeneration != manifest.EvidenceGeneration ||
		pack.ProjectStateVersion != manifest.ProjectStateVersion || pack.TemporalCapsuleID != manifest.TemporalCapsuleID ||
		pack.RetrievalExecutableSHA256 != manifest.RetrievalExecutableSHA256 ||
		pack.RetrievalCandidateSHA256 != manifest.RetrievalCandidateSHA256 ||
		pack.AdmissionPolicySHA256 != manifest.AdmissionPolicySHA256 {
		return errors.New("evidence pack dependencies differ from its reviewed task evidence manifest")
	}
	if err := validateReviewAtMaterializationTime(receipt, pack.MaterializedAt); err != nil {
		return fmt.Errorf("evidence pack materialization review authority: %w", err)
	}
	materializedAt, _ := parseCanonicalUTC(pack.MaterializedAt)
	assessedAt, _ := parseCanonicalUTC(assessedAtText)
	if assessedAt.Before(materializedAt) {
		return errors.New("impact assessment predates the evidence pack materialization")
	}

	linksByID := make(map[string]SourceLink, len(manifest.SourceLinks))
	for _, link := range manifest.SourceLinks {
		linksByID[link.SourceLinkID] = link
	}
	for _, item := range pack.Items {
		link, exists := linksByID[item.SourceLinkID]
		if !exists || !reflect.DeepEqual(evidencePackItemSourceLinkCore(item), link.SourceLinkCore) {
			return errors.New("evidence pack item differs from its reviewed source link")
		}
		for _, selectorID := range item.SelectorIDs {
			if _, present := slices.BinarySearch(link.SelectorIDs, selectorID); !present {
				return errors.New("evidence pack item selector is absent from its reviewed source link")
			}
		}
	}

	coverageByID := make(map[string]SelectorCoverage, len(manifest.SelectorCoverage))
	for _, coverage := range manifest.SelectorCoverage {
		coverageByID[coverage.SelectorID] = coverage
	}
	for _, coverage := range pack.SelectorCoverage {
		reviewed, exists := coverageByID[coverage.SelectorID]
		if !exists || coverage.Required != reviewed.Required || coverage.Purpose != reviewed.Purpose ||
			coverage.QuerySHA256 != reviewed.QuerySHA256 || coverage.ManifestCoverageState != reviewed.CoverageState ||
			coverage.RetrievalResultState != reviewed.RetrievalResultState ||
			coverage.FreshnessState != reviewed.FreshnessState || coverage.CandidateManifestID != reviewed.CandidateManifestID ||
			!slices.Equal(coverage.GapIDs, reviewed.GapIDs) {
			return errors.New("evidence pack selector coverage differs from its reviewed selector")
		}
		for _, linkID := range coverage.MaterializedSourceLinkIDs {
			if _, present := slices.BinarySearch(reviewed.SourceLinkIDs, linkID); !present {
				return errors.New("evidence pack selector contains an unreviewed source link")
			}
		}
		for _, evidenceID := range coverage.MaterializedEvidenceIDs {
			if _, present := slices.BinarySearch(reviewed.EvidenceIDs, evidenceID); !present {
				return errors.New("evidence pack selector contains an unreviewed evidence span")
			}
		}
	}

	gapsByID := make(map[string]EvidenceGap, len(manifest.Gaps))
	for _, gap := range manifest.Gaps {
		gapsByID[gap.GapID] = gap
	}
	for _, gap := range pack.Gaps {
		if reviewed, exists := gapsByID[gap.GapID]; !exists || !reflect.DeepEqual(gap, reviewed) {
			return errors.New("evidence pack gap differs from its reviewed gap")
		}
	}

	expectedInvalidationKeys := append([]string(nil), manifest.InvalidationKeys...)
	expectedInvalidationKeys = append(expectedInvalidationKeys,
		"evidence_manifest_document="+pack.EvidenceManifestDocumentSHA256,
		"evidence_pack_request="+pack.MaterializationRequestID,
		"retrieval_current_generation="+pack.RetrievalBinding.CurrentGenerationID,
		"retrieval_current_generation_document="+pack.RetrievalBinding.CurrentGenerationDocumentSHA256,
		"retrieval_current_pointer="+pack.RetrievalBinding.PointerID,
		"retrieval_transition_receipt="+pack.RetrievalBinding.TransitionReceiptID,
		"task_evidence_manifest="+manifest.ManifestID,
		"task_evidence_manifest_document="+pack.TaskEvidenceManifestDocumentSHA256,
	)
	for _, payload := range pack.Payloads {
		expectedInvalidationKeys = append(expectedInvalidationKeys, "normalized_payload="+payload.PayloadSHA256)
	}
	sort.Strings(expectedInvalidationKeys)
	expectedInvalidationKeys = compactStrings(expectedInvalidationKeys)
	if !reflect.DeepEqual(pack.InvalidationKeys, expectedInvalidationKeys) {
		return errors.New("evidence pack invalidation keys differ from its reviewed deterministic derivation")
	}
	return nil
}

func validateImpactManifest(manifest ImpactManifest, request ImpactAssessmentRequest) error {
	core, err := json.Marshal(manifest.ImpactManifestCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if manifest.ImpactManifestPayloadSHA256 != hash || manifest.ImpactManifestID != "impact-manifest:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("impact manifest immutable identity is invalid")
	}
	if manifest.SchemaVersion != schemaVersion || manifest.ManifestKind != "task_evidence_impact_manifest" ||
		manifest.AuthorityState != "reviewed_reference_verified" || manifest.ClosureState != "bounded_complete" ||
		manifest.CompilerVersion != impactCompilerVersion || manifest.TimeSource != "explicit_assessment_time" ||
		manifest.HistoricalDeletionEligible || !reflect.DeepEqual(manifest.Budgets, request.Budgets) {
		return errors.New("impact manifest authority, closure or retention contract is invalid")
	}
	expectedChangeAuthority := "state_derived_only"
	if len(request.Changes) > 0 {
		expectedChangeAuthority = "caller_declared_hash_references_only"
	}
	if manifest.ChangeAuthorityState != expectedChangeAuthority || manifest.AssessedAt != request.AssessedAt ||
		manifest.ImpactRequestID != request.ImpactRequestID || manifest.ImpactRequestPayloadSHA256 != request.ImpactRequestPayloadSHA256 ||
		manifest.TaskEvidenceManifestID != request.TaskEvidenceManifestID ||
		manifest.TaskEvidenceManifestHash != request.TaskEvidenceManifestHash ||
		manifest.TaskEvidenceManifestDocumentSHA256 != request.TaskEvidenceManifestDocumentSHA256 ||
		!validDigest(manifest.ImpactRequestDocumentSHA256) || !validPrefixedHexDigest(manifest.ReviewReceiptID, "task-evidence-review:") ||
		!validDigest(manifest.ReviewTrustPolicySHA256) {
		return errors.New("impact manifest exact request or reviewed-reference binding is invalid")
	}
	if !validDigest(manifest.RevocationTrustPolicySHA256) ||
		manifest.RevocationRegistry.State != "verified_empty" && manifest.RevocationRegistry.State != "verified_signed_closure" ||
		!validDigest(manifest.RevocationRegistry.ClosureSHA256) ||
		manifest.RevocationRegistry.EvaluatedRecordCount < 0 ||
		manifest.RevocationRegistry.EvaluatedRecordCount > maxRevocationRecords ||
		manifest.RevocationRegistry.EvaluatedRecordBytes < 0 ||
		manifest.RevocationRegistry.EvaluatedRecordBytes > maxRevocationRegistryBytes ||
		manifest.RevocationRegistry.EffectiveRevocationCount < 0 ||
		manifest.RevocationRegistry.EffectiveRevocationCount > manifest.RevocationRegistry.EvaluatedRecordCount ||
		manifest.RevocationRegistry.MaximumRecordCount != maxRevocationRecords ||
		manifest.RevocationRegistry.MaximumRecordBytes != maxRevocationRegistryBytes ||
		manifest.RevocationRegistry.MaximumTraversalEntries != maxRevocationRegistryEntries {
		return errors.New("impact manifest revocation registry closure is invalid")
	}
	if _, err := parseCanonicalUTC(manifest.AssessedAt); err != nil {
		return err
	}
	if err := validateImpactReasonList(manifest.ReferenceReasons); err != nil {
		return err
	}
	metrics := manifest.Traversal
	if metrics.TraversalEntryCount > request.Budgets.MaximumTraversalEntries ||
		metrics.MaximumDepthObserved > request.Budgets.MaximumTraversalDepth ||
		metrics.ScannedPackCount > request.Budgets.MaximumPackCount ||
		metrics.ScannedPackBytes > request.Budgets.MaximumPackBytes ||
		!validDigest(metrics.ScannedClosureSHA256) ||
		metrics.ImpactReasonCount > request.Budgets.MaximumImpactReasons ||
		metrics.ImpactedPackCount != len(manifest.ImpactedPacks) ||
		metrics.UnaffectedPackCount != metrics.ScannedPackCount-metrics.ImpactedPackCount {
		return errors.New("impact manifest traversal metrics are inconsistent or exceed the request")
	}
	impactBytes := int64(0)
	reasonCount := len(manifest.ReferenceReasons)
	for index, pack := range manifest.ImpactedPacks {
		if index > 0 && manifest.ImpactedPacks[index-1].PackID >= pack.PackID {
			return errors.New("impacted packs must be sorted and unique")
		}
		if !validPrefixedHexDigest(pack.PackID, "evidence-pack:") || !validDigest(pack.PackPayloadSHA256) ||
			pack.PackID != "evidence-pack:"+strings.TrimPrefix(pack.PackPayloadSHA256, "sha256:") ||
			!validDigest(pack.PackDocumentSHA256) || pack.PackDocumentBytes < 1 ||
			!validPrefixedHexDigest(pack.TaskEvidenceManifestID, "task-evidence-manifest:") ||
			!validDigest(pack.TaskEvidenceManifestHash) ||
			!validDigest(pack.TaskEvidenceManifestDocumentSHA256) {
			return errors.New("impacted pack identity or reference binding is invalid")
		}
		if err := validateImpactReasonList(pack.Reasons); err != nil || len(pack.Reasons) == 0 {
			return errors.New("impacted pack reasons are invalid")
		}
		expectedRebuild := ImpactRebuildContract{
			HistoricalPackState: "retained_immutable", CurrentProjectionAction: "quarantine_required",
			SupersessionState: "pending_immutable_successor", RebuildState: "required",
			RequiredSuccessorAuthority: "new_reviewed_manifest_and_evaluated_current_materialization",
		}
		if !reflect.DeepEqual(pack.Rebuild, expectedRebuild) {
			return errors.New("impacted pack rebuild contract is invalid")
		}
		impactBytes += pack.PackDocumentBytes
		reasonCount += len(pack.Reasons)
	}
	if impactBytes != metrics.ImpactedPackBytes || reasonCount != metrics.ImpactReasonCount {
		return errors.New("impact manifest impacted byte or reason aggregate is inconsistent")
	}
	impacted := len(manifest.ReferenceReasons) > 0 || len(manifest.ImpactedPacks) > 0
	if impacted {
		if manifest.State != "impact_detected" || manifest.ReferenceState != "invalidated" ||
			manifest.CurrentProjectionEligible || !manifest.RebuildRequired {
			return errors.New("impact manifest did not fail closed for detected impact")
		}
	} else if manifest.State != "clear" || manifest.ReferenceState != "active" ||
		!manifest.CurrentProjectionEligible || manifest.RebuildRequired {
		return errors.New("clear impact manifest state is inconsistent")
	}
	return nil
}

func validateImpactReasonList(reasons []ImpactReason) error {
	previous := ""
	for _, reason := range reasons {
		if !impactReasonCodeSupported(reason.ReasonCode) ||
			!validBoundedString(reason.TargetKind, maxIdentifierBytes, false) ||
			!validBoundedString(reason.TargetID, maxIdentifierBytes*2, false) ||
			!oneOf(reason.Origin, "request_change", "reference_state", "pack_state", "governed_revocation_registry") ||
			!validBoundedString(reason.ObservedState, maxIdentifierBytes, false) ||
			!validImpactReasonTarget(reason) {
			return errors.New("impact reason contract is invalid")
		}
		if _, err := parseCanonicalUTC(reason.EffectiveAt); err != nil {
			return err
		}
		hasChangeIdentity := reason.Origin == "request_change" || reason.Origin == "governed_revocation_registry"
		validChangeIdentity := reason.Origin == "request_change" && validPrefixedDigest(reason.ChangeID, "impact-change:") ||
			reason.Origin == "governed_revocation_registry" && validPrefixedHexDigest(reason.ChangeID, "task-evidence-revocation:")
		if hasChangeIdentity != (reason.ChangeID != "") || reason.ChangeID != "" && !validChangeIdentity {
			return errors.New("impact reason change identity is invalid")
		}
		requiresSuccessor := reason.Origin == "request_change" &&
			oneOf(reason.ReasonCode, "source_changed", "policy_changed", "version_superseded")
		if requiresSuccessor != (reason.SuccessorReference != "") ||
			(reason.SuccessorReference != "" && !validBoundedString(reason.SuccessorReference, maxIdentifierBytes*2, false)) {
			return errors.New("impact reason successor binding is invalid")
		}
		key := impactReasonKey(reason)
		if previous != "" && previous >= key {
			return errors.New("impact reasons must be sorted and unique")
		}
		previous = key
	}
	return nil
}

func validImpactReasonTarget(reason ImpactReason) bool {
	switch reason.ReasonCode {
	case "source_changed", "source_withdrawn":
		return oneOf(reason.TargetKind, "source_id", "source_link_id", "evidence_id", "normalized_payload")
	case "policy_changed":
		return reason.TargetKind == "admission_policy_sha256" && validDigest(reason.TargetID)
	case "version_superseded":
		return reason.TargetKind == "component_version_id"
	case "freshness_expired":
		return oneOf(reason.TargetKind, "source_link_id", "evidence_id")
	case "review_expired", "review_revoked":
		return reason.TargetKind == "review_receipt" && validPrefixedHexDigest(reason.TargetID, "task-evidence-review:")
	case "evidence_missing":
		if reason.TargetKind == "evidence_manifest" {
			return validPrefixedDigest(reason.TargetID, "evidence-manifest:")
		}
		if reason.TargetKind == "evidence_id" {
			return validPrefixedDigest(reason.TargetID, "evidence-span:")
		}
		return reason.TargetKind == "normalized_payload" && validDigest(reason.TargetID)
	default:
		return false
	}
}

func impactReasonCodeSupported(value string) bool {
	return oneOf(value, "source_changed", "source_withdrawn", "policy_changed", "version_superseded",
		"freshness_expired", "review_expired", "review_revoked", "evidence_missing")
}

func impactReasonKey(reason ImpactReason) string {
	data, _ := json.Marshal(reason)
	return string(data)
}

func sortCompactImpactReasons(reasons []ImpactReason) []ImpactReason {
	sort.Slice(reasons, func(first, second int) bool {
		return impactReasonKey(reasons[first]) < impactReasonKey(reasons[second])
	})
	if len(reasons) < 2 {
		return reasons
	}
	result := reasons[:1]
	for _, reason := range reasons[1:] {
		if impactReasonKey(reason) != impactReasonKey(result[len(result)-1]) {
			result = append(result, reason)
		}
	}
	return result
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
