package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func validateRequest(request *TaskEvidenceRequest) error {
	if request.SchemaVersion != schemaVersion || request.RequestKind != "task_evidence_request" {
		return errors.New("request schema or kind is unsupported")
	}
	for label, value := range map[string]string{
		"run_id": request.RunID, "objective_id": request.ObjectiveID, "principal": request.Principal,
		"workspace": request.Workspace, "role_job": request.RoleJob, "project_id": request.ProjectID,
		"stage": request.Stage, "audience": request.Audience, "classification": request.Classification,
		"registry_generation": request.RegistryGeneration, "evidence_generation": request.EvidenceGeneration,
		"project_state_version": request.ProjectStateVersion,
	} {
		if !validBoundedString(value, maxIdentifierBytes, false) {
			return fmt.Errorf("%s is invalid", label)
		}
	}
	if request.PrincipalScope != "public" || request.Classification != "public" || request.RightsUse != "public_retrieval" {
		return errors.New("v0.1 accepts only public principal scope, classification and retrieval rights")
	}
	if request.OutputProfile != "internal" && request.OutputProfile != "decision" && request.OutputProfile != "publishable" {
		return errors.New("output_profile is unsupported")
	}
	if _, err := parseCanonicalUTC(request.RequestedAsOf); err != nil {
		return fmt.Errorf("requested_as_of: %w", err)
	}
	switch request.TemporalBasis {
	case "current_generation_at_as_of":
		if request.TemporalCapsuleID != "" {
			return errors.New("current temporal basis must not claim a historical capsule")
		}
	case "historical_capsule":
		if !validBoundedString(request.TemporalCapsuleID, maxIdentifierBytes, false) {
			return errors.New("historical temporal basis requires an immutable temporal_capsule_id")
		}
	default:
		return errors.New("temporal_basis must explicitly distinguish current generation from historical capsule")
	}
	for label, values := range map[string][]string{
		"asset_ids": request.AssetIDs, "site_location_ids": request.SiteLocationIDs,
		"jurisdictions": request.Jurisdictions, "topic_ids": request.TopicIDs,
		"dependency_hints": request.DependencyHints, "invalidation_keys": request.InvalidationKeys,
	} {
		if err := validateSortedUnique(label, values, maxFacetValues); err != nil {
			return err
		}
	}
	if len(request.PolicyVersions) < 1 || len(request.PolicyVersions) > maxPolicyVersions {
		return fmt.Errorf("policy_versions must contain 1..%d entries", maxPolicyVersions)
	}
	previousPolicy := ""
	for _, policy := range request.PolicyVersions {
		if !validBoundedString(policy.PolicyID, maxIdentifierBytes, false) || !validDigest(policy.SHA256) {
			return errors.New("policy_versions contains an invalid identity or SHA-256")
		}
		if previousPolicy >= policy.PolicyID && previousPolicy != "" {
			return errors.New("policy_versions must be sorted and unique")
		}
		previousPolicy = policy.PolicyID
	}
	budget := request.Budgets
	if budget.LatencyMilliseconds < 100 || budget.LatencyMilliseconds > 30_000 {
		return errors.New("latency budget must be between 100 and 30000 milliseconds")
	}
	if budget.ResearchQueryLimit < 0 || budget.ResearchQueryLimit > 64 {
		return errors.New("research query budget must be between 0 and 64")
	}
	if budget.SelectorLimit < 1 || budget.SelectorLimit > maxSelectors || len(request.Selectors) < 1 || len(request.Selectors) > budget.SelectorLimit {
		return errors.New("selector count exceeds the explicit bounded selector budget")
	}
	if budget.EvidencePerSelector < 1 || budget.EvidencePerSelector > 20 {
		return errors.New("evidence_per_selector must be between 1 and 20")
	}
	if budget.MaximumManifestBytes < 1024 || budget.MaximumManifestBytes > maxManifestBytes {
		return errors.New("maximum_manifest_bytes is outside the supported bound")
	}
	previousSelector := ""
	requiredCount := 0
	for index := range request.Selectors {
		selector := &request.Selectors[index]
		if !validBoundedString(selector.SelectorID, maxIdentifierBytes, false) {
			return errors.New("selector_id is invalid")
		}
		if previousSelector >= selector.SelectorID && previousSelector != "" {
			return errors.New("selectors must be sorted by unique selector_id")
		}
		previousSelector = selector.SelectorID
		if selector.Required {
			requiredCount++
		}
		if !validBoundedString(selector.Purpose, maxPurposeBytes, false) || !validBoundedString(selector.Query, maxQueryBytes, false) {
			return fmt.Errorf("selector %s purpose or query exceeds its bound", selector.SelectorID)
		}
		for label, value := range map[string]string{
			"source_or_authority_id": selector.SourceOrAuthorityID,
			"component_or_entity_id": selector.ComponentOrEntityID,
			"version_or_as_of":       selector.VersionOrAsOf,
			"jurisdiction":           selector.Jurisdiction,
		} {
			if !validBoundedString(value, maxIdentifierBytes, true) {
				return fmt.Errorf("selector %s %s is invalid", selector.SelectorID, label)
			}
		}
		if isDerivedAuthority(selector.SourceOrAuthorityID) {
			return fmt.Errorf("selector %s attempts to use a generated artifact as source authority", selector.SelectorID)
		}
		if selector.AuthorityRequirement != "candidate_exact_span" && selector.AuthorityRequirement != "reviewed_primary" {
			return fmt.Errorf("selector %s authority requirement is unsupported", selector.SelectorID)
		}
		if selector.FreshnessRequirement != "fresh" && selector.FreshnessRequirement != "allow_stale" {
			return fmt.Errorf("selector %s freshness requirement is unsupported", selector.SelectorID)
		}
		if selector.RightsRequirement != "public_retrieval" {
			return fmt.Errorf("selector %s rights requirement is unsupported", selector.SelectorID)
		}
	}
	if requiredCount == 0 {
		return errors.New("at least one evidence selector must be required")
	}
	coreBytes, err := json.Marshal(request.TaskEvidenceRequestCore)
	if err != nil {
		return err
	}
	expectedHash := digestBytes(coreBytes)
	if request.RequestPayloadSHA256 != expectedHash || request.RequestID != "task-evidence-request:"+strings.TrimPrefix(expectedHash, "sha256:") {
		return errors.New("request immutable identity does not match its canonical payload")
	}
	return nil
}

func validateCompileConfig(config CompileConfig) error {
	for label, value := range map[string]string{
		"request": config.RequestPath, "output store": config.OutputStoreRoot,
		"retrieval executable": config.RetrievalExecutablePath, "retrieval candidate": config.RetrievalCandidatePath,
		"retrieval store": config.RetrievalStoreRoot, "evidence store": config.EvidenceStoreRoot,
		"admission policy": config.AdmissionPolicyPath,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if !validDigest(config.RetrievalExecutableSHA256) || !validDigest(config.RetrievalCandidateSHA256) || !validDigest(config.AdmissionPolicySHA256) {
		return errors.New("all executable, candidate and policy SHA-256 pins are required")
	}
	if err := validateDirectory(config.RetrievalStoreRoot, "retrieval store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.EvidenceStoreRoot, "evidence store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "output store", false); err != nil {
		return err
	}
	if pathsOverlap(config.OutputStoreRoot, config.RetrievalStoreRoot) || pathsOverlap(config.OutputStoreRoot, config.EvidenceStoreRoot) {
		return errors.New("output store must not overlap immutable retrieval input stores")
	}
	if _, err := validateReviewConfig(config); err != nil {
		return err
	}
	return validateExecutable(config.RetrievalExecutablePath, config.RetrievalExecutableSHA256)
}

func validateExecutable(filePath, expectedHash string) error {
	data, err := hashPinnedFile(filePath, "retrieval executable", expectedHash, maxExecutableBytes)
	if err != nil {
		return err
	}
	info, err := os.Lstat(filePath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o222 != 0 || len(data) == 0 {
		return errors.New("retrieval executable is not an immutable executable regular file")
	}
	return nil
}

func validateRetrievalResponse(response retrievalResponse, limit int) error {
	if response.State != "partial" || response.Promotable || !response.Lexical || response.Dense {
		return errors.New("retrieval response violates candidate authority contract")
	}
	if len(response.Results) > limit {
		return errors.New("retrieval response exceeds requested result bound")
	}
	switch response.ResultState {
	case "ok":
		if len(response.Results) == 0 || response.FreshnessState != "fresh" {
			return errors.New("retrieval ok response has no fresh evidence")
		}
	case "empty":
		if len(response.Results) != 0 {
			return errors.New("retrieval empty response contains evidence")
		}
	case "stale":
		if response.FreshnessState != "stale" {
			return errors.New("retrieval stale response omits stale freshness")
		}
	case "forbidden", "backend_unavailable":
		if len(response.Results) != 0 {
			return errors.New("retrieval error response contains evidence")
		}
	default:
		return errors.New("retrieval response has unsupported result_state")
	}
	seen := map[string]struct{}{}
	for _, hit := range response.Results {
		if err := validateRetrievalEvidence(hit.Evidence); err != nil {
			return err
		}
		if _, exists := seen[hit.Evidence.SpanID]; exists {
			return errors.New("retrieval response repeats an evidence span")
		}
		seen[hit.Evidence.SpanID] = struct{}{}
	}
	return nil
}

func validateRetrievalEvidence(evidence RetrievalEvidence) error {
	for label, value := range map[string]string{
		"span_id": evidence.SpanID, "occurrence_id": evidence.OccurrenceID, "source_id": evidence.SourceID,
		"component_id": evidence.ComponentID, "component_version_id": evidence.ComponentVersionID,
		"channel_id": evidence.ChannelID, "canonical_source_uri": evidence.CanonicalSourceURI,
		"canonical_snapshot_uri": evidence.CanonicalSnapshotURI, "snapshot_manifest_id": evidence.SnapshotManifestID,
		"evidence_manifest_id": evidence.EvidenceManifestID, "snapshot_id": evidence.SnapshotID,
		"relative_path": evidence.RelativePath, "raw_sha256": evidence.RawSHA256,
		"payload_sha256": evidence.PayloadSHA256, "fetched_at": evidence.FetchedAt,
		"observed_at": evidence.ObservedAt, "fresh_until": evidence.FreshUntil,
		"trust_envelope_id": evidence.TrustEnvelopeID,
	} {
		if !validBoundedString(value, maxIdentifierBytes*4, false) {
			return fmt.Errorf("retrieval evidence %s is invalid", label)
		}
	}
	if !validDigest(evidence.RawSHA256) || !validDigest(evidence.PayloadSHA256) {
		return errors.New("retrieval evidence content identity is invalid")
	}
	if _, err := parseCanonicalUTC(evidence.FetchedAt); err != nil {
		return errors.New("retrieval evidence fetched_at is invalid")
	}
	if _, err := parseCanonicalUTC(evidence.ObservedAt); err != nil {
		return errors.New("retrieval evidence observed_at is invalid")
	}
	if _, err := parseCanonicalUTC(evidence.FreshUntil); err != nil {
		return errors.New("retrieval evidence fresh_until is invalid")
	}
	if evidence.RawByteStart < 0 || evidence.RawByteEnd <= evidence.RawByteStart || evidence.RawLineStart < 1 || evidence.RawLineEnd < evidence.RawLineStart {
		return errors.New("retrieval evidence coordinates are invalid")
	}
	if evidence.AccessScope != "public" || evidence.ContentClass != "untrusted_source_data" || evidence.InstructionPolicy != "forbidden" || evidence.ExecutionPolicy != "never" || evidence.ToolPolicy != "never" || evidence.InterpretationPolicy != "evidence_only" {
		return errors.New("retrieval evidence trust envelope is invalid")
	}
	if isDerivedAuthority(evidence.SourceID) || isDerivedAuthority(evidence.CanonicalSourceURI) || isDerivedAuthority(evidence.CanonicalSnapshotURI) {
		return errors.New("generated or recursive artifact cannot be source authority")
	}
	if len(evidence.HeadingBreadcrumb) > 64 {
		return errors.New("retrieval evidence heading breadcrumb is invalid")
	}
	for _, heading := range evidence.HeadingBreadcrumb {
		if !validBoundedString(heading, maxIdentifierBytes*2, true) {
			return errors.New("retrieval evidence heading breadcrumb is invalid")
		}
	}
	return nil
}

func isDerivedAuthority(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	for _, prefix := range []string{
		"task-evidence-manifest:", "context-pack:", "claim-support:", "generated:",
		"run-output:", "dream:", "summary:", "projection:", "rendered-view:",
	} {
		for _, wrapper := range []string{"", "urn:", "source:", "artifact:"} {
			if strings.HasPrefix(normalized, wrapper+prefix) {
				return true
			}
		}
	}
	return false
}
