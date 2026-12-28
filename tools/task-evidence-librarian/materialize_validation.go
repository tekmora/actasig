package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"
)

func validateMaterializeConfig(config MaterializeConfig) error {
	for label, value := range map[string]string{
		"materialization request":  config.RequestPath,
		"task evidence manifest":   config.TaskManifestPath,
		"task manifest store":      config.TaskManifestStoreRoot,
		"retrieval executable":     config.RetrievalExecutablePath,
		"retrieval store":          config.RetrievalStoreRoot,
		"retrieval state":          config.RetrievalStateRoot,
		"evidence store":           config.EvidenceStoreRoot,
		"admission policy":         config.AdmissionPolicyPath,
		"output store":             config.OutputStoreRoot,
		"external allowed signers": config.ExternalAllowedSignersPath,
	} {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if !validDigest(config.TaskManifestDocumentSHA256) || !validDigest(config.RetrievalExecutableSHA256) ||
		!validDigest(config.AdmissionPolicySHA256) {
		return errors.New("task manifest, retrieval executable and admission policy SHA-256 pins are required")
	}
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.RetrievalStoreRoot, "retrieval store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.RetrievalStateRoot, "retrieval state", true); err != nil {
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
	for label, inputRoot := range map[string]string{
		"retrieval store": config.RetrievalStoreRoot,
		"retrieval state": config.RetrievalStateRoot,
		"evidence store":  config.EvidenceStoreRoot,
	} {
		if pathsOverlap(config.OutputStoreRoot, inputRoot) {
			return fmt.Errorf("output store must not overlap the immutable %s", label)
		}
	}
	if err := validateExecutable(config.RetrievalExecutablePath, config.RetrievalExecutableSHA256); err != nil {
		return err
	}
	if _, err := hashPinnedFile(config.AdmissionPolicyPath, "admission policy", config.AdmissionPolicySHA256, maxPolicyBytes); err != nil {
		return err
	}
	if err := validateNoSymlinkPath(config.ExternalAllowedSignersPath); err != nil {
		return fmt.Errorf("external allowed signers: %w", err)
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		if !filepath.IsAbs(config.ExternalReviewPolicyAllowedSignersPath) {
			return errors.New("external review policy allowed signers path must be absolute")
		}
		if err := validateNoSymlinkPath(config.ExternalReviewPolicyAllowedSignersPath); err != nil {
			return fmt.Errorf("external review policy allowed signers: %w", err)
		}
	}
	if config.ExternalAutomaticReviewLedgerStoreRoot != "" {
		if !filepath.IsAbs(config.ExternalAutomaticReviewLedgerStoreRoot) {
			return errors.New("external automatic review ledger store path must be absolute")
		}
		if err := validateDirectory(config.ExternalAutomaticReviewLedgerStoreRoot,
			"external automatic review ledger store", true); err != nil {
			return err
		}
	}
	if config.ExternalAutomaticReviewIssuerLedgerStoreRoot != "" {
		if !filepath.IsAbs(config.ExternalAutomaticReviewIssuerLedgerStoreRoot) {
			return errors.New("external automatic review issuer ledger store path must be absolute")
		}
		if err := validateDirectory(config.ExternalAutomaticReviewIssuerLedgerStoreRoot,
			"external automatic review issuer ledger store", true); err != nil {
			return err
		}
		if config.ExternalAutomaticReviewLedgerStoreRoot != "" &&
			pathsOverlap(config.ExternalAutomaticReviewLedgerStoreRoot,
				config.ExternalAutomaticReviewIssuerLedgerStoreRoot) {
			return errors.New("automatic review signer and issuer ledger stores must be distinct")
		}
	}
	revocationPaths := map[string]string{
		"global revocation output store":      config.RevocationOutputStoreRoot,
		"global revocation state root":        config.RevocationStateRoot,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
		"external generation allowed signers": config.ExternalGenerationAllowedSignersPath,
		"external pointer allowed signers":    config.ExternalPointerAllowedSignersPath,
	}
	revocationPathCount := 0
	for label, value := range revocationPaths {
		if value == "" {
			continue
		}
		revocationPathCount++
		if !filepath.IsAbs(value) {
			return fmt.Errorf("%s path must be absolute", label)
		}
	}
	if revocationPathCount != 0 && revocationPathCount != len(revocationPaths) {
		return errors.New("global revocation materialization configuration must be complete")
	}
	if revocationPathCount != 0 {
		if err := validateDirectory(config.RevocationOutputStoreRoot, "global revocation output store", true); err != nil {
			return err
		}
		if err := validateDirectory(config.RevocationStateRoot, "global revocation state root", true); err != nil {
			return err
		}
		for label, path := range map[string]string{
			"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
			"external generation allowed signers": config.ExternalGenerationAllowedSignersPath,
			"external pointer allowed signers":    config.ExternalPointerAllowedSignersPath,
		} {
			if err := validateNoSymlinkPath(path); err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
		}
	}
	for _, store := range []string{
		config.TaskManifestStoreRoot, config.RetrievalStoreRoot, config.RetrievalStateRoot,
		config.EvidenceStoreRoot, config.OutputStoreRoot,
	} {
		if isWithin(store, config.ExternalAllowedSignersPath) {
			return errors.New("external allowed signers must remain outside materialization stores")
		}
		if config.ExternalReviewPolicyAllowedSignersPath != "" &&
			isWithin(store, config.ExternalReviewPolicyAllowedSignersPath) {
			return errors.New("external review policy allowed signers must remain outside materialization stores")
		}
		if config.ExternalAutomaticReviewLedgerStoreRoot != "" &&
			pathsOverlap(store, config.ExternalAutomaticReviewLedgerStoreRoot) {
			return errors.New("external automatic review ledger store must not overlap materialization stores")
		}
		if config.ExternalAutomaticReviewIssuerLedgerStoreRoot != "" &&
			pathsOverlap(store, config.ExternalAutomaticReviewIssuerLedgerStoreRoot) {
			return errors.New("external automatic review issuer ledger store must not overlap materialization stores")
		}
	}
	if revocationPathCount != 0 {
		if config.ExternalAutomaticReviewLedgerStoreRoot != "" &&
			(pathsOverlap(config.RevocationOutputStoreRoot, config.ExternalAutomaticReviewLedgerStoreRoot) ||
				pathsOverlap(config.RevocationStateRoot, config.ExternalAutomaticReviewLedgerStoreRoot)) {
			return errors.New("external automatic review ledger store must not overlap revocation stores")
		}
		if config.ExternalAutomaticReviewIssuerLedgerStoreRoot != "" &&
			(pathsOverlap(config.RevocationOutputStoreRoot, config.ExternalAutomaticReviewIssuerLedgerStoreRoot) ||
				pathsOverlap(config.RevocationStateRoot, config.ExternalAutomaticReviewIssuerLedgerStoreRoot)) {
			return errors.New("external automatic review issuer ledger store must not overlap revocation stores")
		}
		for _, trust := range []string{
			config.ExternalRevocationAllowedSignersPath,
			config.ExternalGenerationAllowedSignersPath,
			config.ExternalPointerAllowedSignersPath,
		} {
			for _, store := range []string{
				config.TaskManifestStoreRoot, config.RetrievalStoreRoot, config.RetrievalStateRoot,
				config.EvidenceStoreRoot, config.OutputStoreRoot, config.RevocationOutputStoreRoot,
				config.RevocationStateRoot,
			} {
				if isWithin(store, trust) {
					return errors.New("global revocation trust roots must remain outside materialization stores")
				}
			}
		}
	}
	return nil
}

func validateMaterializationRequest(request EvidencePackMaterializationRequest) error {
	if request.SchemaVersion != schemaVersion || request.RequestKind != "evidence_pack_materialization_request" {
		return errors.New("materialization request schema or kind is unsupported")
	}
	if !validPrefixedHexDigest(request.TaskEvidenceManifestID, "task-evidence-manifest:") ||
		!validDigest(request.TaskEvidenceManifestHash) || !validDigest(request.TaskEvidenceManifestDocumentSHA256) {
		return errors.New("materialization request task manifest identity is invalid")
	}
	if request.MaterializationProfile != evidencePackProfile {
		return errors.New("materialization profile is unsupported")
	}
	if _, err := parseCanonicalUTC(request.MaterializedAt); err != nil {
		return fmt.Errorf("materialized_at: %w", err)
	}
	if err := validateSortedUnique("selector_ids", request.SelectorIDs, maxSelectors); err != nil || len(request.SelectorIDs) < 1 {
		if err != nil {
			return err
		}
		return errors.New("materialization request requires at least one selector")
	}
	if len(request.SelectorQueries) != len(request.SelectorIDs) {
		return errors.New("materialization request selector queries do not cover every selected selector")
	}
	for index, selectorQuery := range request.SelectorQueries {
		if selectorQuery.SelectorID != request.SelectorIDs[index] ||
			!validBoundedString(selectorQuery.Query, maxQueryBytes, false) ||
			!validDigest(selectorQuery.QuerySHA256) || selectorQuery.QuerySHA256 != digestBytes([]byte(selectorQuery.Query)) {
			return errors.New("materialization request selector query binding is invalid")
		}
	}
	if err := validateSortedUnique("source_link_ids", request.SourceLinkIDs, maxEvidencePackItems); err != nil {
		return err
	}
	if err := validateGenerationStatus(request.ExpectedRetrievalStatus); err != nil {
		return fmt.Errorf("expected retrieval status: %w", err)
	}
	materializedAt, _ := parseCanonicalUTC(request.MaterializedAt)
	pointerUpdatedAt, _ := parseCanonicalUTC(*request.ExpectedRetrievalStatus.UpdatedAt)
	if pointerUpdatedAt.After(materializedAt) {
		return errors.New("materialization time predates the expected current pointer")
	}
	if request.Budgets.LatencyMilliseconds < 100 || request.Budgets.LatencyMilliseconds > 30_000 {
		return errors.New("materialization latency budget must be between 100 and 30000 milliseconds")
	}
	if request.Budgets.MaximumEvidenceItems < 1 || request.Budgets.MaximumEvidenceItems > maxEvidencePackItems ||
		len(request.SourceLinkIDs) > request.Budgets.MaximumEvidenceItems {
		return errors.New("materialization evidence item budget is invalid or exceeded")
	}
	if request.Budgets.MaximumUniquePayloadBytes < 1 || request.Budgets.MaximumUniquePayloadBytes > int64(maxEvidencePackItems)*maxEvidencePayloadBytes {
		return errors.New("materialization payload byte budget is invalid")
	}
	if request.Budgets.MaximumPackManifestBytes < 1024 || request.Budgets.MaximumPackManifestBytes > int(maxEvidencePackBytes) {
		return errors.New("materialization pack manifest byte budget is invalid")
	}
	core, err := json.Marshal(request.EvidencePackMaterializationRequestCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if request.MaterializationRequestPayloadSHA256 != hash ||
		request.MaterializationRequestID != "evidence-pack-request:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("materialization request immutable identity does not match its canonical payload")
	}
	return nil
}

func validateGenerationStatus(status EvidencePackGenerationStatus) error {
	if status.State != "ok" || status.ErrorCode != "" || status.Revision < 1 ||
		status.CurrentGenerationID == nil || status.CurrentGenerationSHA256 == nil || status.PointerID == nil ||
		status.TransitionReceiptID == nil || status.UpdatedAt == nil {
		return errors.New("retrieval generation status is not a complete successful current state")
	}
	if !validPrefixedDigest(*status.CurrentGenerationID, "retrieval-generation:") ||
		!validDigest(*status.CurrentGenerationSHA256) ||
		!validPrefixedDigest(*status.PointerID, "retrieval-pointer:") ||
		!validPrefixedDigest(*status.TransitionReceiptID, "retrieval-receipt:") {
		return errors.New("retrieval generation status identity is invalid")
	}
	if _, err := parseCanonicalUTC(*status.UpdatedAt); err != nil {
		return errors.New("retrieval generation status updated_at is invalid")
	}
	if (status.PreviousGenerationID == nil) != (status.PreviousGenerationSHA256 == nil) {
		return errors.New("retrieval generation status previous generation binding is incomplete")
	}
	if status.PreviousGenerationID != nil &&
		(!validPrefixedDigest(*status.PreviousGenerationID, "retrieval-generation:") || !validDigest(*status.PreviousGenerationSHA256)) {
		return errors.New("retrieval generation status previous generation identity is invalid")
	}
	return nil
}

func validateCurrentRetrievalResponse(response currentRetrievalResponse, limit int) error {
	if response.State != "current" || response.AuthorityState != "evaluated_current" || response.Profile != "lexical" ||
		!response.ServingEligible || !response.CurrentEligible || response.ErrorCode != "" {
		return errors.New("retrieval response is not serving-eligible evaluated current authority")
	}
	if !validPrefixedDigest(response.PointerID, "retrieval-pointer:") || response.PointerRevision < 1 ||
		!validPrefixedDigest(response.TransitionReceiptID, "retrieval-receipt:") ||
		!validPrefixedDigest(response.CurrentGenerationID, "retrieval-generation:") ||
		!validDigest(response.CurrentGenerationSHA256) ||
		!validPrefixedDigest(response.QualityReportID, "retrieval-quality-report:") ||
		!validPrefixedDigest(response.EvaluationDatasetID, "retrieval-evaluation-suite:") ||
		!validPrefixedDigest(response.EvaluationMetricsID, "retrieval-evaluation-metrics:") ||
		!validPrefixedDigest(response.CandidateManifestID, "retrieval-candidate:") {
		return errors.New("retrieval response evaluated-current lineage is invalid")
	}
	if _, err := parseCanonicalUTC(response.GenerationCreatedAt); err != nil {
		return errors.New("retrieval response generation_created_at is invalid")
	}
	if response.FreshnessState != "fresh" || len(response.Results) > limit {
		return errors.New("retrieval response freshness or result bound is invalid")
	}
	switch response.ResultState {
	case "ok":
		if len(response.Results) == 0 {
			return errors.New("retrieval ok response contains no evidence")
		}
	case "empty":
		if len(response.Results) != 0 {
			return errors.New("retrieval empty response contains evidence")
		}
	default:
		return errors.New("retrieval response result_state is not materializable")
	}
	if err := validateSortedUnique("current query terms", response.QueryTerms, 32); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(response.Results))
	for _, hit := range response.Results {
		if hit.Score < 1 || len(hit.Excerpt) > 1 || !utf8.ValidString(hit.Excerpt) || strings.ContainsRune(hit.Excerpt, '\x00') {
			return errors.New("current retrieval hit score or bounded excerpt is invalid")
		}
		if err := validateSortedUnique("current retrieval matched terms", hit.MatchedTerms, 32); err != nil || len(hit.MatchedTerms) < 1 {
			return errors.New("current retrieval hit matched terms are invalid")
		}
		if err := validateRetrievalEvidence(hit.Evidence); err != nil {
			return err
		}
		if _, exists := seen[hit.Evidence.SpanID]; exists {
			return errors.New("current retrieval response repeats an evidence span")
		}
		seen[hit.Evidence.SpanID] = struct{}{}
	}
	return nil
}

func validateTaskEvidenceManifest(manifest TaskEvidenceManifest) error {
	coreBytes, err := json.Marshal(manifest.TaskEvidenceManifestCore)
	if err != nil {
		return err
	}
	hash := digestBytes(coreBytes)
	if manifest.ManifestHash != hash || manifest.ManifestID != "task-evidence-manifest:"+strings.TrimPrefix(hash, "sha256:") {
		return errors.New("task evidence manifest immutable identity does not match its canonical payload")
	}
	if manifest.SchemaVersion != schemaVersion || manifest.ManifestKind != "task_evidence_manifest" ||
		manifest.CompilerVersion != compilerVersion || manifest.MaterializationState != "references_only" || manifest.PublishableEligible {
		return errors.New("task evidence manifest contract is unsupported")
	}
	if _, err := parseCanonicalUTC(manifest.CompiledAt); err != nil || manifest.TimeSource != "explicit_request_as_of" {
		return errors.New("task evidence manifest time contract is invalid")
	}
	for label, value := range map[string]string{
		"request_id": manifest.RequestID, "registry_generation": manifest.RegistryGeneration,
		"evidence_generation": manifest.EvidenceGeneration, "project_state_version": manifest.ProjectStateVersion,
	} {
		if !validBoundedString(value, maxIdentifierBytes, false) {
			return fmt.Errorf("task evidence manifest %s is invalid", label)
		}
	}
	if !validPrefixedHexDigest(manifest.RequestID, "task-evidence-request:") || !validDigest(manifest.RequestPayloadSHA256) ||
		!validPrefixedDigest(manifest.EvidenceGeneration, "evidence-manifest:") ||
		!validDigest(manifest.RetrievalExecutableSHA256) || !validDigest(manifest.RetrievalCandidateSHA256) ||
		!validDigest(manifest.AdmissionPolicySHA256) {
		return errors.New("task evidence manifest immutable dependencies are invalid")
	}
	if err := validatePolicyVersions(manifest.PolicyVersions); err != nil {
		return err
	}
	for label, values := range map[string][]string{
		"selector_ids": manifest.SelectorIDs, "source_link_ids": manifest.SourceLinkIDs,
		"gap_ids": manifest.GapIDs, "overlay_ids": manifest.OverlayIDs,
		"invalidation_keys": manifest.InvalidationKeys,
	} {
		if err := validateSortedUnique(label, values, maxFacetValues*4); err != nil {
			return err
		}
	}
	if len(manifest.SelectorCoverage) != len(manifest.SelectorIDs) {
		return errors.New("task evidence manifest selector coverage is incomplete")
	}
	linkByID := make(map[string]SourceLink, len(manifest.SourceLinks))
	for index, link := range manifest.SourceLinks {
		if err := validateSourceLink(link); err != nil {
			return err
		}
		if index > 0 && manifest.SourceLinks[index-1].SourceLinkID >= link.SourceLinkID {
			return errors.New("task evidence source links must be sorted and unique")
		}
		linkByID[link.SourceLinkID] = link
	}
	gapByID := make(map[string]EvidenceGap, len(manifest.Gaps))
	for index, gap := range manifest.Gaps {
		if err := validateEvidenceGap(gap, manifest.RequestID); err != nil {
			return err
		}
		if index > 0 && manifest.Gaps[index-1].GapID >= gap.GapID {
			return errors.New("task evidence gaps must be sorted and unique")
		}
		gapByID[gap.GapID] = gap
	}
	if !reflect.DeepEqual(manifest.SourceLinkIDs, sortedKeys(linkByID)) || !reflect.DeepEqual(manifest.GapIDs, sortedKeys(gapByID)) {
		return errors.New("task evidence manifest aggregate IDs do not match embedded objects")
	}
	requiredComplete := true
	requiredCoverage := "sufficient"
	for index, coverage := range manifest.SelectorCoverage {
		if coverage.SelectorID != manifest.SelectorIDs[index] {
			return errors.New("task evidence selector coverage order differs from selector_ids")
		}
		if err := validateSelectorCoverage(coverage, linkByID, gapByID); err != nil {
			return err
		}
		if coverage.Required && coverage.CoverageState != "sufficient" {
			requiredComplete = false
			requiredCoverage = worseCoverage(requiredCoverage, coverage.CoverageState)
		}
	}
	if requiredComplete {
		requiredCoverage = "sufficient"
	}
	if manifest.RequiredCoverageComplete != requiredComplete || manifest.CoverageState != requiredCoverage {
		return errors.New("task evidence manifest aggregate coverage is inconsistent")
	}
	switch manifest.State {
	case "partial":
		if manifest.AuthorityState != "candidate_partial" || manifest.ReviewState != "review_required" ||
			manifest.SignatureState != "unsigned" || len(manifest.OverlayIDs) != 0 || manifest.ReviewAdmission != nil {
			return errors.New("candidate task evidence manifest overstates authority")
		}
	case "complete":
		if !manifest.RequiredCoverageComplete || manifest.AuthorityState != "reviewed_task_scoped" ||
			manifest.ReviewState != "accepted" || manifest.SignatureState != "verified_detached_review" ||
			len(manifest.OverlayIDs) != 1 || manifest.ReviewAdmission == nil {
			return errors.New("reviewed task evidence manifest authority contract is invalid")
		}
	default:
		return errors.New("task evidence manifest state is unsupported")
	}
	return nil
}

func validatePolicyVersions(values []PolicyVersion) error {
	if len(values) < 1 || len(values) > maxPolicyVersions {
		return errors.New("task evidence manifest policy_versions are invalid")
	}
	for index, value := range values {
		if !validBoundedString(value.PolicyID, maxIdentifierBytes, false) || !validDigest(value.SHA256) ||
			(index > 0 && values[index-1].PolicyID >= value.PolicyID) {
			return errors.New("task evidence manifest policy_versions are invalid")
		}
	}
	return nil
}

func validateSourceLink(link SourceLink) error {
	core, err := json.Marshal(link.SourceLinkCore)
	if err != nil {
		return err
	}
	if link.SourceLinkID != "source-link:"+strings.TrimPrefix(digestBytes(core), "sha256:") ||
		!validPrefixedHexDigest(link.SourceLinkID, "source-link:") {
		return errors.New("source link immutable identity is invalid")
	}
	if err := validateSortedUnique("source link selector_ids", link.SelectorIDs, maxSelectors); err != nil || len(link.SelectorIDs) < 1 {
		return errors.New("source link selector bindings are invalid")
	}
	for label, value := range map[string]string{
		"evidence_id": link.EvidenceID, "occurrence_id": link.OccurrenceID, "source_id": link.SourceID,
		"component_id": link.ComponentID, "component_version_id": link.ComponentVersionID,
		"channel_id": link.ChannelID, "canonical_source_uri": link.CanonicalSourceURI,
		"canonical_snapshot_uri": link.CanonicalSnapshotURI, "snapshot_manifest_id": link.SnapshotManifestID,
		"evidence_manifest_id": link.EvidenceManifestID, "snapshot_id": link.SnapshotID,
		"relative_path": link.RelativePath, "trust_envelope_id": link.TrustEnvelopeID,
	} {
		if !validBoundedString(value, maxIdentifierBytes*4, false) {
			return fmt.Errorf("source link %s is invalid", label)
		}
	}
	if !validDigest(link.RawSHA256) || !validDigest(link.PayloadSHA256) ||
		link.RawByteStart < 0 || link.RawByteEnd <= link.RawByteStart ||
		link.RawLineStart < 1 || link.RawLineEnd < link.RawLineStart || link.AccessScope != "public" {
		return errors.New("source link content, coordinates or access scope is invalid")
	}
	for _, value := range []string{link.FetchedAt, link.ObservedAt, link.FreshUntil} {
		if _, err := parseCanonicalUTC(value); err != nil {
			return errors.New("source link temporal evidence is invalid")
		}
	}
	if isDerivedAuthority(link.SourceID) || isDerivedAuthority(link.CanonicalSourceURI) || isDerivedAuthority(link.CanonicalSnapshotURI) {
		return errors.New("source link uses recursive derived authority")
	}
	return validateSortedHeadings(link.HeadingBreadcrumb)
}

func validateSortedHeadings(values []string) error {
	if len(values) > 64 {
		return errors.New("heading breadcrumb exceeds its bound")
	}
	for _, value := range values {
		if !validBoundedString(value, maxIdentifierBytes*2, true) {
			return errors.New("heading breadcrumb is invalid")
		}
	}
	return nil
}

func validateEvidenceGap(gap EvidenceGap, requestID string) error {
	core, err := json.Marshal(gap.EvidenceGapCore)
	if err != nil {
		return err
	}
	if gap.GapID != "evidence-gap:"+strings.TrimPrefix(digestBytes(core), "sha256:") || gap.RequestID != requestID {
		return errors.New("evidence gap immutable identity is invalid")
	}
	if !validBoundedString(gap.SelectorID, maxIdentifierBytes, false) || !coverageStateSupported(gap.CoverageState) ||
		gap.CoverageState == "sufficient" || !validBoundedString(gap.ReasonCode, maxIdentifierBytes, false) ||
		!validBoundedString(gap.RequiredAuthority, maxIdentifierBytes, false) ||
		!validBoundedString(gap.NextAction, maxIdentifierBytes, false) ||
		(gap.Severity != "blocking" && gap.Severity != "advisory") {
		return errors.New("evidence gap contract is invalid")
	}
	return validateSortedUnique("attempted_selectors", gap.AttemptedSelectors, maxSelectors)
}

func validateSelectorCoverage(coverage SelectorCoverage, links map[string]SourceLink, gaps map[string]EvidenceGap) error {
	if !validBoundedString(coverage.SelectorID, maxIdentifierBytes, false) || !validBoundedString(coverage.Purpose, maxPurposeBytes, false) ||
		!validDigest(coverage.QuerySHA256) || !coverageStateSupported(coverage.CoverageState) ||
		coverage.MaterializationState != "references_only" {
		return errors.New("selector coverage contract is invalid")
	}
	for label, values := range map[string][]string{
		"evidence_ids": coverage.EvidenceIDs, "source_link_ids": coverage.SourceLinkIDs, "gap_ids": coverage.GapIDs,
	} {
		if err := validateSortedUnique(label, values, maxEvidencePackItems); err != nil {
			return err
		}
	}
	if len(coverage.EvidenceIDs) != len(coverage.SourceLinkIDs) {
		return errors.New("selector coverage evidence and source-link cardinality differs")
	}
	boundEvidenceIDs := make([]string, 0, len(coverage.SourceLinkIDs))
	for _, linkID := range coverage.SourceLinkIDs {
		link, exists := links[linkID]
		if !exists || !contains(link.SelectorIDs, coverage.SelectorID) {
			return errors.New("selector coverage does not bind its exact source links")
		}
		boundEvidenceIDs = append(boundEvidenceIDs, link.EvidenceID)
	}
	sort.Strings(boundEvidenceIDs)
	if !reflect.DeepEqual(coverage.EvidenceIDs, boundEvidenceIDs) {
		return errors.New("selector coverage evidence IDs do not match its exact source links")
	}
	if coverage.CoverageState == "sufficient" && len(coverage.GapIDs) != 0 {
		return errors.New("sufficient selector coverage contains gaps")
	}
	if coverage.CoverageState != "sufficient" && len(coverage.GapIDs) != 1 {
		return errors.New("insufficient selector coverage lacks an exact gap")
	}
	for _, gapID := range coverage.GapIDs {
		gap, exists := gaps[gapID]
		if !exists || gap.SelectorID != coverage.SelectorID || gap.CoverageState != coverage.CoverageState || gap.Required != coverage.Required {
			return errors.New("selector coverage gap binding is invalid")
		}
	}
	return nil
}

func coverageStateSupported(value string) bool {
	switch value {
	case "sufficient", "partial", "conflicting", "stale", "unauthorized", "unavailable", "not_applicable":
		return true
	default:
		return false
	}
}

func validPrefixedDigest(value, prefix string) bool {
	return strings.HasPrefix(value, prefix) && validDigest(strings.TrimPrefix(value, prefix))
}

func validPrefixedHexDigest(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	hexDigest := strings.TrimPrefix(value, prefix)
	return len(hexDigest) == 64 && validDigest("sha256:"+hexDigest)
}

func validateNormalizedEvidenceManifest(manifest normalizedEvidenceManifest) (map[string]normalizedSpanBinding, error) {
	core, err := json.Marshal(manifest.normalizedEvidenceManifestCore)
	if err != nil {
		return nil, err
	}
	hash := digestBytes(core)
	if manifest.ManifestPayloadSHA256 != hash || manifest.ManifestID != "evidence-manifest:"+hash ||
		manifest.SchemaVersion != schemaVersion || manifest.ManifestKind != "knowledge_evidence" || manifest.State != "complete" ||
		manifest.ObjectLayout != "normalized/sha256/<first-two>/<hex>" {
		return nil, errors.New("normalized evidence manifest identity or contract is invalid")
	}
	if !validPrefixedDigest(manifest.InputManifestID, "snapshot-manifest:") || !validDigest(manifest.InputManifestPayloadSHA256) ||
		manifest.InputManifestID != "snapshot-manifest:"+manifest.InputManifestPayloadSHA256 ||
		!validBoundedString(manifest.InputSnapshotID, maxIdentifierBytes*2, false) || manifest.FileCount != len(manifest.Files) ||
		manifest.FileCount < 1 || manifest.SpanCount < 1 || manifest.RawByteSize < 1 || manifest.LogicalOutputByteSize < 1 ||
		manifest.UniquePayloadCount < 1 || manifest.UniquePayloadByteSize < 1 {
		return nil, errors.New("normalized evidence manifest aggregate contract is invalid")
	}
	if !validBoundedString(manifest.CompilerVersion, maxIdentifierBytes, false) ||
		!validBoundedString(manifest.SourceProfileVersion, maxIdentifierBytes, false) ||
		manifest.FileCount > maxEvidenceManifestFiles || manifest.SpanCount > maxEvidenceManifestSpans {
		return nil, errors.New("normalized evidence manifest version or count bound is invalid")
	}
	if err := validateNormalizedTrustEnvelope(manifest.TrustEnvelope); err != nil {
		return nil, err
	}
	bindings := make(map[string]normalizedSpanBinding, manifest.SpanCount)
	totalSpans := 0
	logicalBytes := int64(0)
	rawBytes := int64(0)
	uniquePayloads := map[string]int64{}
	seenOccurrences := make(map[string]struct{}, len(manifest.Files))
	previousPath := ""
	for fileIndex, file := range manifest.Files {
		if file.SnapshotID != manifest.InputSnapshotID || file.TrustEnvelopeID != manifest.TrustEnvelope.EnvelopeID ||
			!validBoundedString(file.OccurrenceID, maxIdentifierBytes*2, false) || validateRelativeObjectPath(file.RelativePath) != nil ||
			!validBoundedString(file.MediaType, maxIdentifierBytes, false) ||
			!validDigest(file.RawSHA256) || file.RawBlobID != "raw:"+file.RawSHA256 ||
			file.RawObjectPath != rawPayloadPath(file.RawSHA256) || file.RawByteSize < 1 ||
			!validBoundedString(file.SourceID, maxIdentifierBytes*2, false) ||
			!validBoundedString(file.ComponentID, maxIdentifierBytes*2, false) ||
			!validBoundedString(file.ComponentVersionID, maxIdentifierBytes*2, false) ||
			!validBoundedString(file.ChannelID, maxIdentifierBytes*2, false) ||
			!validBoundedString(file.ParserVersion, maxIdentifierBytes, false) ||
			!validBoundedString(file.ProfileVersion, maxIdentifierBytes, false) {
			return nil, errors.New("normalized evidence file contract is invalid")
		}
		if _, _, err := mime.ParseMediaType(file.MediaType); err != nil {
			return nil, errors.New("normalized evidence file media type is invalid")
		}
		if file.OccurrenceID != normalizedOccurrenceIdentity(manifest.InputManifestID, file) {
			return nil, errors.New("normalized evidence occurrence identity is invalid")
		}
		if fileIndex > 0 {
			first := manifest.Files[0]
			if file.SourceID != first.SourceID || file.ComponentID != first.ComponentID ||
				file.ComponentVersionID != first.ComponentVersionID || file.ChannelID != first.ChannelID {
				return nil, errors.New("normalized evidence files do not share one snapshot source lineage")
			}
		}
		if fileIndex > 0 && file.RelativePath <= previousPath {
			return nil, errors.New("normalized evidence files are not in strict lexical order")
		}
		previousPath = file.RelativePath
		if _, exists := seenOccurrences[file.OccurrenceID]; exists {
			return nil, errors.New("normalized evidence manifest repeats an occurrence identity")
		}
		seenOccurrences[file.OccurrenceID] = struct{}{}
		if file.RawByteSize > manifest.RawByteSize-rawBytes {
			return nil, errors.New("normalized evidence raw-byte aggregate overflows its manifest bound")
		}
		rawBytes += file.RawByteSize
		if len(file.Spans) < 1 {
			return nil, errors.New("normalized evidence file has no exact span partition")
		}
		previousEnd := int64(0)
		for ordinal, span := range file.Spans {
			if span.Ordinal != ordinal || span.TrustEnvelopeID != manifest.TrustEnvelope.EnvelopeID ||
				span.RawByteStart != previousEnd || span.RawByteEnd <= span.RawByteStart || span.RawByteEnd > file.RawByteSize ||
				span.RawLineStart < 1 || span.RawLineEnd < span.RawLineStart || span.ByteSize < 1 || span.ByteSize > maxEvidencePayloadBytes ||
				span.ByteSize != span.RawByteEnd-span.RawByteStart ||
				!validDigest(span.PayloadSHA256) || span.PayloadID != "normalized:"+span.PayloadSHA256 ||
				span.ObjectPath != normalizedPayloadPath(span.PayloadSHA256) || validateRelativeObjectPath(span.ObjectPath) != nil ||
				(span.Kind != "document" && span.Kind != "preamble" && span.Kind != "markdown_section") {
				return nil, errors.New("normalized evidence span contract is invalid")
			}
			previousEnd = span.RawByteEnd
			if err := validateSortedHeadings(span.HeadingBreadcrumb); err != nil {
				return nil, err
			}
			expectedID := normalizedSpanIdentity(file, span)
			if span.SpanID != expectedID || !validPrefixedDigest(span.SpanID, "evidence-span:") {
				return nil, errors.New("normalized evidence span identity is invalid")
			}
			if _, exists := bindings[span.SpanID]; exists {
				return nil, errors.New("normalized evidence manifest repeats a span identity")
			}
			if size, exists := uniquePayloads[span.PayloadSHA256]; exists && size != span.ByteSize {
				return nil, errors.New("normalized evidence payload identity has inconsistent size")
			}
			uniquePayloads[span.PayloadSHA256] = span.ByteSize
			bindings[span.SpanID] = normalizedSpanBinding{File: file, Span: span}
			totalSpans++
			if span.ByteSize > manifest.LogicalOutputByteSize-logicalBytes {
				return nil, errors.New("normalized evidence logical-byte aggregate overflows its manifest bound")
			}
			logicalBytes += span.ByteSize
		}
		if previousEnd != file.RawByteSize {
			return nil, errors.New("normalized evidence spans do not exactly partition their raw file")
		}
	}
	uniqueBytes := int64(0)
	for _, size := range uniquePayloads {
		if size > manifest.UniquePayloadByteSize-uniqueBytes {
			return nil, errors.New("normalized evidence unique-byte aggregate overflows its manifest bound")
		}
		uniqueBytes += size
	}
	if totalSpans != manifest.SpanCount || rawBytes != manifest.RawByteSize || logicalBytes != manifest.LogicalOutputByteSize ||
		len(uniquePayloads) != manifest.UniquePayloadCount || uniqueBytes != manifest.UniquePayloadByteSize {
		return nil, errors.New("normalized evidence manifest aggregate counts do not match its spans")
	}
	return bindings, nil
}

func validateNormalizedTrustEnvelope(envelope normalizedTrustEnvelope) error {
	core, err := json.Marshal(envelope.normalizedTrustEnvelopeCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if envelope.EnvelopePayloadSHA256 != hash || envelope.EnvelopeID != "trust-envelope:"+hash ||
		envelope.SchemaVersion != schemaVersion || envelope.EnvelopeKind != "untrusted_evidence_content" ||
		!validBoundedString(envelope.ProfileVersion, maxIdentifierBytes, false) ||
		envelope.ContentClass != "untrusted_source_data" || envelope.InstructionPolicy != "forbidden" ||
		envelope.ExecutionPolicy != "never" || envelope.ToolPolicy != "never" || envelope.InterpretationPolicy != "evidence_only" {
		return errors.New("normalized evidence trust envelope is invalid")
	}
	return nil
}

func validateRelativeObjectPath(value string) error {
	if !validBoundedString(value, maxIdentifierBytes*4, false) || strings.Contains(value, "\\") ||
		path.IsAbs(value) || path.Clean(value) != value || value == "." || strings.HasPrefix(value, "../") {
		return errors.New("object path is not canonical and relative")
	}
	return nil
}

func rawPayloadPath(rawHash string) string {
	hexDigest := strings.TrimPrefix(rawHash, "sha256:")
	if len(hexDigest) < 2 {
		return "invalid"
	}
	return path.Join("raw", "sha256", hexDigest[:2], hexDigest)
}

func normalizedCanonicalSnapshotURI(manifestID string) string {
	hexDigest := strings.TrimPrefix(manifestID, "snapshot-manifest:sha256:")
	return "urn:cauda:knowledge-snapshot:sha256:" + hexDigest
}

func normalizedSpanIdentity(file normalizedEvidenceFile, span normalizedEvidenceSpan) string {
	payload, _ := json.Marshal(struct {
		OccurrenceID      string   `json:"occurrence_id"`
		ParserVersion     string   `json:"parser_version"`
		ProfileVersion    string   `json:"profile_version"`
		Ordinal           int      `json:"ordinal"`
		Kind              string   `json:"kind"`
		HeadingBreadcrumb []string `json:"heading_breadcrumb"`
		RawByteStart      int64    `json:"raw_byte_start"`
		RawByteEnd        int64    `json:"raw_byte_end"`
		RawLineStart      int      `json:"raw_line_start"`
		RawLineEnd        int      `json:"raw_line_end"`
		PayloadSHA256     string   `json:"payload_sha256"`
		TrustEnvelopeID   string   `json:"trust_envelope_id"`
	}{file.OccurrenceID, file.ParserVersion, file.ProfileVersion, span.Ordinal, span.Kind,
		span.HeadingBreadcrumb, span.RawByteStart, span.RawByteEnd, span.RawLineStart,
		span.RawLineEnd, span.PayloadSHA256, span.TrustEnvelopeID})
	return "evidence-span:" + digestBytes(payload)
}

func normalizedOccurrenceIdentity(manifestID string, file normalizedEvidenceFile) string {
	payload, _ := json.Marshal(struct {
		ManifestID   string `json:"manifest_id"`
		SnapshotID   string `json:"snapshot_id"`
		RelativePath string `json:"relative_path"`
		RawSHA256    string `json:"raw_sha256"`
	}{manifestID, file.SnapshotID, file.RelativePath, file.RawSHA256})
	return "evidence-occurrence:" + digestBytes(payload)
}

func normalizedPayloadPath(payloadHash string) string {
	hexDigest := strings.TrimPrefix(payloadHash, "sha256:")
	if len(hexDigest) < 2 {
		return "invalid"
	}
	return path.Join("normalized", "sha256", hexDigest[:2], hexDigest)
}

func validateSelectedPayload(storeRoot string, span normalizedEvidenceSpan, maximum int64) ([]byte, error) {
	if maximum < 1 || maximum > maxEvidencePayloadBytes {
		return nil, errors.New("selected payload read bound is invalid")
	}
	absolute := filepath.Join(storeRoot, filepath.FromSlash(span.ObjectPath))
	if !isWithin(storeRoot, absolute) {
		return nil, errors.New("normalized payload escaped evidence store")
	}
	data, err := hashPinnedFile(absolute, "normalized evidence payload", span.PayloadSHA256, maximum)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(absolute)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 || info.Size() != span.ByteSize {
		return nil, errors.New("normalized evidence payload is not the exact immutable object")
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("normalized evidence payload is not safe UTF-8 text")
	}
	return data, nil
}

func selectedSelectorIDs(all []string, requested map[string]struct{}) []string {
	result := make([]string, 0, len(all))
	for _, value := range all {
		if _, selected := requested[value]; selected {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func validateEvidencePack(pack EvidencePack) error {
	core, err := json.Marshal(pack.EvidencePackCore)
	if err != nil {
		return err
	}
	hash := digestBytes(core)
	if pack.PackPayloadSHA256 != hash || pack.PackID != "evidence-pack:"+strings.TrimPrefix(hash, "sha256:") ||
		!validPrefixedHexDigest(pack.PackID, "evidence-pack:") {
		return errors.New("evidence pack immutable identity is invalid")
	}
	if pack.SchemaVersion != schemaVersion || pack.PackKind != "task_evidence_pack" || pack.State != "complete" ||
		pack.AuthorityState != "reviewed_task_scoped" || pack.ReviewState != "accepted" ||
		pack.SourceManifestSignatureState != "verified_detached_review" ||
		pack.PackSignatureState != "unsigned_deterministic_derivation" ||
		pack.MaterializationState != "exact_normalized_payload_references" || pack.PublishableEligible ||
		pack.CompilerVersion != evidencePackCompilerVersion || pack.MaterializationProfile != evidencePackProfile ||
		pack.TimeSource != "explicit_materialization_time" {
		return errors.New("evidence pack authority or materialization contract is invalid")
	}
	if _, err := parseCanonicalUTC(pack.MaterializedAt); err != nil {
		return err
	}
	if err := validateEvidencePackRetrievalBinding(pack.RetrievalBinding, pack.MaterializedAt); err != nil {
		return err
	}
	if !validPrefixedHexDigest(pack.MaterializationRequestID, "evidence-pack-request:") ||
		!validDigest(pack.MaterializationRequestPayloadSHA256) ||
		!validPrefixedHexDigest(pack.TaskEvidenceManifestID, "task-evidence-manifest:") ||
		!validDigest(pack.TaskEvidenceManifestHash) || !validDigest(pack.TaskEvidenceManifestDocumentSHA256) ||
		!validPrefixedHexDigest(pack.TaskEvidenceRequestID, "task-evidence-request:") ||
		!validDigest(pack.TaskEvidenceRequestPayloadSHA256) || !validPrefixedDigest(pack.EvidenceGeneration, "evidence-manifest:") ||
		!validDigest(pack.EvidenceManifestDocumentSHA256) || !validDigest(pack.RetrievalExecutableSHA256) ||
		!validDigest(pack.RetrievalCandidateSHA256) || !validDigest(pack.AdmissionPolicySHA256) {
		return errors.New("evidence pack immutable dependency binding is invalid")
	}
	for label, value := range map[string]string{
		"registry_generation": pack.RegistryGeneration, "project_state_version": pack.ProjectStateVersion,
	} {
		if !validBoundedString(value, maxIdentifierBytes*2, false) {
			return fmt.Errorf("evidence pack %s is invalid", label)
		}
	}
	if pack.TemporalCapsuleID != "" {
		return errors.New("evaluated-current evidence pack cannot claim a historical capsule")
	}
	for label, values := range map[string][]string{
		"selector_ids": pack.SelectorIDs, "source_link_ids": pack.SourceLinkIDs,
		"evidence_ids": pack.EvidenceIDs, "gap_ids": pack.GapIDs, "invalidation_keys": pack.InvalidationKeys,
	} {
		if err := validateSortedUnique(label, values, maxFacetValues*4); err != nil {
			return err
		}
	}
	if len(pack.SelectorCoverage) != len(pack.SelectorIDs) || len(pack.Items) != pack.ItemCount ||
		len(pack.Items) != len(pack.SourceLinkIDs) || len(pack.Items) != len(pack.EvidenceIDs) ||
		len(pack.Payloads) != pack.UniquePayloadCount {
		return errors.New("evidence pack aggregate counts are inconsistent")
	}
	itemByLink := make(map[string]EvidencePackItem, len(pack.Items))
	evidenceIDs := make([]string, 0, len(pack.Items))
	logicalBytes := int64(0)
	for index, item := range pack.Items {
		if item.SourceLinkID != pack.SourceLinkIDs[index] || !validPrefixedDigest(item.EvidenceID, "evidence-span:") ||
			!validPrefixedHexDigest(item.SourceLinkID, "source-link:") || !validDigest(item.RawSHA256) ||
			!validDigest(item.PayloadSHA256) || item.PayloadID != "normalized:"+item.PayloadSHA256 ||
			item.EvidenceManifestID != pack.EvidenceGeneration ||
			item.CanonicalSnapshotURI != normalizedCanonicalSnapshotURI(item.SnapshotManifestID) ||
			item.RawByteStart < 0 || item.RawByteEnd <= item.RawByteStart || item.RawLineStart < 1 ||
			item.RawLineEnd < item.RawLineStart || item.AccessScope != "public" {
			return errors.New("evidence pack item contract is invalid")
		}
		for label, value := range map[string]string{
			"occurrence_id": item.OccurrenceID, "source_id": item.SourceID, "component_id": item.ComponentID,
			"component_version_id": item.ComponentVersionID, "channel_id": item.ChannelID,
			"canonical_source_uri": item.CanonicalSourceURI, "canonical_snapshot_uri": item.CanonicalSnapshotURI,
			"snapshot_manifest_id": item.SnapshotManifestID, "evidence_manifest_id": item.EvidenceManifestID,
			"snapshot_id": item.SnapshotID, "relative_path": item.RelativePath, "trust_envelope_id": item.TrustEnvelopeID,
		} {
			if !validBoundedString(value, maxIdentifierBytes*4, false) {
				return fmt.Errorf("evidence pack item %s is invalid", label)
			}
		}
		if validateRelativeObjectPath(item.RelativePath) != nil || validateSortedHeadings(item.HeadingBreadcrumb) != nil ||
			(item.SpanKind != "document" && item.SpanKind != "preamble" && item.SpanKind != "markdown_section") {
			return errors.New("evidence pack item path, heading or span kind is invalid")
		}
		if item.SourceLinkID != evidencePackItemSourceLinkID(item) {
			return errors.New("evidence pack item source-link identity is invalid")
		}
		for _, value := range []string{item.FetchedAt, item.ObservedAt, item.FreshUntil} {
			if _, err := parseCanonicalUTC(value); err != nil {
				return errors.New("evidence pack item temporal evidence is invalid")
			}
		}
		materializedAt, _ := parseCanonicalUTC(pack.MaterializedAt)
		freshUntil, _ := parseCanonicalUTC(item.FreshUntil)
		if !freshUntil.After(materializedAt) {
			return errors.New("evidence pack contains evidence stale at materialization time")
		}
		if err := validateSortedUnique("evidence pack item selector_ids", item.SelectorIDs, maxSelectors); err != nil || len(item.SelectorIDs) < 1 {
			return errors.New("evidence pack item selector bindings are invalid")
		}
		if _, duplicate := itemByLink[item.SourceLinkID]; duplicate {
			return errors.New("evidence pack repeats a source link")
		}
		itemByLink[item.SourceLinkID] = item
		evidenceIDs = append(evidenceIDs, item.EvidenceID)
	}
	sort.Strings(evidenceIDs)
	if !reflect.DeepEqual(evidenceIDs, pack.EvidenceIDs) {
		return errors.New("evidence pack evidence IDs differ from embedded items")
	}
	payloadByID := make(map[string]EvidencePackPayload, len(pack.Payloads))
	uniqueBytes := int64(0)
	for index, payload := range pack.Payloads {
		if index > 0 && pack.Payloads[index-1].PayloadSHA256 >= payload.PayloadSHA256 {
			return errors.New("evidence pack payloads must be sorted and unique")
		}
		if !validDigest(payload.PayloadSHA256) || payload.PayloadID != "normalized:"+payload.PayloadSHA256 ||
			payload.PayloadObjectPath != normalizedPayloadPath(payload.PayloadSHA256) || payload.PayloadByteSize < 1 ||
			payload.PayloadByteSize > maxEvidencePayloadBytes || validateRelativeObjectPath(payload.PayloadObjectPath) != nil ||
			!validBoundedString(payload.MediaType, maxIdentifierBytes, false) ||
			!validBoundedString(payload.TrustEnvelopeID, maxIdentifierBytes*2, false) ||
			payload.ContentClass != "untrusted_source_data" || payload.InstructionPolicy != "forbidden" ||
			payload.ExecutionPolicy != "never" || payload.ToolPolicy != "never" || payload.InterpretationPolicy != "evidence_only" {
			return errors.New("evidence pack payload trust or identity contract is invalid")
		}
		if _, _, err := mime.ParseMediaType(payload.MediaType); err != nil {
			return errors.New("evidence pack payload media type is invalid")
		}
		if _, duplicate := payloadByID[payload.PayloadID]; duplicate {
			return errors.New("evidence pack repeats a payload identity")
		}
		payloadByID[payload.PayloadID] = payload
		uniqueBytes += payload.PayloadByteSize
	}
	for _, item := range pack.Items {
		payload, exists := payloadByID[item.PayloadID]
		if !exists || payload.PayloadSHA256 != item.PayloadSHA256 || payload.TrustEnvelopeID != item.TrustEnvelopeID {
			return errors.New("evidence pack item does not bind an exact pack payload")
		}
		logicalBytes += payload.PayloadByteSize
	}
	if logicalBytes != pack.LogicalPayloadByteSize || uniqueBytes != pack.UniquePayloadByteSize {
		return errors.New("evidence pack payload byte aggregates are inconsistent")
	}
	gapByID := make(map[string]EvidenceGap, len(pack.Gaps))
	for index, gap := range pack.Gaps {
		if err := validateEvidenceGap(gap, pack.TaskEvidenceRequestID); err != nil {
			return err
		}
		if index > 0 && pack.Gaps[index-1].GapID >= gap.GapID {
			return errors.New("evidence pack gaps must be sorted and unique")
		}
		gapByID[gap.GapID] = gap
	}
	if !reflect.DeepEqual(pack.GapIDs, sortedKeys(gapByID)) {
		return errors.New("evidence pack gap IDs differ from embedded gaps")
	}
	requiredComplete := true
	requiredCoverage := "sufficient"
	for index, coverage := range pack.SelectorCoverage {
		if coverage.SelectorID != pack.SelectorIDs[index] || !coverageStateSupported(coverage.ManifestCoverageState) ||
			(coverage.MaterializationState != "exact_payload_references" && coverage.MaterializationState != "gap_only") ||
			!validBoundedString(coverage.Purpose, maxPurposeBytes, false) || !validDigest(coverage.QuerySHA256) ||
			(coverage.RetrievalResultState != "ok" && coverage.RetrievalResultState != "empty") ||
			coverage.FreshnessState != "fresh" || coverage.CandidateManifestID != pack.RetrievalBinding.CandidateManifestID {
			return errors.New("evidence pack selector coverage is invalid")
		}
		if err := validateSortedUnique("evidence pack coverage gap IDs", coverage.GapIDs, maxEvidencePackItems); err != nil {
			return err
		}
		if err := validateSortedUnique("materialized evidence IDs", coverage.MaterializedEvidenceIDs, maxEvidencePackItems); err != nil {
			return err
		}
		if err := validateSortedUnique("materialized source-link IDs", coverage.MaterializedSourceLinkIDs, maxEvidencePackItems); err != nil {
			return err
		}
		if len(coverage.MaterializedEvidenceIDs) != len(coverage.MaterializedSourceLinkIDs) {
			return errors.New("evidence pack selector materialization cardinality differs")
		}
		for itemIndex, linkID := range coverage.MaterializedSourceLinkIDs {
			item, exists := itemByLink[linkID]
			if !exists || coverage.MaterializedEvidenceIDs[itemIndex] != item.EvidenceID || !contains(item.SelectorIDs, coverage.SelectorID) {
				return errors.New("evidence pack selector does not bind its exact items")
			}
		}
		for _, gapID := range coverage.GapIDs {
			gap, exists := gapByID[gapID]
			if !exists || gap.SelectorID != coverage.SelectorID || gap.Required != coverage.Required ||
				gap.CoverageState != coverage.ManifestCoverageState {
				return errors.New("evidence pack selector gap binding is invalid")
			}
		}
		if coverage.ManifestCoverageState == "sufficient" && len(coverage.GapIDs) != 0 {
			return errors.New("sufficient evidence pack selector contains gaps")
		}
		if coverage.ManifestCoverageState != "sufficient" && len(coverage.GapIDs) != 1 {
			return errors.New("insufficient evidence pack selector lacks its exact gap")
		}
		if coverage.MaterializationState == "gap_only" && (len(coverage.MaterializedSourceLinkIDs) != 0 || len(coverage.GapIDs) == 0) {
			return errors.New("gap-only selector materialization is inconsistent")
		}
		if coverage.MaterializationState == "exact_payload_references" && len(coverage.MaterializedSourceLinkIDs) == 0 {
			return errors.New("exact selector materialization contains no payload references")
		}
		if coverage.Required && coverage.ManifestCoverageState != "sufficient" {
			requiredComplete = false
			requiredCoverage = worseCoverage(requiredCoverage, coverage.ManifestCoverageState)
		}
	}
	if requiredComplete {
		requiredCoverage = "sufficient"
	}
	if pack.RequiredCoverageComplete != requiredComplete || pack.CoverageState != requiredCoverage {
		return errors.New("evidence pack aggregate coverage is inconsistent")
	}
	return nil
}

func evidencePackItemSourceLinkID(item EvidencePackItem) string {
	core := evidencePackItemSourceLinkCore(item)
	coreBytes, _ := json.Marshal(core)
	return "source-link:" + strings.TrimPrefix(digestBytes(coreBytes), "sha256:")
}

func evidencePackItemSourceLinkCore(item EvidencePackItem) SourceLinkCore {
	return SourceLinkCore{
		EvidenceID: item.EvidenceID, OccurrenceID: item.OccurrenceID, SourceID: item.SourceID,
		ComponentID: item.ComponentID, ComponentVersionID: item.ComponentVersionID, ChannelID: item.ChannelID,
		CanonicalSourceURI: item.CanonicalSourceURI, CanonicalSnapshotURI: item.CanonicalSnapshotURI,
		SnapshotManifestID: item.SnapshotManifestID, EvidenceManifestID: item.EvidenceManifestID,
		SnapshotID: item.SnapshotID, RelativePath: item.RelativePath,
		HeadingBreadcrumb: append([]string(nil), item.HeadingBreadcrumb...), RawSHA256: item.RawSHA256,
		PayloadSHA256: item.PayloadSHA256, RawByteStart: item.RawByteStart, RawByteEnd: item.RawByteEnd,
		RawLineStart: item.RawLineStart, RawLineEnd: item.RawLineEnd, FetchedAt: item.FetchedAt,
		ObservedAt: item.ObservedAt, FreshUntil: item.FreshUntil, AccessScope: item.AccessScope,
		TrustEnvelopeID: item.TrustEnvelopeID,
	}
}

func validateEvidencePackRetrievalBinding(binding EvidencePackRetrievalBinding, materializedAtText string) error {
	if binding.GenerationStatusState != "ok" || binding.State != "current" ||
		binding.AuthorityState != "evaluated_current" || binding.Profile != "lexical" ||
		!binding.ServingEligible || !binding.CurrentEligible ||
		binding.PointerRevision < 1 || !validPrefixedDigest(binding.PointerID, "retrieval-pointer:") ||
		!validPrefixedDigest(binding.TransitionReceiptID, "retrieval-receipt:") ||
		!validPrefixedDigest(binding.CurrentGenerationID, "retrieval-generation:") ||
		!validDigest(binding.CurrentGenerationDocumentSHA256) ||
		!validPrefixedDigest(binding.QualityReportID, "retrieval-quality-report:") ||
		!validPrefixedDigest(binding.EvaluationDatasetID, "retrieval-evaluation-suite:") ||
		!validPrefixedDigest(binding.EvaluationMetricsID, "retrieval-evaluation-metrics:") ||
		!validPrefixedDigest(binding.CandidateManifestID, "retrieval-candidate:") {
		return errors.New("evidence pack evaluated-current retrieval binding is invalid")
	}
	if (binding.PreviousGenerationID == nil) != (binding.PreviousGenerationDocumentSHA256 == nil) {
		return errors.New("evidence pack previous retrieval generation binding is incomplete")
	}
	if binding.PreviousGenerationID != nil &&
		(!validPrefixedDigest(*binding.PreviousGenerationID, "retrieval-generation:") ||
			!validDigest(*binding.PreviousGenerationDocumentSHA256)) {
		return errors.New("evidence pack previous retrieval generation binding is invalid")
	}
	pointerUpdatedAt, err := parseCanonicalUTC(binding.PointerUpdatedAt)
	if err != nil {
		return errors.New("evidence pack retrieval pointer time is invalid")
	}
	generationCreatedAt, err := parseCanonicalUTC(binding.GenerationCreatedAt)
	if err != nil || generationCreatedAt.After(pointerUpdatedAt) {
		return errors.New("evidence pack retrieval generation time is invalid")
	}
	materializedAt, _ := parseCanonicalUTC(materializedAtText)
	if pointerUpdatedAt.After(materializedAt) {
		return errors.New("evidence pack materialization predates its current pointer")
	}
	return nil
}
