package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

func Compile(config CompileConfig) (CompileResult, error) {
	if err := validateCompileConfig(config); err != nil {
		return CompileResult{}, err
	}
	if _, err := hashPinnedFile(config.RetrievalCandidatePath, "retrieval candidate", config.RetrievalCandidateSHA256, maxCandidateBytes); err != nil {
		return CompileResult{}, err
	}
	if _, err := hashPinnedFile(config.AdmissionPolicyPath, "admission policy", config.AdmissionPolicySHA256, maxPolicyBytes); err != nil {
		return CompileResult{}, err
	}
	requestBytes, err := readStableFile(config.RequestPath, "task evidence request", maxRequestBytes)
	if err != nil {
		return CompileResult{}, err
	}
	var request TaskEvidenceRequest
	if err := decodeStrictCanonical(requestBytes, &request); err != nil {
		return CompileResult{}, fmt.Errorf("task evidence request: %w", err)
	}
	if err := validateRequest(&request); err != nil {
		return CompileResult{}, fmt.Errorf("task evidence request: %w", err)
	}

	deadline := time.Duration(request.Budgets.LatencyMilliseconds) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()

	coverages := make([]SelectorCoverage, 0, len(request.Selectors))
	gaps := make([]EvidenceGap, 0, len(request.Selectors))
	links := map[string]SourceLink{}
	candidateManifestID := ""
	requiredCoverageComplete := true
	requiredCoverageState := "sufficient"

	for _, selector := range request.Selectors {
		response, invokeErr := invokeRetrieval(ctx, config, request, selector)
		if invokeErr != nil {
			return CompileResult{}, fmt.Errorf("selector %s: %w", selector.SelectorID, invokeErr)
		}
		if response.CandidateManifestID != "" {
			if candidateManifestID != "" && candidateManifestID != response.CandidateManifestID {
				return CompileResult{}, errors.New("retrieval backend changed candidate generation during compilation")
			}
			candidateManifestID = response.CandidateManifestID
		}
		coverage, selectedHits, reasonCode, nextAction, governance := classifySelector(request, selector, response)
		assessment := SelectorCoverage{
			SelectorID: selector.SelectorID, Required: selector.Required, Purpose: selector.Purpose,
			QuerySHA256: digestBytes([]byte(selector.Query)), CoverageState: coverage,
			RetrievalResultState: response.ResultState, FreshnessState: response.FreshnessState,
			CandidateManifestID: response.CandidateManifestID, EvidenceIDs: []string{},
			SourceLinkIDs: []string{}, GapIDs: []string{}, MaterializationState: "references_only",
		}
		for _, hit := range selectedHits {
			if hit.Evidence.EvidenceManifestID != request.EvidenceGeneration {
				return CompileResult{}, fmt.Errorf("selector %s returned evidence outside requested evidence_generation", selector.SelectorID)
			}
			link, linkErr := newSourceLink(hit.Evidence)
			if linkErr != nil {
				return CompileResult{}, fmt.Errorf("selector %s source link: %w", selector.SelectorID, linkErr)
			}
			existing, exists := links[link.SourceLinkID]
			if !exists {
				link.SelectorIDs = []string{selector.SelectorID}
				links[link.SourceLinkID] = link
			} else if !contains(existing.SelectorIDs, selector.SelectorID) {
				existing.SelectorIDs = append(existing.SelectorIDs, selector.SelectorID)
				sort.Strings(existing.SelectorIDs)
				links[link.SourceLinkID] = existing
			}
			assessment.EvidenceIDs = append(assessment.EvidenceIDs, hit.Evidence.SpanID)
			assessment.SourceLinkIDs = append(assessment.SourceLinkIDs, link.SourceLinkID)
		}
		sort.Strings(assessment.EvidenceIDs)
		sort.Strings(assessment.SourceLinkIDs)
		if coverage != "sufficient" {
			gap, gapErr := newGap(request, selector, coverage, reasonCode, nextAction, governance)
			if gapErr != nil {
				return CompileResult{}, gapErr
			}
			assessment.GapIDs = []string{gap.GapID}
			gaps = append(gaps, gap)
			if selector.Required {
				requiredCoverageComplete = false
				requiredCoverageState = worseCoverage(requiredCoverageState, coverage)
			}
		}
		coverages = append(coverages, assessment)
	}

	if err := validateExecutable(config.RetrievalExecutablePath, config.RetrievalExecutableSHA256); err != nil {
		return CompileResult{}, fmt.Errorf("retrieval executable changed during compilation: %w", err)
	}
	if _, err := hashPinnedFile(config.RetrievalCandidatePath, "retrieval candidate", config.RetrievalCandidateSHA256, maxCandidateBytes); err != nil {
		return CompileResult{}, fmt.Errorf("retrieval candidate changed during compilation: %w", err)
	}
	if _, err := hashPinnedFile(config.AdmissionPolicyPath, "admission policy", config.AdmissionPolicySHA256, maxPolicyBytes); err != nil {
		return CompileResult{}, fmt.Errorf("admission policy changed during compilation: %w", err)
	}

	sourceLinks := make([]SourceLink, 0, len(links))
	for _, linkID := range sortedKeys(links) {
		sourceLinks = append(sourceLinks, links[linkID])
	}
	sort.Slice(gaps, func(first, second int) bool { return gaps[first].GapID < gaps[second].GapID })
	selectorIDs := make([]string, 0, len(request.Selectors))
	for _, selector := range request.Selectors {
		selectorIDs = append(selectorIDs, selector.SelectorID)
	}
	sourceLinkIDs := make([]string, 0, len(sourceLinks))
	for _, link := range sourceLinks {
		sourceLinkIDs = append(sourceLinkIDs, link.SourceLinkID)
	}
	gapIDs := make([]string, 0, len(gaps))
	for _, gap := range gaps {
		gapIDs = append(gapIDs, gap.GapID)
	}
	if requiredCoverageComplete {
		requiredCoverageState = "sufficient"
	}
	core := TaskEvidenceManifestCore{
		SchemaVersion: schemaVersion, ManifestKind: "task_evidence_manifest",
		State: "partial", AuthorityState: "candidate_partial", ReviewState: "review_required",
		SignatureState: "unsigned", RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, CompilerVersion: compilerVersion,
		CompiledAt: request.RequestedAsOf, TimeSource: "explicit_request_as_of",
		RegistryGeneration: request.RegistryGeneration, EvidenceGeneration: request.EvidenceGeneration,
		ProjectStateVersion: request.ProjectStateVersion, TemporalCapsuleID: request.TemporalCapsuleID,
		PolicyVersions: request.PolicyVersions, OutputProfile: request.OutputProfile,
		CoverageState: requiredCoverageState, RequiredCoverageComplete: requiredCoverageComplete,
		PublishableEligible: false, MaterializationState: "references_only",
		RetrievalExecutableSHA256: config.RetrievalExecutableSHA256,
		RetrievalCandidateSHA256:  config.RetrievalCandidateSHA256,
		AdmissionPolicySHA256:     config.AdmissionPolicySHA256,
		SelectorIDs:               selectorIDs, SourceLinkIDs: sourceLinkIDs, GapIDs: gapIDs,
		OverlayIDs:       []string{},
		SelectorCoverage: coverages, SourceLinks: sourceLinks, Gaps: gaps,
		InvalidationKeys: manifestInvalidationKeys(request, config, candidateManifestID),
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return CompileResult{}, err
	}
	manifestHash := digestBytes(coreBytes)
	candidate := TaskEvidenceManifest{
		ManifestID:               "task-evidence-manifest:" + strings.TrimPrefix(manifestHash, "sha256:"),
		ManifestHash:             manifestHash,
		TaskEvidenceManifestCore: core,
	}
	if err := validateTaskEvidenceManifest(candidate); err != nil {
		return CompileResult{}, fmt.Errorf("compiled candidate failed internal validation: %w", err)
	}
	document, err := marshalDocument(candidate)
	if err != nil {
		return CompileResult{}, err
	}
	if len(document) > request.Budgets.MaximumManifestBytes {
		return CompileResult{}, errors.New("task evidence manifest exceeds request byte budget")
	}
	manifestPath, err := writeImmutableManifest(config.OutputStoreRoot, manifestHash, document)
	if err != nil {
		return CompileResult{}, err
	}
	reviewConfigured, err := validateReviewConfig(config)
	if err != nil {
		return CompileResult{}, err
	}
	if !reviewConfigured {
		return CompileResult{Manifest: candidate, ManifestPath: manifestPath}, nil
	}
	bundle, err := validateReviewBundle(config, request, candidate)
	if err != nil {
		return CompileResult{}, err
	}
	if err := revalidateCompileInputs(config, requestBytes); err != nil {
		return CompileResult{}, err
	}
	if err := revalidateReviewBundle(config, bundle); err != nil {
		return CompileResult{}, err
	}
	admission, err := commitReviewBundle(config, bundle, candidate)
	if err != nil {
		return CompileResult{}, err
	}
	admittedCore := candidate.TaskEvidenceManifestCore
	admittedCore.State = "complete"
	admittedCore.AuthorityState = "reviewed_task_scoped"
	admittedCore.ReviewState = "accepted"
	admittedCore.SignatureState = "verified_detached_review"
	admittedCore.OverlayIDs = []string{bundle.overlay.OverlayID}
	admittedCore.ReviewAdmission = &admission
	admittedCore.InvalidationKeys = append([]string(nil), candidate.InvalidationKeys...)
	admittedCore.InvalidationKeys = append(admittedCore.InvalidationKeys,
		"overlay="+bundle.overlay.OverlayID,
		"review_receipt="+bundle.receipt.ReceiptID,
		"review_trust_policy="+admission.TrustPolicySHA256,
	)
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		admittedCore.InvalidationKeys = append(admittedCore.InvalidationKeys,
			"automatic_review_policy="+admission.ReviewPolicyDocumentSHA256,
			"automatic_review_decision="+admission.AutomaticReviewDecisionDocumentSHA256,
			"automatic_review_intent="+admission.AutomaticReviewIntentDocumentSHA256,
			"automatic_review_ledger_anchor="+admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256,
		)
		if admission.AutomaticReviewIssuerDecisionDocumentSHA256 != "" {
			admittedCore.InvalidationKeys = append(admittedCore.InvalidationKeys,
				"automatic_review_issuer_policy="+admission.AutomaticReviewIssuerPolicyDocumentSHA256,
				"automatic_review_receipt_intent="+admission.AutomaticReviewReceiptIntentDocumentSHA256,
				"automatic_review_issuer_decision="+admission.AutomaticReviewIssuerDecisionDocumentSHA256,
				"automatic_review_issuer_intent="+admission.AutomaticReviewIssuerIntentDocumentSHA256,
				"automatic_review_issuer_ledger_anchor="+admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256,
			)
		}
	}
	sort.Strings(admittedCore.InvalidationKeys)
	admittedCore.InvalidationKeys = compactStrings(admittedCore.InvalidationKeys)
	admittedCoreBytes, err := json.Marshal(admittedCore)
	if err != nil {
		return CompileResult{}, err
	}
	admittedHash := digestBytes(admittedCoreBytes)
	admitted := TaskEvidenceManifest{
		ManifestID:               "task-evidence-manifest:" + strings.TrimPrefix(admittedHash, "sha256:"),
		ManifestHash:             admittedHash,
		TaskEvidenceManifestCore: admittedCore,
	}
	if err := validateTaskEvidenceManifest(admitted); err != nil {
		return CompileResult{}, fmt.Errorf("compiled reviewed manifest failed internal validation: %w", err)
	}
	admittedDocument, err := marshalDocument(admitted)
	if err != nil {
		return CompileResult{}, err
	}
	if len(admittedDocument) > request.Budgets.MaximumManifestBytes {
		return CompileResult{}, errors.New("reviewed task evidence manifest exceeds request byte budget")
	}
	if err := revalidateReviewBundle(config, bundle); err != nil {
		return CompileResult{}, err
	}
	admittedPath := ""
	publish := func() error {
		var publishErr error
		admittedPath, publishErr = writeImmutableManifest(config.OutputStoreRoot, admittedHash, admittedDocument)
		return publishErr
	}
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		if err := withAutomaticReviewAdmissionAuthority(config, bundle, admission, publish); err != nil {
			return CompileResult{}, err
		}
	} else if err := publish(); err != nil {
		return CompileResult{}, err
	}
	return CompileResult{Manifest: admitted, ManifestPath: admittedPath}, nil
}

func revalidateCompileInputs(config CompileConfig, originalRequest []byte) error {
	requestBytes, err := readStableFile(config.RequestPath, "task evidence request", maxRequestBytes)
	if err != nil || !bytes.Equal(originalRequest, requestBytes) {
		return errors.New("task evidence request changed during reviewed compilation")
	}
	if err := validateExecutable(config.RetrievalExecutablePath, config.RetrievalExecutableSHA256); err != nil {
		return fmt.Errorf("retrieval executable changed during reviewed compilation: %w", err)
	}
	if _, err := hashPinnedFile(config.RetrievalCandidatePath, "retrieval candidate", config.RetrievalCandidateSHA256, maxCandidateBytes); err != nil {
		return fmt.Errorf("retrieval candidate changed during reviewed compilation: %w", err)
	}
	if _, err := hashPinnedFile(config.AdmissionPolicyPath, "admission policy", config.AdmissionPolicySHA256, maxPolicyBytes); err != nil {
		return fmt.Errorf("admission policy changed during reviewed compilation: %w", err)
	}
	return nil
}

func compactStrings(values []string) []string {
	if len(values) == 0 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func classifySelector(request TaskEvidenceRequest, selector EvidenceSelector, response retrievalResponse) (string, []retrievalHit, string, string, bool) {
	hits := filterHits(request, selector, response.Results)
	switch response.ResultState {
	case "forbidden":
		return "unauthorized", nil, nonempty(response.ErrorCode, "retrieval_forbidden"), "request_scope_or_rights_governance_review", true
	case "backend_unavailable":
		return "unavailable", nil, nonempty(response.ErrorCode, "retrieval_backend_unavailable"), "restore_pinned_retrieval_backend", false
	case "empty":
		return "partial", nil, "no_matching_evidence", "bounded_research_or_selector_refinement", false
	case "stale":
		return "stale", hits, "evidence_stale", "refresh_reviewed_source_generation", false
	case "ok":
		if len(hits) == 0 {
			return "partial", nil, "selector_constraints_unmatched", "refine_selector_or_acquire_matching_source", false
		}
		if selector.AuthorityRequirement == "reviewed_primary" {
			return "partial", hits, "reviewed_primary_authority_unproven", "governance_review_authority_overlay", true
		}
		if selector.Jurisdiction != "" {
			return "partial", hits, "jurisdiction_unproven", "governance_review_jurisdiction_overlay", true
		}
		return "sufficient", hits, "", "", false
	default:
		return "unavailable", nil, "unsupported_retrieval_state", "restore_pinned_retrieval_backend", false
	}
}

func filterHits(request TaskEvidenceRequest, selector EvidenceSelector, hits []retrievalHit) []retrievalHit {
	result := make([]retrievalHit, 0, len(hits))
	for _, hit := range hits {
		evidence := hit.Evidence
		if selector.SourceOrAuthorityID != "" && selector.SourceOrAuthorityID != evidence.SourceID {
			continue
		}
		if selector.ComponentOrEntityID != "" && selector.ComponentOrEntityID != evidence.ComponentID {
			continue
		}
		if selector.VersionOrAsOf != "" && selector.VersionOrAsOf != request.RequestedAsOf && selector.VersionOrAsOf != evidence.ComponentVersionID {
			continue
		}
		result = append(result, hit)
	}
	sort.Slice(result, func(first, second int) bool { return result[first].Evidence.SpanID < result[second].Evidence.SpanID })
	return result
}

func newSourceLink(evidence RetrievalEvidence) (SourceLink, error) {
	core := SourceLinkCore{
		EvidenceID: evidence.SpanID, OccurrenceID: evidence.OccurrenceID,
		SourceID: evidence.SourceID, ComponentID: evidence.ComponentID,
		ComponentVersionID: evidence.ComponentVersionID, ChannelID: evidence.ChannelID,
		CanonicalSourceURI: evidence.CanonicalSourceURI, CanonicalSnapshotURI: evidence.CanonicalSnapshotURI,
		SnapshotManifestID: evidence.SnapshotManifestID, EvidenceManifestID: evidence.EvidenceManifestID,
		SnapshotID: evidence.SnapshotID, RelativePath: evidence.RelativePath,
		HeadingBreadcrumb: append([]string(nil), evidence.HeadingBreadcrumb...),
		RawSHA256:         evidence.RawSHA256, PayloadSHA256: evidence.PayloadSHA256,
		RawByteStart: evidence.RawByteStart, RawByteEnd: evidence.RawByteEnd,
		RawLineStart: evidence.RawLineStart, RawLineEnd: evidence.RawLineEnd,
		FetchedAt: evidence.FetchedAt, ObservedAt: evidence.ObservedAt,
		FreshUntil: evidence.FreshUntil, AccessScope: evidence.AccessScope,
		TrustEnvelopeID: evidence.TrustEnvelopeID,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return SourceLink{}, err
	}
	return SourceLink{SourceLinkID: "source-link:" + strings.TrimPrefix(digestBytes(coreBytes), "sha256:"), SourceLinkCore: core}, nil
}

func newGap(request TaskEvidenceRequest, selector EvidenceSelector, coverage, reason, nextAction string, governance bool) (EvidenceGap, error) {
	researchAllowed := request.Budgets.ResearchQueryLimit > 0 && !governance && (coverage == "partial" || coverage == "stale")
	severity := "advisory"
	if selector.Required {
		severity = "blocking"
	}
	core := EvidenceGapCore{
		RequestID: request.RequestID, SelectorID: selector.SelectorID, Required: selector.Required,
		CoverageState: coverage, ReasonCode: reason, RequiredAuthority: selector.AuthorityRequirement,
		AttemptedSelectors: []string{selector.SelectorID}, NextAction: nextAction,
		Severity: severity, ResearchAllowed: researchAllowed, GovernanceRequired: governance,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return EvidenceGap{}, err
	}
	return EvidenceGap{GapID: "evidence-gap:" + strings.TrimPrefix(digestBytes(coreBytes), "sha256:"), EvidenceGapCore: core}, nil
}

func manifestInvalidationKeys(request TaskEvidenceRequest, config CompileConfig, candidateManifestID string) []string {
	keys := map[string]struct{}{}
	for _, value := range request.InvalidationKeys {
		keys[value] = struct{}{}
	}
	for _, value := range []string{
		"request=" + request.RequestID,
		"registry_generation=" + request.RegistryGeneration,
		"evidence_generation=" + request.EvidenceGeneration,
		"project_state_version=" + request.ProjectStateVersion,
		"retrieval_executable=" + config.RetrievalExecutableSHA256,
		"retrieval_candidate=" + config.RetrievalCandidateSHA256,
		"admission_policy=" + config.AdmissionPolicySHA256,
	} {
		keys[value] = struct{}{}
	}
	if candidateManifestID != "" {
		keys["candidate_manifest="+candidateManifestID] = struct{}{}
	}
	if request.TemporalCapsuleID != "" {
		keys["temporal_capsule="+request.TemporalCapsuleID] = struct{}{}
	}
	return sortedKeys(keys)
}

func worseCoverage(current, candidate string) string {
	ranks := map[string]int{"sufficient": 0, "partial": 1, "stale": 2, "conflicting": 3, "unauthorized": 4, "unavailable": 5}
	if ranks[candidate] > ranks[current] {
		return candidate
	}
	return current
}

func contains(values []string, sought string) bool {
	index := sort.SearchStrings(values, sought)
	return index < len(values) && values[index] == sought
}

func nonempty(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
