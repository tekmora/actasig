package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

func MaterializeEvidencePack(config MaterializeConfig) (MaterializeResult, error) {
	var zero MaterializeResult
	if err := validateMaterializeConfig(config); err != nil {
		return zero, err
	}
	requestBytes, err := readStableFile(config.RequestPath, "evidence pack materialization request", maxEvidencePackRequestBytes)
	if err != nil {
		return zero, err
	}
	var request EvidencePackMaterializationRequest
	if err := decodeStrictCanonical(requestBytes, &request); err != nil {
		return zero, fmt.Errorf("evidence pack materialization request: %w", err)
	}
	if err := validateMaterializationRequest(request); err != nil {
		return zero, fmt.Errorf("evidence pack materialization request: %w", err)
	}

	manifestBytes, err := hashPinnedFile(config.TaskManifestPath, "task evidence manifest",
		config.TaskManifestDocumentSHA256, maxTaskManifestBytes)
	if err != nil {
		return zero, err
	}
	manifestInfo, err := readImmutableObject(config.TaskManifestPath, "task evidence manifest", maxTaskManifestBytes)
	if err != nil || !reflect.DeepEqual(manifestInfo, manifestBytes) {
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
	if request.TaskEvidenceManifestID != manifest.ManifestID || request.TaskEvidenceManifestHash != manifest.ManifestHash ||
		request.TaskEvidenceManifestDocumentSHA256 != config.TaskManifestDocumentSHA256 {
		return zero, errors.New("materialization request does not bind the exact task evidence manifest")
	}
	if manifest.TemporalCapsuleID != "" {
		return zero, errors.New("evaluated-current evidence pack materialization does not accept historical capsules")
	}
	if manifest.RetrievalExecutableSHA256 != config.RetrievalExecutableSHA256 ||
		manifest.AdmissionPolicySHA256 != config.AdmissionPolicySHA256 {
		return zero, errors.New("materialization retrieval executable or policy differs from the reviewed task evidence manifest")
	}
	if err := validateReviewedManifestForMaterialization(config, manifest, request.MaterializedAt); err != nil {
		return zero, err
	}
	revocationStatusBefore, err := readAutomaticReviewRevocationStatus(config, manifest, request.MaterializedAt, nil)
	if err != nil {
		return zero, err
	}

	coverageByID := make(map[string]SelectorCoverage, len(manifest.SelectorCoverage))
	for _, coverage := range manifest.SelectorCoverage {
		coverageByID[coverage.SelectorID] = coverage
	}
	selectorSet := make(map[string]struct{}, len(request.SelectorIDs))
	for _, selectorID := range request.SelectorIDs {
		if _, exists := coverageByID[selectorID]; !exists {
			return zero, fmt.Errorf("materialization selector %s is absent from the task evidence manifest", selectorID)
		}
		selectorSet[selectorID] = struct{}{}
	}

	deadline := time.Duration(request.Budgets.LatencyMilliseconds) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	retrievalBinding, currentLinksBySelector, statusBefore, err := validateMaterializationCurrentAuthority(
		ctx, config, request, manifest, coverageByID,
	)
	if err != nil {
		return zero, err
	}

	evidenceHash := strings.TrimPrefix(manifest.EvidenceGeneration, "evidence-manifest:")
	evidencePath, err := immutableObjectPath(config.EvidenceStoreRoot, "evidence-manifests", evidenceHash, ".json")
	if err != nil {
		return zero, err
	}
	evidenceBytes, err := readImmutableObject(evidencePath, "normalized evidence manifest", maxEvidenceManifestBytes)
	if err != nil {
		return zero, err
	}
	var evidenceManifest normalizedEvidenceManifest
	if err := decodeStrictCanonical(evidenceBytes, &evidenceManifest); err != nil {
		return zero, fmt.Errorf("normalized evidence manifest: %w", err)
	}
	spanByID, err := validateNormalizedEvidenceManifest(evidenceManifest)
	if err != nil {
		return zero, fmt.Errorf("normalized evidence manifest: %w", err)
	}
	if evidenceManifest.ManifestID != manifest.EvidenceGeneration {
		return zero, errors.New("task evidence manifest does not bind the loaded normalized evidence generation")
	}

	linkByID := make(map[string]SourceLink, len(manifest.SourceLinks))
	for _, link := range manifest.SourceLinks {
		linkByID[link.SourceLinkID] = link
	}

	items := make([]EvidencePackItem, 0, len(request.SourceLinkIDs))
	payloadByHash := map[string]EvidencePackPayload{}
	selectedSpans := map[string]normalizedEvidenceSpan{}
	evidenceIDs := make([]string, 0, len(request.SourceLinkIDs))
	logicalBytes := int64(0)
	uniqueBytes := int64(0)
	materializedLinksBySelector := map[string][]string{}
	materializedEvidenceBySelector := map[string][]string{}
	for _, sourceLinkID := range request.SourceLinkIDs {
		link, exists := linkByID[sourceLinkID]
		if !exists {
			return zero, fmt.Errorf("materialization source link %s is absent from the task evidence manifest", sourceLinkID)
		}
		selectedSelectors := selectedSelectorIDs(link.SelectorIDs, selectorSet)
		if len(selectedSelectors) == 0 {
			return zero, fmt.Errorf("materialization source link %s is unrelated to the selected selectors", sourceLinkID)
		}
		for _, selectorID := range selectedSelectors {
			currentLink, exists := currentLinksBySelector[selectorID][sourceLinkID]
			if !exists || !reflect.DeepEqual(currentLink.SourceLinkCore, link.SourceLinkCore) {
				return zero, fmt.Errorf("source link %s is not an exact result of selector %s through evaluated current retrieval", sourceLinkID, selectorID)
			}
		}
		binding, exists := spanByID[link.EvidenceID]
		if !exists {
			return zero, fmt.Errorf("source link %s span is absent from the normalized evidence manifest", sourceLinkID)
		}
		if err := validateSourceLinkEvidenceBinding(link, evidenceManifest, binding); err != nil {
			return zero, fmt.Errorf("source link %s: %w", sourceLinkID, err)
		}
		if manifest.TemporalCapsuleID == "" {
			materializedAt, _ := parseCanonicalUTC(request.MaterializedAt)
			freshUntil, _ := parseCanonicalUTC(link.FreshUntil)
			if !freshUntil.After(materializedAt) {
				return zero, fmt.Errorf("source link %s is stale at materialization time", sourceLinkID)
			}
		}
		payloadBytes, err := validateSelectedPayload(config.EvidenceStoreRoot, binding.Span, maxEvidencePayloadBytes)
		if err != nil {
			return zero, fmt.Errorf("source link %s: %w", sourceLinkID, err)
		}
		if int64(len(payloadBytes)) != binding.Span.ByteSize {
			return zero, fmt.Errorf("source link %s normalized payload size differs from its span", sourceLinkID)
		}
		logicalBytes += binding.Span.ByteSize
		payload, alreadySelected := payloadByHash[binding.Span.PayloadSHA256]
		if !alreadySelected {
			payload = EvidencePackPayload{
				PayloadID: binding.Span.PayloadID, PayloadSHA256: binding.Span.PayloadSHA256,
				PayloadObjectPath: binding.Span.ObjectPath, PayloadByteSize: binding.Span.ByteSize,
				MediaType: binding.File.MediaType, TrustEnvelopeID: evidenceManifest.TrustEnvelope.EnvelopeID,
				ContentClass:         evidenceManifest.TrustEnvelope.ContentClass,
				InstructionPolicy:    evidenceManifest.TrustEnvelope.InstructionPolicy,
				ExecutionPolicy:      evidenceManifest.TrustEnvelope.ExecutionPolicy,
				ToolPolicy:           evidenceManifest.TrustEnvelope.ToolPolicy,
				InterpretationPolicy: evidenceManifest.TrustEnvelope.InterpretationPolicy,
			}
			payloadByHash[binding.Span.PayloadSHA256] = payload
			selectedSpans[binding.Span.PayloadSHA256] = binding.Span
			uniqueBytes += binding.Span.ByteSize
		} else if payload.PayloadByteSize != binding.Span.ByteSize || payload.PayloadObjectPath != binding.Span.ObjectPath ||
			payload.MediaType != binding.File.MediaType || payload.TrustEnvelopeID != binding.Span.TrustEnvelopeID {
			return zero, errors.New("one normalized payload identity has conflicting materialization metadata")
		}
		if uniqueBytes > request.Budgets.MaximumUniquePayloadBytes {
			return zero, errors.New("evidence pack exceeds its unique payload byte budget")
		}
		item := evidencePackItem(link, selectedSelectors, binding)
		items = append(items, item)
		evidenceIDs = append(evidenceIDs, link.EvidenceID)
		for _, selectorID := range selectedSelectors {
			materializedLinksBySelector[selectorID] = append(materializedLinksBySelector[selectorID], link.SourceLinkID)
			materializedEvidenceBySelector[selectorID] = append(materializedEvidenceBySelector[selectorID], link.EvidenceID)
		}
	}

	selectorCoverages := make([]EvidencePackSelectorCoverage, 0, len(request.SelectorIDs))
	gaps := make([]EvidenceGap, 0, len(request.SelectorIDs))
	gapIDs := make([]string, 0, len(request.SelectorIDs))
	gapByID := make(map[string]EvidenceGap, len(manifest.Gaps))
	for _, gap := range manifest.Gaps {
		gapByID[gap.GapID] = gap
	}
	selectedRequiredComplete := true
	selectedCoverageState := "sufficient"
	for _, selectorID := range request.SelectorIDs {
		coverage := coverageByID[selectorID]
		links := materializedLinksBySelector[selectorID]
		evidence := materializedEvidenceBySelector[selectorID]
		sort.Strings(links)
		sort.Strings(evidence)
		state := "exact_payload_references"
		if len(links) == 0 {
			if len(coverage.GapIDs) == 0 {
				return zero, fmt.Errorf("selector %s has sufficient evidence but no source link was selected", selectorID)
			}
			state = "gap_only"
		}
		for _, gapID := range coverage.GapIDs {
			gaps = append(gaps, gapByID[gapID])
			gapIDs = append(gapIDs, gapID)
		}
		selectorCoverages = append(selectorCoverages, EvidencePackSelectorCoverage{
			SelectorID: selectorID, Required: coverage.Required, Purpose: coverage.Purpose,
			QuerySHA256: coverage.QuerySHA256, ManifestCoverageState: coverage.CoverageState,
			RetrievalResultState: coverage.RetrievalResultState, FreshnessState: coverage.FreshnessState,
			CandidateManifestID: coverage.CandidateManifestID, MaterializedEvidenceIDs: evidence,
			MaterializedSourceLinkIDs: links, GapIDs: append([]string(nil), coverage.GapIDs...),
			MaterializationState: state,
		})
		if coverage.Required && coverage.CoverageState != "sufficient" {
			selectedRequiredComplete = false
			selectedCoverageState = worseCoverage(selectedCoverageState, coverage.CoverageState)
		}
	}
	if selectedRequiredComplete {
		selectedCoverageState = "sufficient"
	}
	sort.Strings(evidenceIDs)
	sort.Slice(gaps, func(first, second int) bool { return gaps[first].GapID < gaps[second].GapID })
	sort.Strings(gapIDs)

	payloads := make([]EvidencePackPayload, 0, len(payloadByHash))
	for _, hash := range sortedKeys(payloadByHash) {
		payloads = append(payloads, payloadByHash[hash])
	}
	invalidationKeys := append([]string(nil), manifest.InvalidationKeys...)
	invalidationKeys = append(invalidationKeys,
		"evidence_manifest_document="+digestBytes(evidenceBytes),
		"evidence_pack_request="+request.MaterializationRequestID,
		"retrieval_current_generation="+retrievalBinding.CurrentGenerationID,
		"retrieval_current_generation_document="+retrievalBinding.CurrentGenerationDocumentSHA256,
		"retrieval_current_pointer="+retrievalBinding.PointerID,
		"retrieval_transition_receipt="+retrievalBinding.TransitionReceiptID,
		"task_evidence_manifest="+manifest.ManifestID,
		"task_evidence_manifest_document="+config.TaskManifestDocumentSHA256,
	)
	if manifest.ReviewAdmission != nil &&
		manifest.ReviewAdmission.AdmissionMethod == automaticReviewAdmissionMethod {
		invalidationKeys = append(invalidationKeys, // gitleaks:allow -- public content identities, never credentials
			"global_revocation_pointer="+revocationStatusBefore.PointerID,
			"global_revocation_generation="+revocationStatusBefore.CurrentGenerationID,
			"global_revocation_registration="+revocationStatusBefore.CurrentRegistrationID,
		)
	}
	for _, payload := range payloads {
		invalidationKeys = append(invalidationKeys, "normalized_payload="+payload.PayloadSHA256)
	}
	sort.Strings(invalidationKeys)
	invalidationKeys = compactStrings(invalidationKeys)

	core := EvidencePackCore{
		SchemaVersion: schemaVersion, PackKind: "task_evidence_pack", State: "complete",
		AuthorityState: manifest.AuthorityState, ReviewState: manifest.ReviewState,
		SourceManifestSignatureState: manifest.SignatureState, PackSignatureState: "unsigned_deterministic_derivation",
		MaterializationState: "exact_normalized_payload_references", PublishableEligible: false,
		MaterializationRequestID:            request.MaterializationRequestID,
		MaterializationRequestPayloadSHA256: request.MaterializationRequestPayloadSHA256,
		TaskEvidenceManifestID:              manifest.ManifestID, TaskEvidenceManifestHash: manifest.ManifestHash,
		TaskEvidenceManifestDocumentSHA256: config.TaskManifestDocumentSHA256,
		TaskEvidenceRequestID:              manifest.RequestID, TaskEvidenceRequestPayloadSHA256: manifest.RequestPayloadSHA256,
		CompilerVersion: evidencePackCompilerVersion, MaterializedAt: request.MaterializedAt,
		TimeSource: "explicit_materialization_time", RegistryGeneration: manifest.RegistryGeneration,
		EvidenceGeneration: manifest.EvidenceGeneration, EvidenceManifestDocumentSHA256: digestBytes(evidenceBytes),
		ProjectStateVersion: manifest.ProjectStateVersion, TemporalCapsuleID: manifest.TemporalCapsuleID,
		RetrievalExecutableSHA256: manifest.RetrievalExecutableSHA256,
		RetrievalCandidateSHA256:  manifest.RetrievalCandidateSHA256,
		AdmissionPolicySHA256:     manifest.AdmissionPolicySHA256,
		RetrievalBinding:          retrievalBinding,
		MaterializationProfile:    request.MaterializationProfile, CoverageState: selectedCoverageState,
		RequiredCoverageComplete: selectedRequiredComplete, SelectorIDs: append([]string(nil), request.SelectorIDs...),
		SourceLinkIDs: append([]string(nil), request.SourceLinkIDs...), EvidenceIDs: evidenceIDs, GapIDs: gapIDs,
		ItemCount: len(items), UniquePayloadCount: len(payloads), LogicalPayloadByteSize: logicalBytes,
		UniquePayloadByteSize: uniqueBytes, SelectorCoverage: selectorCoverages,
		Items: items, Payloads: payloads, Gaps: gaps, InvalidationKeys: invalidationKeys,
	}
	coreBytes, err := json.Marshal(core)
	if err != nil {
		return zero, err
	}
	packHash := digestBytes(coreBytes)
	pack := EvidencePack{PackID: "evidence-pack:" + strings.TrimPrefix(packHash, "sha256:"),
		PackPayloadSHA256: packHash, EvidencePackCore: core}
	if err := validateEvidencePack(pack); err != nil {
		return zero, fmt.Errorf("generated evidence pack: %w", err)
	}
	document, err := marshalDocument(pack)
	if err != nil {
		return zero, err
	}
	if len(document) > request.Budgets.MaximumPackManifestBytes {
		return zero, errors.New("evidence pack exceeds its manifest byte budget")
	}
	if err := revalidateMaterializationInputs(config, requestBytes, manifestBytes, evidencePath, evidenceBytes); err != nil {
		return zero, err
	}
	if err := validateReviewedManifestForMaterialization(config, manifest, request.MaterializedAt); err != nil {
		return zero, fmt.Errorf("review authority changed during materialization: %w", err)
	}
	for _, payloadHash := range sortedKeys(selectedSpans) {
		if _, err := validateSelectedPayload(config.EvidenceStoreRoot, selectedSpans[payloadHash], maxEvidencePayloadBytes); err != nil {
			return zero, fmt.Errorf("normalized payload changed during materialization: %w", err)
		}
	}
	statusAfter, err := invokeGenerationStatus(ctx, config, request.MaterializedAt)
	if err != nil {
		return zero, fmt.Errorf("final retrieval generation status: %w", err)
	}
	if !reflect.DeepEqual(statusAfter, request.ExpectedRetrievalStatus) || !reflect.DeepEqual(statusAfter, statusBefore) {
		return zero, errors.New("retrieval generation status changed during materialization")
	}
	if _, err := hashPinnedFile(config.AdmissionPolicyPath, "admission policy", config.AdmissionPolicySHA256, maxPolicyBytes); err != nil {
		return zero, fmt.Errorf("admission policy changed during materialization: %w", err)
	}
	packPath := ""
	publish := func(state *globalRevocationStateStore) error {
		return withAutomaticReviewMaterializationAuthority(config, manifest, request.MaterializedAt,
			func() error {
				revocationStatusAfter, err := readAutomaticReviewRevocationStatus(
					config, manifest, request.MaterializedAt, state)
				if err != nil {
					return fmt.Errorf("global revocation authority changed during materialization: %w", err)
				}
				if !reflect.DeepEqual(revocationStatusAfter, revocationStatusBefore) {
					return errors.New("global revocation authority changed during materialization")
				}
				packPath, err = writeImmutableEvidencePack(config.OutputStoreRoot, packHash, document)
				return err
			})
	}
	if manifest.ReviewAdmission != nil &&
		manifest.ReviewAdmission.AdmissionMethod == automaticReviewAdmissionMethod {
		if err := withGlobalRevocationPointerLock(config.RevocationStateRoot, publish); err != nil {
			return zero, err
		}
	} else if err := publish(nil); err != nil {
		return zero, err
	}
	return MaterializeResult{Pack: pack, PackPath: packPath, PackDocumentSHA256: digestBytes(document)}, nil
}

func validateMaterializationCurrentAuthority(
	ctx context.Context,
	config MaterializeConfig,
	request EvidencePackMaterializationRequest,
	manifest TaskEvidenceManifest,
	coverageByID map[string]SelectorCoverage,
) (EvidencePackRetrievalBinding, map[string]map[string]SourceLink, EvidencePackGenerationStatus, error) {
	status, err := invokeGenerationStatus(ctx, config, request.MaterializedAt)
	if err != nil {
		return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("initial retrieval generation status: %w", err)
	}
	if !reflect.DeepEqual(status, request.ExpectedRetrievalStatus) {
		return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, errors.New("retrieval generation status does not match the materialization request")
	}

	linksBySelector := make(map[string]map[string]SourceLink, len(request.SelectorQueries))
	var observed EvidencePackRetrievalBinding
	for _, selectorQuery := range request.SelectorQueries {
		coverage := coverageByID[selectorQuery.SelectorID]
		if selectorQuery.QuerySHA256 != coverage.QuerySHA256 {
			return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s query does not match the reviewed task evidence manifest", selectorQuery.SelectorID)
		}
		response, invokeErr := invokeCurrentRetrieval(ctx, config, request.MaterializedAt, selectorQuery)
		if invokeErr != nil {
			return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s: %w", selectorQuery.SelectorID, invokeErr)
		}
		if err := validateCurrentResponseStatus(response, status); err != nil {
			return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s: %w", selectorQuery.SelectorID, err)
		}
		if response.CandidateManifestID != coverage.CandidateManifestID ||
			response.ResultState != coverage.RetrievalResultState || response.FreshnessState != coverage.FreshnessState {
			return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s evaluated-current result differs from reviewed coverage", selectorQuery.SelectorID)
		}
		binding := retrievalBindingFrom(status, response)
		if observed.State == "" {
			observed = binding
		} else if !reflect.DeepEqual(observed, binding) {
			return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, errors.New("evaluated-current lineage changed between selector queries")
		}
		currentLinks := make(map[string]SourceLink, len(response.Results))
		for _, hit := range response.Results {
			if hit.Evidence.EvidenceManifestID != manifest.EvidenceGeneration {
				return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s returned evidence outside the reviewed evidence generation", selectorQuery.SelectorID)
			}
			link, linkErr := newSourceLink(hit.Evidence)
			if linkErr != nil {
				return EvidencePackRetrievalBinding{}, nil, EvidencePackGenerationStatus{}, fmt.Errorf("selector %s current source link: %w", selectorQuery.SelectorID, linkErr)
			}
			currentLinks[link.SourceLinkID] = link
		}
		linksBySelector[selectorQuery.SelectorID] = currentLinks
	}
	return observed, linksBySelector, status, nil
}

func validateCurrentResponseStatus(response currentRetrievalResponse, status EvidencePackGenerationStatus) error {
	if response.PointerID != *status.PointerID || response.PointerRevision != status.Revision ||
		response.TransitionReceiptID != *status.TransitionReceiptID ||
		response.CurrentGenerationID != *status.CurrentGenerationID ||
		response.CurrentGenerationSHA256 != *status.CurrentGenerationSHA256 {
		return errors.New("current-query response does not match the requested generation-status identity")
	}
	return nil
}

func retrievalBindingFrom(status EvidencePackGenerationStatus, response currentRetrievalResponse) EvidencePackRetrievalBinding {
	return EvidencePackRetrievalBinding{
		GenerationStatusState: status.State,
		State:                 response.State, AuthorityState: response.AuthorityState, Profile: response.Profile,
		ServingEligible: response.ServingEligible, CurrentEligible: response.CurrentEligible,
		PointerID: response.PointerID, PointerRevision: response.PointerRevision,
		TransitionReceiptID:              response.TransitionReceiptID,
		CurrentGenerationID:              response.CurrentGenerationID,
		CurrentGenerationDocumentSHA256:  response.CurrentGenerationSHA256,
		PreviousGenerationID:             status.PreviousGenerationID,
		PreviousGenerationDocumentSHA256: status.PreviousGenerationSHA256,
		PointerUpdatedAt:                 *status.UpdatedAt, GenerationCreatedAt: response.GenerationCreatedAt,
		QualityReportID: response.QualityReportID, EvaluationDatasetID: response.EvaluationDatasetID,
		EvaluationMetricsID: response.EvaluationMetricsID, CandidateManifestID: response.CandidateManifestID,
	}
}

func validateSourceLinkEvidenceBinding(link SourceLink, manifest normalizedEvidenceManifest, binding normalizedSpanBinding) error {
	file, span := binding.File, binding.Span
	if link.EvidenceManifestID != manifest.ManifestID || link.SnapshotManifestID != manifest.InputManifestID ||
		link.CanonicalSnapshotURI != normalizedCanonicalSnapshotURI(manifest.InputManifestID) ||
		link.SnapshotID != manifest.InputSnapshotID || link.EvidenceID != span.SpanID ||
		link.OccurrenceID != file.OccurrenceID || link.SourceID != file.SourceID ||
		link.ComponentID != file.ComponentID || link.ComponentVersionID != file.ComponentVersionID ||
		link.ChannelID != file.ChannelID || link.RelativePath != file.RelativePath || link.RawSHA256 != file.RawSHA256 ||
		link.PayloadSHA256 != span.PayloadSHA256 || link.TrustEnvelopeID != span.TrustEnvelopeID ||
		link.RawByteStart != span.RawByteStart || link.RawByteEnd != span.RawByteEnd ||
		link.RawLineStart != span.RawLineStart || link.RawLineEnd != span.RawLineEnd ||
		!reflect.DeepEqual(link.HeadingBreadcrumb, span.HeadingBreadcrumb) {
		return errors.New("source link differs from the immutable normalized evidence span")
	}
	return nil
}

func evidencePackItem(link SourceLink, selectors []string, binding normalizedSpanBinding) EvidencePackItem {
	return EvidencePackItem{
		EvidenceID: link.EvidenceID, SourceLinkID: link.SourceLinkID, SelectorIDs: selectors,
		OccurrenceID: link.OccurrenceID, SourceID: link.SourceID, ComponentID: link.ComponentID,
		ComponentVersionID: link.ComponentVersionID, ChannelID: link.ChannelID,
		CanonicalSourceURI: link.CanonicalSourceURI, CanonicalSnapshotURI: link.CanonicalSnapshotURI,
		SnapshotManifestID: link.SnapshotManifestID, EvidenceManifestID: link.EvidenceManifestID,
		SnapshotID: link.SnapshotID, RelativePath: link.RelativePath,
		HeadingBreadcrumb: append([]string(nil), link.HeadingBreadcrumb...), SpanKind: binding.Span.Kind,
		RawSHA256: link.RawSHA256, PayloadID: binding.Span.PayloadID, PayloadSHA256: link.PayloadSHA256,
		RawByteStart: link.RawByteStart, RawByteEnd: link.RawByteEnd,
		RawLineStart: link.RawLineStart, RawLineEnd: link.RawLineEnd,
		FetchedAt: link.FetchedAt, ObservedAt: link.ObservedAt, FreshUntil: link.FreshUntil,
		AccessScope: link.AccessScope, TrustEnvelopeID: link.TrustEnvelopeID,
	}
}

func revalidateMaterializationInputs(config MaterializeConfig, requestBytes, manifestBytes []byte, evidencePath string, evidenceBytes []byte) error {
	checks := []struct {
		path    string
		label   string
		maximum int64
		want    []byte
	}{
		{config.RequestPath, "evidence pack materialization request", maxEvidencePackRequestBytes, requestBytes},
		{config.TaskManifestPath, "task evidence manifest", maxTaskManifestBytes, manifestBytes},
		{evidencePath, "normalized evidence manifest", maxEvidenceManifestBytes, evidenceBytes},
	}
	for _, check := range checks {
		current, err := readStableFile(check.path, check.label, check.maximum)
		if err != nil || !reflect.DeepEqual(current, check.want) {
			return fmt.Errorf("%s changed during materialization", check.label)
		}
	}
	return nil
}
