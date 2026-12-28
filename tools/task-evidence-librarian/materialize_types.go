package main

type EvidencePackBudget struct {
	LatencyMilliseconds       int   `json:"latency_milliseconds"`
	MaximumEvidenceItems      int   `json:"maximum_evidence_items"`
	MaximumUniquePayloadBytes int64 `json:"maximum_unique_payload_bytes"`
	MaximumPackManifestBytes  int   `json:"maximum_pack_manifest_bytes"`
}

type EvidencePackSelectorQuery struct {
	SelectorID  string `json:"selector_id"`
	Query       string `json:"query"`
	QuerySHA256 string `json:"query_sha256"`
}

// EvidencePackGenerationStatus is an exact successful generation-status
// snapshot. A materialization request carries this value as a compare-and-swap
// expectation; the materializer must observe it both before and after all
// current queries.
type EvidencePackGenerationStatus struct {
	State                    string  `json:"state"`
	CurrentGenerationID      *string `json:"current_generation_id"`
	CurrentGenerationSHA256  *string `json:"current_generation_document_sha256"`
	PreviousGenerationID     *string `json:"previous_generation_id"`
	PreviousGenerationSHA256 *string `json:"previous_generation_document_sha256"`
	PointerID                *string `json:"pointer_id"`
	Revision                 int     `json:"revision"`
	TransitionReceiptID      *string `json:"transition_receipt_id"`
	UpdatedAt                *string `json:"updated_at"`
	ErrorCode                string  `json:"error_code,omitempty"`
}

type EvidencePackMaterializationRequestCore struct {
	SchemaVersion                      string                       `json:"schema_version"`
	RequestKind                        string                       `json:"request_kind"`
	TaskEvidenceManifestID             string                       `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string                       `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string                       `json:"task_evidence_manifest_document_sha256"`
	MaterializedAt                     string                       `json:"materialized_at"`
	MaterializationProfile             string                       `json:"materialization_profile"`
	SelectorIDs                        []string                     `json:"selector_ids"`
	SelectorQueries                    []EvidencePackSelectorQuery  `json:"selector_queries"`
	SourceLinkIDs                      []string                     `json:"source_link_ids"`
	ExpectedRetrievalStatus            EvidencePackGenerationStatus `json:"expected_retrieval_status"`
	Budgets                            EvidencePackBudget           `json:"budgets"`
}

type EvidencePackMaterializationRequest struct {
	MaterializationRequestID            string `json:"materialization_request_id"`
	MaterializationRequestPayloadSHA256 string `json:"materialization_request_payload_sha256"`
	EvidencePackMaterializationRequestCore
}

type EvidencePackPayload struct {
	PayloadID            string `json:"payload_id"`
	PayloadSHA256        string `json:"payload_sha256"`
	PayloadObjectPath    string `json:"payload_object_path"`
	PayloadByteSize      int64  `json:"payload_byte_size"`
	MediaType            string `json:"media_type"`
	TrustEnvelopeID      string `json:"trust_envelope_id"`
	ContentClass         string `json:"content_class"`
	InstructionPolicy    string `json:"instruction_policy"`
	ExecutionPolicy      string `json:"execution_policy"`
	ToolPolicy           string `json:"tool_policy"`
	InterpretationPolicy string `json:"interpretation_policy"`
}

type EvidencePackItem struct {
	EvidenceID           string   `json:"evidence_id"`
	SourceLinkID         string   `json:"source_link_id"`
	SelectorIDs          []string `json:"selector_ids"`
	OccurrenceID         string   `json:"occurrence_id"`
	SourceID             string   `json:"source_id"`
	ComponentID          string   `json:"component_id"`
	ComponentVersionID   string   `json:"component_version_id"`
	ChannelID            string   `json:"channel_id"`
	CanonicalSourceURI   string   `json:"canonical_source_uri"`
	CanonicalSnapshotURI string   `json:"canonical_snapshot_uri"`
	SnapshotManifestID   string   `json:"snapshot_manifest_id"`
	EvidenceManifestID   string   `json:"evidence_manifest_id"`
	SnapshotID           string   `json:"snapshot_id"`
	RelativePath         string   `json:"relative_path"`
	HeadingBreadcrumb    []string `json:"heading_breadcrumb"`
	SpanKind             string   `json:"span_kind"`
	RawSHA256            string   `json:"raw_sha256"`
	PayloadID            string   `json:"payload_id"`
	PayloadSHA256        string   `json:"payload_sha256"`
	RawByteStart         int64    `json:"raw_byte_start"`
	RawByteEnd           int64    `json:"raw_byte_end"`
	RawLineStart         int      `json:"raw_line_start"`
	RawLineEnd           int      `json:"raw_line_end"`
	FetchedAt            string   `json:"fetched_at"`
	ObservedAt           string   `json:"observed_at"`
	FreshUntil           string   `json:"fresh_until"`
	AccessScope          string   `json:"access_scope"`
	TrustEnvelopeID      string   `json:"trust_envelope_id"`
}

type EvidencePackSelectorCoverage struct {
	SelectorID                string   `json:"selector_id"`
	Required                  bool     `json:"required"`
	Purpose                   string   `json:"purpose"`
	QuerySHA256               string   `json:"query_sha256"`
	ManifestCoverageState     string   `json:"manifest_coverage_state"`
	RetrievalResultState      string   `json:"retrieval_result_state"`
	FreshnessState            string   `json:"freshness_state,omitempty"`
	CandidateManifestID       string   `json:"candidate_manifest_id,omitempty"`
	MaterializedEvidenceIDs   []string `json:"materialized_evidence_ids"`
	MaterializedSourceLinkIDs []string `json:"materialized_source_link_ids"`
	GapIDs                    []string `json:"gap_ids"`
	MaterializationState      string   `json:"materialization_state"`
}

// EvidencePackRetrievalBinding is the exact evaluated-current authority
// observed through knowledge-retrieval's public generation-status and
// current-query contracts. It deliberately carries no caller-selectable
// candidate or generation path.
type EvidencePackRetrievalBinding struct {
	GenerationStatusState            string  `json:"generation_status_state"`
	State                            string  `json:"state"`
	AuthorityState                   string  `json:"authority_state"`
	Profile                          string  `json:"profile"`
	ServingEligible                  bool    `json:"serving_eligible"`
	CurrentEligible                  bool    `json:"current_eligible"`
	PointerID                        string  `json:"pointer_id"`
	PointerRevision                  int     `json:"pointer_revision"`
	TransitionReceiptID              string  `json:"transition_receipt_id"`
	CurrentGenerationID              string  `json:"current_generation_id"`
	CurrentGenerationDocumentSHA256  string  `json:"current_generation_document_sha256"`
	PreviousGenerationID             *string `json:"previous_generation_id"`
	PreviousGenerationDocumentSHA256 *string `json:"previous_generation_document_sha256"`
	PointerUpdatedAt                 string  `json:"pointer_updated_at"`
	GenerationCreatedAt              string  `json:"generation_created_at"`
	QualityReportID                  string  `json:"quality_report_id"`
	EvaluationDatasetID              string  `json:"evaluation_dataset_id"`
	EvaluationMetricsID              string  `json:"evaluation_metrics_id"`
	CandidateManifestID              string  `json:"candidate_manifest_id"`
}

type EvidencePackCore struct {
	SchemaVersion                       string                         `json:"schema_version"`
	PackKind                            string                         `json:"pack_kind"`
	State                               string                         `json:"state"`
	AuthorityState                      string                         `json:"authority_state"`
	ReviewState                         string                         `json:"review_state"`
	SourceManifestSignatureState        string                         `json:"source_manifest_signature_state"`
	PackSignatureState                  string                         `json:"pack_signature_state"`
	MaterializationState                string                         `json:"materialization_state"`
	PublishableEligible                 bool                           `json:"publishable_eligible"`
	MaterializationRequestID            string                         `json:"materialization_request_id"`
	MaterializationRequestPayloadSHA256 string                         `json:"materialization_request_payload_sha256"`
	TaskEvidenceManifestID              string                         `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash            string                         `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256  string                         `json:"task_evidence_manifest_document_sha256"`
	TaskEvidenceRequestID               string                         `json:"task_evidence_request_id"`
	TaskEvidenceRequestPayloadSHA256    string                         `json:"task_evidence_request_payload_sha256"`
	CompilerVersion                     string                         `json:"compiler_version"`
	MaterializedAt                      string                         `json:"materialized_at"`
	TimeSource                          string                         `json:"time_source"`
	RegistryGeneration                  string                         `json:"registry_generation"`
	EvidenceGeneration                  string                         `json:"evidence_generation"`
	EvidenceManifestDocumentSHA256      string                         `json:"evidence_manifest_document_sha256"`
	ProjectStateVersion                 string                         `json:"project_state_version"`
	TemporalCapsuleID                   string                         `json:"temporal_capsule_id,omitempty"`
	RetrievalExecutableSHA256           string                         `json:"retrieval_executable_sha256"`
	RetrievalCandidateSHA256            string                         `json:"retrieval_candidate_sha256"`
	AdmissionPolicySHA256               string                         `json:"admission_policy_sha256"`
	RetrievalBinding                    EvidencePackRetrievalBinding   `json:"retrieval_binding"`
	MaterializationProfile              string                         `json:"materialization_profile"`
	CoverageState                       string                         `json:"coverage_state"`
	RequiredCoverageComplete            bool                           `json:"required_coverage_complete"`
	SelectorIDs                         []string                       `json:"selector_ids"`
	SourceLinkIDs                       []string                       `json:"source_link_ids"`
	EvidenceIDs                         []string                       `json:"evidence_ids"`
	GapIDs                              []string                       `json:"gap_ids"`
	ItemCount                           int                            `json:"item_count"`
	UniquePayloadCount                  int                            `json:"unique_payload_count"`
	LogicalPayloadByteSize              int64                          `json:"logical_payload_byte_size"`
	UniquePayloadByteSize               int64                          `json:"unique_payload_byte_size"`
	SelectorCoverage                    []EvidencePackSelectorCoverage `json:"selector_coverage"`
	Items                               []EvidencePackItem             `json:"items"`
	Payloads                            []EvidencePackPayload          `json:"payloads"`
	Gaps                                []EvidenceGap                  `json:"gaps"`
	InvalidationKeys                    []string                       `json:"invalidation_keys"`
}

type EvidencePack struct {
	PackID            string `json:"pack_id"`
	PackPayloadSHA256 string `json:"pack_payload_sha256"`
	EvidencePackCore
}

type MaterializeConfig struct {
	RequestPath                                  string
	TaskManifestPath                             string
	TaskManifestDocumentSHA256                   string
	TaskManifestStoreRoot                        string
	RetrievalExecutablePath                      string
	RetrievalExecutableSHA256                    string
	RetrievalStoreRoot                           string
	RetrievalStateRoot                           string
	EvidenceStoreRoot                            string
	AdmissionPolicyPath                          string
	AdmissionPolicySHA256                        string
	OutputStoreRoot                              string
	ExternalAllowedSignersPath                   string
	ExternalReviewPolicyAllowedSignersPath       string
	ExternalAutomaticReviewLedgerStoreRoot       string
	ExternalAutomaticReviewIssuerLedgerStoreRoot string
	RevocationOutputStoreRoot                    string
	RevocationStateRoot                          string
	ExternalRevocationAllowedSignersPath         string
	ExternalGenerationAllowedSignersPath         string
	ExternalPointerAllowedSignersPath            string
}

type MaterializeResult struct {
	Pack               EvidencePack
	PackPath           string
	PackDocumentSHA256 string
}

// These are private, strict copies of knowledge-retrieval's final public
// generation-status and current-query JSON contracts. Keeping the copies local
// avoids a source dependency between two command packages while still making
// unknown or changed response fields fail closed.
type currentRetrievalResponse struct {
	State                   string         `json:"state"`
	ResultState             string         `json:"result_state"`
	AuthorityState          string         `json:"authority_state"`
	Profile                 string         `json:"profile"`
	ServingEligible         bool           `json:"serving_eligible"`
	CurrentEligible         bool           `json:"current_eligible"`
	PointerID               string         `json:"pointer_id,omitempty"`
	PointerRevision         int            `json:"pointer_revision,omitempty"`
	TransitionReceiptID     string         `json:"transition_receipt_id,omitempty"`
	CurrentGenerationID     string         `json:"current_generation_id,omitempty"`
	CurrentGenerationSHA256 string         `json:"current_generation_document_sha256,omitempty"`
	GenerationCreatedAt     string         `json:"generation_created_at,omitempty"`
	QualityReportID         string         `json:"quality_report_id,omitempty"`
	EvaluationDatasetID     string         `json:"evaluation_dataset_id,omitempty"`
	EvaluationMetricsID     string         `json:"evaluation_metrics_id,omitempty"`
	CandidateManifestID     string         `json:"candidate_manifest_id,omitempty"`
	FreshnessState          string         `json:"freshness_state,omitempty"`
	QueryTerms              []string       `json:"query_terms,omitempty"`
	Results                 []retrievalHit `json:"results"`
	ErrorCode               string         `json:"error_code,omitempty"`
}

// Normalized evidence types are intentionally private copies of the immutable
// knowledge-evidence serialization contract. TEL does not import or mutate the
// evidence compiler; it independently revalidates every selected span.
type normalizedTrustEnvelopeCore struct {
	SchemaVersion        string `json:"schema_version"`
	EnvelopeKind         string `json:"envelope_kind"`
	ProfileVersion       string `json:"profile_version"`
	ContentClass         string `json:"content_class"`
	InstructionPolicy    string `json:"instruction_policy"`
	ExecutionPolicy      string `json:"execution_policy"`
	ToolPolicy           string `json:"tool_policy"`
	InterpretationPolicy string `json:"interpretation_policy"`
}

type normalizedTrustEnvelope struct {
	EnvelopeID            string `json:"envelope_id"`
	EnvelopePayloadSHA256 string `json:"envelope_payload_sha256"`
	normalizedTrustEnvelopeCore
}

type normalizedEvidenceSpan struct {
	SpanID            string   `json:"span_id"`
	Ordinal           int      `json:"ordinal"`
	Kind              string   `json:"kind"`
	HeadingBreadcrumb []string `json:"heading_breadcrumb"`
	RawByteStart      int64    `json:"raw_byte_start"`
	RawByteEnd        int64    `json:"raw_byte_end"`
	RawLineStart      int      `json:"raw_line_start"`
	RawLineEnd        int      `json:"raw_line_end"`
	PayloadSHA256     string   `json:"payload_sha256"`
	PayloadID         string   `json:"payload_id"`
	ObjectPath        string   `json:"object_path"`
	ByteSize          int64    `json:"byte_size"`
	TrustEnvelopeID   string   `json:"trust_envelope_id"`
}

type normalizedEvidenceFile struct {
	OccurrenceID       string                   `json:"occurrence_id"`
	RelativePath       string                   `json:"relative_path"`
	MediaType          string                   `json:"media_type"`
	RawSHA256          string                   `json:"raw_sha256"`
	RawBlobID          string                   `json:"raw_blob_id"`
	RawObjectPath      string                   `json:"raw_object_path"`
	RawByteSize        int64                    `json:"raw_byte_size"`
	SnapshotID         string                   `json:"snapshot_id"`
	SourceID           string                   `json:"source_id"`
	ComponentID        string                   `json:"component_id"`
	ComponentVersionID string                   `json:"component_version_id"`
	ChannelID          string                   `json:"channel_id"`
	ParserVersion      string                   `json:"parser_version"`
	ProfileVersion     string                   `json:"profile_version"`
	TrustEnvelopeID    string                   `json:"trust_envelope_id"`
	Spans              []normalizedEvidenceSpan `json:"spans"`
}

type normalizedEvidenceManifestCore struct {
	SchemaVersion              string                   `json:"schema_version"`
	ManifestKind               string                   `json:"manifest_kind"`
	State                      string                   `json:"state"`
	InputManifestID            string                   `json:"input_manifest_id"`
	InputManifestPayloadSHA256 string                   `json:"input_manifest_payload_sha256"`
	InputSnapshotID            string                   `json:"input_snapshot_id"`
	CompilerVersion            string                   `json:"compiler_version"`
	SourceProfileVersion       string                   `json:"source_profile_version"`
	TrustEnvelope              normalizedTrustEnvelope  `json:"trust_envelope"`
	ObjectLayout               string                   `json:"object_layout"`
	FileCount                  int                      `json:"file_count"`
	RawByteSize                int64                    `json:"raw_byte_size"`
	SpanCount                  int                      `json:"span_count"`
	LogicalOutputByteSize      int64                    `json:"logical_output_byte_size"`
	UniquePayloadCount         int                      `json:"unique_payload_count"`
	UniquePayloadByteSize      int64                    `json:"unique_payload_byte_size"`
	Files                      []normalizedEvidenceFile `json:"files"`
}

type normalizedEvidenceManifest struct {
	ManifestID            string `json:"manifest_id"`
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	normalizedEvidenceManifestCore
}

type normalizedSpanBinding struct {
	File normalizedEvidenceFile
	Span normalizedEvidenceSpan
}
