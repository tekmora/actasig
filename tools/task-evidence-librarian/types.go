package main

type PolicyVersion struct {
	PolicyID string `json:"policy_id"`
	SHA256   string `json:"sha256"`
}

type TaskBudget struct {
	LatencyMilliseconds  int `json:"latency_milliseconds"`
	ResearchQueryLimit   int `json:"research_query_limit"`
	SelectorLimit        int `json:"selector_limit"`
	EvidencePerSelector  int `json:"evidence_per_selector"`
	MaximumManifestBytes int `json:"maximum_manifest_bytes"`
}

type EvidenceSelector struct {
	SelectorID           string `json:"selector_id"`
	Required             bool   `json:"required"`
	Purpose              string `json:"purpose"`
	Query                string `json:"query"`
	SourceOrAuthorityID  string `json:"source_or_authority_id,omitempty"`
	ComponentOrEntityID  string `json:"component_or_entity_id,omitempty"`
	VersionOrAsOf        string `json:"version_or_as_of,omitempty"`
	AuthorityRequirement string `json:"authority_requirement"`
	Jurisdiction         string `json:"jurisdiction,omitempty"`
	FreshnessRequirement string `json:"freshness_requirement"`
	RightsRequirement    string `json:"rights_requirement"`
}

type TaskEvidenceRequestCore struct {
	SchemaVersion       string             `json:"schema_version"`
	RequestKind         string             `json:"request_kind"`
	RunID               string             `json:"run_id"`
	ObjectiveID         string             `json:"objective_id"`
	Principal           string             `json:"principal"`
	PrincipalScope      string             `json:"principal_scope"`
	Workspace           string             `json:"workspace"`
	RoleJob             string             `json:"role_job"`
	ProjectID           string             `json:"project_id"`
	Stage               string             `json:"stage"`
	AssetIDs            []string           `json:"asset_ids"`
	SiteLocationIDs     []string           `json:"site_location_ids"`
	Jurisdictions       []string           `json:"jurisdictions"`
	TemporalBasis       string             `json:"temporal_basis"`
	RequestedAsOf       string             `json:"requested_as_of"`
	TemporalCapsuleID   string             `json:"temporal_capsule_id,omitempty"`
	Audience            string             `json:"audience"`
	OutputProfile       string             `json:"output_profile"`
	TopicIDs            []string           `json:"topic_ids"`
	DependencyHints     []string           `json:"dependency_hints"`
	Classification      string             `json:"classification"`
	RightsUse           string             `json:"rights_use"`
	RegistryGeneration  string             `json:"registry_generation"`
	EvidenceGeneration  string             `json:"evidence_generation"`
	ProjectStateVersion string             `json:"project_state_version"`
	InvalidationKeys    []string           `json:"invalidation_keys"`
	PolicyVersions      []PolicyVersion    `json:"policy_versions"`
	Budgets             TaskBudget         `json:"budgets"`
	Selectors           []EvidenceSelector `json:"selectors"`
}

type TaskEvidenceRequest struct {
	RequestID            string `json:"request_id"`
	RequestPayloadSHA256 string `json:"request_payload_sha256"`
	TaskEvidenceRequestCore
}

type RetrievalEvidence struct {
	SpanID               string   `json:"span_id"`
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
	RawSHA256            string   `json:"raw_sha256"`
	PayloadSHA256        string   `json:"payload_sha256"`
	PayloadObjectPath    string   `json:"payload_object_path"`
	PayloadByteSize      int64    `json:"payload_byte_size"`
	RawByteStart         int64    `json:"raw_byte_start"`
	RawByteEnd           int64    `json:"raw_byte_end"`
	RawLineStart         int      `json:"raw_line_start"`
	RawLineEnd           int      `json:"raw_line_end"`
	FetchedAt            string   `json:"fetched_at"`
	ObservedAt           string   `json:"observed_at"`
	AccessScope          string   `json:"access_scope"`
	FreshUntil           string   `json:"fresh_until"`
	TrustEnvelopeID      string   `json:"trust_envelope_id"`
	ContentClass         string   `json:"content_class"`
	InstructionPolicy    string   `json:"instruction_policy"`
	ExecutionPolicy      string   `json:"execution_policy"`
	ToolPolicy           string   `json:"tool_policy"`
	InterpretationPolicy string   `json:"interpretation_policy"`
}

type retrievalHit struct {
	Score            int               `json:"score"`
	MatchedTerms     []string          `json:"matched_terms"`
	Evidence         RetrievalEvidence `json:"evidence"`
	Excerpt          string            `json:"excerpt"`
	ExcerptTruncated bool              `json:"excerpt_truncated"`
}

type retrievalResponse struct {
	State               string         `json:"state"`
	ResultState         string         `json:"result_state"`
	Promotable          bool           `json:"promotable"`
	Lexical             bool           `json:"lexical"`
	Dense               bool           `json:"dense"`
	CandidateManifestID string         `json:"candidate_manifest_id,omitempty"`
	FreshnessState      string         `json:"freshness_state,omitempty"`
	QueryTerms          []string       `json:"query_terms,omitempty"`
	Results             []retrievalHit `json:"results"`
	ErrorCode           string         `json:"error_code,omitempty"`
}

type SourceLinkCore struct {
	EvidenceID           string   `json:"evidence_id"`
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
	RawSHA256            string   `json:"raw_sha256"`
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

type SourceLink struct {
	SourceLinkID string   `json:"source_link_id"`
	SelectorIDs  []string `json:"selector_ids"`
	SourceLinkCore
}

type SelectorCoverage struct {
	SelectorID           string   `json:"selector_id"`
	Required             bool     `json:"required"`
	Purpose              string   `json:"purpose"`
	QuerySHA256          string   `json:"query_sha256"`
	CoverageState        string   `json:"coverage_state"`
	RetrievalResultState string   `json:"retrieval_result_state"`
	FreshnessState       string   `json:"freshness_state,omitempty"`
	CandidateManifestID  string   `json:"candidate_manifest_id,omitempty"`
	EvidenceIDs          []string `json:"evidence_ids"`
	SourceLinkIDs        []string `json:"source_link_ids"`
	GapIDs               []string `json:"gap_ids"`
	MaterializationState string   `json:"materialization_state"`
}

type EvidenceGapCore struct {
	RequestID          string   `json:"request_id"`
	SelectorID         string   `json:"selector_id"`
	Required           bool     `json:"required"`
	CoverageState      string   `json:"coverage_state"`
	ReasonCode         string   `json:"reason_code"`
	RequiredAuthority  string   `json:"required_authority"`
	AttemptedSelectors []string `json:"attempted_selectors"`
	NextAction         string   `json:"next_action"`
	Severity           string   `json:"severity"`
	ResearchAllowed    bool     `json:"research_allowed"`
	GovernanceRequired bool     `json:"governance_required"`
}

type EvidenceGap struct {
	GapID string `json:"gap_id"`
	EvidenceGapCore
}

type TaskEvidenceManifestCore struct {
	SchemaVersion             string             `json:"schema_version"`
	ManifestKind              string             `json:"manifest_kind"`
	State                     string             `json:"state"`
	AuthorityState            string             `json:"authority_state"`
	ReviewState               string             `json:"review_state"`
	SignatureState            string             `json:"signature_state"`
	RequestID                 string             `json:"request_id"`
	RequestPayloadSHA256      string             `json:"request_payload_sha256"`
	CompilerVersion           string             `json:"compiler_version"`
	CompiledAt                string             `json:"compiled_at"`
	TimeSource                string             `json:"time_source"`
	RegistryGeneration        string             `json:"registry_generation"`
	EvidenceGeneration        string             `json:"evidence_generation"`
	ProjectStateVersion       string             `json:"project_state_version"`
	TemporalCapsuleID         string             `json:"temporal_capsule_id,omitempty"`
	PolicyVersions            []PolicyVersion    `json:"policy_versions"`
	OutputProfile             string             `json:"output_profile"`
	CoverageState             string             `json:"coverage_state"`
	RequiredCoverageComplete  bool               `json:"required_coverage_complete"`
	PublishableEligible       bool               `json:"publishable_eligible"`
	MaterializationState      string             `json:"materialization_state"`
	RetrievalExecutableSHA256 string             `json:"retrieval_executable_sha256"`
	RetrievalCandidateSHA256  string             `json:"retrieval_candidate_sha256"`
	AdmissionPolicySHA256     string             `json:"admission_policy_sha256"`
	SelectorIDs               []string           `json:"selector_ids"`
	SourceLinkIDs             []string           `json:"source_link_ids"`
	GapIDs                    []string           `json:"gap_ids"`
	OverlayIDs                []string           `json:"overlay_ids"`
	SelectorCoverage          []SelectorCoverage `json:"selector_coverage"`
	SourceLinks               []SourceLink       `json:"source_links"`
	Gaps                      []EvidenceGap      `json:"gaps"`
	InvalidationKeys          []string           `json:"invalidation_keys"`
	ReviewAdmission           *ReviewAdmission   `json:"review_admission,omitempty"`
}

type TaskEvidenceManifest struct {
	ManifestID   string `json:"manifest_id"`
	ManifestHash string `json:"manifest_hash"`
	TaskEvidenceManifestCore
}

type CompileConfig struct {
	RequestPath                          string
	OutputStoreRoot                      string
	RetrievalExecutablePath              string
	RetrievalExecutableSHA256            string
	RetrievalCandidatePath               string
	RetrievalCandidateSHA256             string
	RetrievalStoreRoot                   string
	EvidenceStoreRoot                    string
	AdmissionPolicyPath                  string
	AdmissionPolicySHA256                string
	ReviewOverlayPath                    string
	ReviewReceiptPath                    string
	ReviewSignaturePath                  string
	AllowedSignersPath                   string
	ReviewPolicyPath                     string
	ReviewPolicySignaturePath            string
	ReviewPolicyAllowedSignersPath       string
	AutomaticReviewLedgerStoreRoot       string
	AutomaticReviewDecisionPath          string
	AutomaticReviewDecisionSHA256        string
	AutomaticReviewIssuerLedgerStoreRoot string
	AutomaticReviewIssuerDecisionPath    string
	AutomaticReviewIssuerDecisionSHA256  string
}

type CompileResult struct {
	Manifest     TaskEvidenceManifest
	ManifestPath string
}

type PrepareReviewConfig struct {
	RequestPath                         string
	CandidateManifestPath               string
	CandidateManifestDocumentSHA256     string
	OutputStoreRoot                     string
	Reviewer                            string
	ReviewedAt                          string
	ExpiresAt                           string
	RevokedAt                           string
	AutomaticReviewPolicyPath           string
	AutomaticReviewPolicyDocumentSHA256 string
}

type PrepareReviewResult struct {
	Overlay               ReviewOverlay
	OverlayDocumentSHA256 string
	OverlayPath           string
	Receipt               ReviewReceipt
	ReceiptDocumentSHA256 string
	ReceiptPath           string
}

type SelectorReviewBinding struct {
	SelectorID    string   `json:"selector_id"`
	CoverageState string   `json:"coverage_state"`
	EvidenceIDs   []string `json:"evidence_ids"`
	SourceLinkIDs []string `json:"source_link_ids"`
	GapIDs        []string `json:"gap_ids"`
}

type ReviewOverlayCore struct {
	SchemaVersion             string                  `json:"schema_version"`
	OverlayKind               string                  `json:"overlay_kind"`
	RequestID                 string                  `json:"request_id"`
	RequestPayloadSHA256      string                  `json:"request_payload_sha256"`
	CandidateManifestID       string                  `json:"candidate_manifest_id"`
	CandidateManifestHash     string                  `json:"candidate_manifest_hash"`
	CompilerVersion           string                  `json:"compiler_version"`
	RegistryGeneration        string                  `json:"registry_generation"`
	EvidenceGeneration        string                  `json:"evidence_generation"`
	RetrievalExecutableSHA256 string                  `json:"retrieval_executable_sha256"`
	RetrievalCandidateSHA256  string                  `json:"retrieval_candidate_sha256"`
	AdmissionPolicySHA256     string                  `json:"admission_policy_sha256"`
	SelectorBindings          []SelectorReviewBinding `json:"selector_bindings"`
}

type ReviewOverlay struct {
	OverlayID            string `json:"overlay_id"`
	OverlayPayloadSHA256 string `json:"overlay_payload_sha256"`
	ReviewOverlayCore
}

type ReviewReceiptCore struct {
	SchemaVersion         string `json:"schema_version"`
	ReceiptKind           string `json:"receipt_kind"`
	OverlayID             string `json:"overlay_id"`
	OverlayPayloadSHA256  string `json:"overlay_payload_sha256"`
	OverlayDocumentSHA256 string `json:"overlay_document_sha256"`
	CandidateManifestID   string `json:"candidate_manifest_id"`
	CandidateManifestHash string `json:"candidate_manifest_hash"`
	RequestID             string `json:"request_id"`
	RequestPayloadSHA256  string `json:"request_payload_sha256"`
	Reviewer              string `json:"reviewer"`
	Decision              string `json:"decision"`
	ReviewedAt            string `json:"reviewed_at"`
	ExpiresAt             string `json:"expires_at"`
	RevokedAt             string `json:"revoked_at,omitempty"`
	SignatureNamespace    string `json:"signature_namespace"`
	AdmissionMethod       string `json:"admission_method,omitempty"`
	ReviewPolicyID        string `json:"review_policy_id,omitempty"`
	ReviewPolicySHA256    string `json:"review_policy_sha256,omitempty"`
}

type ReviewReceipt struct {
	ReceiptID            string `json:"receipt_id"`
	ReceiptPayloadSHA256 string `json:"receipt_payload_sha256"`
	ReviewReceiptCore
}

type ReviewAdmission struct {
	CandidateManifestID                                     string `json:"candidate_manifest_id"`
	CandidateManifestHash                                   string `json:"candidate_manifest_hash"`
	OverlayID                                               string `json:"overlay_id"`
	OverlayPayloadSHA256                                    string `json:"overlay_payload_sha256"`
	OverlayDocumentSHA256                                   string `json:"overlay_document_sha256"`
	OverlayObjectPath                                       string `json:"overlay_object_path"`
	ReceiptID                                               string `json:"receipt_id"`
	ReceiptPayloadSHA256                                    string `json:"receipt_payload_sha256"`
	ReceiptDocumentSHA256                                   string `json:"receipt_document_sha256"`
	ReceiptObjectPath                                       string `json:"receipt_object_path"`
	Reviewer                                                string `json:"reviewer"`
	Decision                                                string `json:"decision"`
	ReviewedAt                                              string `json:"reviewed_at"`
	ExpiresAt                                               string `json:"expires_at"`
	RevokedAt                                               string `json:"revoked_at,omitempty"`
	SignatureFormat                                         string `json:"signature_format"`
	SignatureNamespace                                      string `json:"signature_namespace"`
	SignatureSHA256                                         string `json:"signature_sha256"`
	SignatureObjectPath                                     string `json:"signature_object_path"`
	TrustPolicySHA256                                       string `json:"trust_policy_sha256"`
	TrustPolicyObjectPath                                   string `json:"trust_policy_object_path"`
	AdmissionMethod                                         string `json:"admission_method,omitempty"`
	ReviewPolicyID                                          string `json:"review_policy_id,omitempty"`
	ReviewPolicyPayloadSHA256                               string `json:"review_policy_payload_sha256,omitempty"`
	ReviewPolicyDocumentSHA256                              string `json:"review_policy_document_sha256,omitempty"`
	ReviewPolicyObjectPath                                  string `json:"review_policy_object_path,omitempty"`
	ReviewPolicySignatureSHA256                             string `json:"review_policy_signature_sha256,omitempty"`
	ReviewPolicySignatureObjectPath                         string `json:"review_policy_signature_object_path,omitempty"`
	ReviewPolicySignatureNamespace                          string `json:"review_policy_signature_namespace,omitempty"`
	ReviewPolicyTrustSHA256                                 string `json:"review_policy_trust_sha256,omitempty"`
	ReviewPolicyTrustObjectPath                             string `json:"review_policy_trust_object_path,omitempty"`
	ReviewRequestDocumentSHA256                             string `json:"review_request_document_sha256,omitempty"`
	ReviewRequestObjectPath                                 string `json:"review_request_object_path,omitempty"`
	AutomaticReviewDecisionID                               string `json:"automatic_review_decision_id,omitempty"`
	AutomaticReviewDecisionPayloadSHA256                    string `json:"automatic_review_decision_payload_sha256,omitempty"`
	AutomaticReviewDecisionDocumentSHA256                   string `json:"automatic_review_decision_document_sha256,omitempty"`
	AutomaticReviewDecisionObjectPath                       string `json:"automatic_review_decision_object_path,omitempty"`
	AutomaticReviewDecisionSequence                         uint64 `json:"automatic_review_decision_sequence,omitempty"`
	AutomaticReviewIntentID                                 string `json:"automatic_review_intent_id,omitempty"`
	AutomaticReviewIntentPayloadSHA256                      string `json:"automatic_review_intent_payload_sha256,omitempty"`
	AutomaticReviewIntentDocumentSHA256                     string `json:"automatic_review_intent_document_sha256,omitempty"`
	AutomaticReviewIntentObjectPath                         string `json:"automatic_review_intent_object_path,omitempty"`
	AutomaticReviewIntentSequence                           uint64 `json:"automatic_review_intent_sequence,omitempty"`
	AutomaticReviewClaimObjectPath                          string `json:"automatic_review_claim_object_path,omitempty"`
	AutomaticReviewClaimDocumentSHA256                      string `json:"automatic_review_claim_document_sha256,omitempty"`
	AutomaticReviewClaimReceiptSHA256                       string `json:"automatic_review_claim_receipt_sha256,omitempty"`
	AutomaticReviewLedgerAnchorHeadID                       string `json:"automatic_review_ledger_anchor_head_id,omitempty"`
	AutomaticReviewLedgerAnchorPayloadSHA256                string `json:"automatic_review_ledger_anchor_payload_sha256,omitempty"`
	AutomaticReviewLedgerAnchorSequence                     uint64 `json:"automatic_review_ledger_anchor_sequence,omitempty"`
	AutomaticReviewLedgerAnchorDecisionID                   string `json:"automatic_review_ledger_anchor_decision_id,omitempty"`
	AutomaticReviewLedgerAnchorDecisionPayloadSHA256        string `json:"automatic_review_ledger_anchor_decision_payload_sha256,omitempty"`
	AutomaticReviewLedgerAnchorDecisionDocumentSHA256       string `json:"automatic_review_ledger_anchor_decision_document_sha256,omitempty"`
	AutomaticReviewIssuerPolicyID                           string `json:"automatic_review_issuer_policy_id,omitempty"`
	AutomaticReviewIssuerPolicyPayloadSHA256                string `json:"automatic_review_issuer_policy_payload_sha256,omitempty"`
	AutomaticReviewIssuerPolicyDocumentSHA256               string `json:"automatic_review_issuer_policy_document_sha256,omitempty"`
	AutomaticReviewIssuerPolicyObjectPath                   string `json:"automatic_review_issuer_policy_object_path,omitempty"`
	AutomaticReviewReceiptIntentID                          string `json:"automatic_review_receipt_intent_id,omitempty"`
	AutomaticReviewReceiptIntentPayloadSHA256               string `json:"automatic_review_receipt_intent_payload_sha256,omitempty"`
	AutomaticReviewReceiptIntentDocumentSHA256              string `json:"automatic_review_receipt_intent_document_sha256,omitempty"`
	AutomaticReviewReceiptIntentObjectPath                  string `json:"automatic_review_receipt_intent_object_path,omitempty"`
	AutomaticReviewIssuerDecisionID                         string `json:"automatic_review_issuer_decision_id,omitempty"`
	AutomaticReviewIssuerDecisionPayloadSHA256              string `json:"automatic_review_issuer_decision_payload_sha256,omitempty"`
	AutomaticReviewIssuerDecisionDocumentSHA256             string `json:"automatic_review_issuer_decision_document_sha256,omitempty"`
	AutomaticReviewIssuerDecisionObjectPath                 string `json:"automatic_review_issuer_decision_object_path,omitempty"`
	AutomaticReviewIssuerDecisionSequence                   uint64 `json:"automatic_review_issuer_decision_sequence,omitempty"`
	AutomaticReviewIssuerIntentID                           string `json:"automatic_review_issuer_intent_id,omitempty"`
	AutomaticReviewIssuerIntentPayloadSHA256                string `json:"automatic_review_issuer_intent_payload_sha256,omitempty"`
	AutomaticReviewIssuerIntentDocumentSHA256               string `json:"automatic_review_issuer_intent_document_sha256,omitempty"`
	AutomaticReviewIssuerIntentObjectPath                   string `json:"automatic_review_issuer_intent_object_path,omitempty"`
	AutomaticReviewIssuerIntentSequence                     uint64 `json:"automatic_review_issuer_intent_sequence,omitempty"`
	AutomaticReviewIssuerLedgerAnchorHeadID                 string `json:"automatic_review_issuer_ledger_anchor_head_id,omitempty"`
	AutomaticReviewIssuerLedgerAnchorPayloadSHA256          string `json:"automatic_review_issuer_ledger_anchor_payload_sha256,omitempty"`
	AutomaticReviewIssuerLedgerAnchorSequence               uint64 `json:"automatic_review_issuer_ledger_anchor_sequence,omitempty"`
	AutomaticReviewIssuerLedgerAnchorDecisionID             string `json:"automatic_review_issuer_ledger_anchor_decision_id,omitempty"`
	AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256  string `json:"automatic_review_issuer_ledger_anchor_decision_payload_sha256,omitempty"`
	AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256 string `json:"automatic_review_issuer_ledger_anchor_decision_document_sha256,omitempty"`
}
