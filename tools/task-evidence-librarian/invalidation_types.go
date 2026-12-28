package main

type ImpactTraversalBudget struct {
	MaximumTraversalEntries int   `json:"maximum_traversal_entries"`
	MaximumTraversalDepth   int   `json:"maximum_traversal_depth"`
	MaximumPackCount        int   `json:"maximum_pack_count"`
	MaximumPackBytes        int64 `json:"maximum_pack_bytes"`
	MaximumImpactReasons    int   `json:"maximum_impact_reasons"`
	MaximumManifestBytes    int   `json:"maximum_manifest_bytes"`
}

type InvalidationChangeCore struct {
	ReasonCode           string `json:"reason_code"`
	TargetKind           string `json:"target_kind"`
	TargetID             string `json:"target_id"`
	SuccessorReference   string `json:"successor_reference,omitempty"`
	EffectiveAt          string `json:"effective_at"`
	ChangeEvidenceSHA256 string `json:"change_evidence_sha256"`
}

type InvalidationChange struct {
	ChangeID string `json:"change_id"`
	InvalidationChangeCore
}

type ImpactAssessmentRequestCore struct {
	SchemaVersion                      string                `json:"schema_version"`
	RequestKind                        string                `json:"request_kind"`
	AssessedAt                         string                `json:"assessed_at"`
	TaskEvidenceManifestID             string                `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string                `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string                `json:"task_evidence_manifest_document_sha256"`
	Changes                            []InvalidationChange  `json:"changes"`
	Budgets                            ImpactTraversalBudget `json:"budgets"`
}

type ImpactAssessmentRequest struct {
	ImpactRequestID            string `json:"impact_request_id"`
	ImpactRequestPayloadSHA256 string `json:"impact_request_payload_sha256"`
	ImpactAssessmentRequestCore
}

type ImpactReason struct {
	ReasonCode         string `json:"reason_code"`
	TargetKind         string `json:"target_kind"`
	TargetID           string `json:"target_id"`
	EffectiveAt        string `json:"effective_at"`
	Origin             string `json:"origin"`
	ChangeID           string `json:"change_id,omitempty"`
	ObservedState      string `json:"observed_state"`
	SuccessorReference string `json:"successor_reference,omitempty"`
}

type ImpactRebuildContract struct {
	HistoricalPackState        string `json:"historical_pack_state"`
	CurrentProjectionAction    string `json:"current_projection_action"`
	SupersessionState          string `json:"supersession_state"`
	RebuildState               string `json:"rebuild_state"`
	SuccessorPackID            string `json:"successor_pack_id,omitempty"`
	RequiredSuccessorAuthority string `json:"required_successor_authority"`
}

type ImpactedEvidencePack struct {
	PackID                             string                `json:"pack_id"`
	PackPayloadSHA256                  string                `json:"pack_payload_sha256"`
	PackDocumentSHA256                 string                `json:"pack_document_sha256"`
	PackDocumentBytes                  int64                 `json:"pack_document_bytes"`
	TaskEvidenceManifestID             string                `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string                `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string                `json:"task_evidence_manifest_document_sha256"`
	Reasons                            []ImpactReason        `json:"reasons"`
	Rebuild                            ImpactRebuildContract `json:"rebuild"`
}

type ImpactTraversalMetrics struct {
	TraversalEntryCount  int    `json:"traversal_entry_count"`
	MaximumDepthObserved int    `json:"maximum_depth_observed"`
	ScannedPackCount     int    `json:"scanned_pack_count"`
	ScannedPackBytes     int64  `json:"scanned_pack_bytes"`
	ScannedClosureSHA256 string `json:"scanned_closure_sha256"`
	ImpactedPackCount    int    `json:"impacted_pack_count"`
	ImpactedPackBytes    int64  `json:"impacted_pack_bytes"`
	UnaffectedPackCount  int    `json:"unaffected_pack_count"`
	ImpactReasonCount    int    `json:"impact_reason_count"`
}

type ImpactManifestCore struct {
	SchemaVersion                      string                    `json:"schema_version"`
	ManifestKind                       string                    `json:"manifest_kind"`
	State                              string                    `json:"state"`
	AuthorityState                     string                    `json:"authority_state"`
	ChangeAuthorityState               string                    `json:"change_authority_state"`
	ClosureState                       string                    `json:"closure_state"`
	ReferenceState                     string                    `json:"reference_state"`
	CurrentProjectionEligible          bool                      `json:"current_projection_eligible"`
	HistoricalDeletionEligible         bool                      `json:"historical_deletion_eligible"`
	RebuildRequired                    bool                      `json:"rebuild_required"`
	ImpactRequestID                    string                    `json:"impact_request_id"`
	ImpactRequestPayloadSHA256         string                    `json:"impact_request_payload_sha256"`
	ImpactRequestDocumentSHA256        string                    `json:"impact_request_document_sha256"`
	TaskEvidenceManifestID             string                    `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string                    `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string                    `json:"task_evidence_manifest_document_sha256"`
	ReviewReceiptID                    string                    `json:"review_receipt_id"`
	ReviewTrustPolicySHA256            string                    `json:"review_trust_policy_sha256"`
	RevocationTrustPolicySHA256        string                    `json:"revocation_trust_policy_sha256"`
	RevocationRegistry                 RevocationRegistryMetrics `json:"revocation_registry"`
	CompilerVersion                    string                    `json:"compiler_version"`
	AssessedAt                         string                    `json:"assessed_at"`
	TimeSource                         string                    `json:"time_source"`
	ReferenceReasons                   []ImpactReason            `json:"reference_reasons"`
	ImpactedPacks                      []ImpactedEvidencePack    `json:"impacted_packs"`
	Traversal                          ImpactTraversalMetrics    `json:"traversal"`
	Budgets                            ImpactTraversalBudget     `json:"budgets"`
}

type ImpactManifest struct {
	ImpactManifestID            string `json:"impact_manifest_id"`
	ImpactManifestPayloadSHA256 string `json:"impact_manifest_payload_sha256"`
	ImpactManifestCore
}

type ImpactConfig struct {
	RequestPath                            string
	TaskManifestPath                       string
	TaskManifestDocumentSHA256             string
	TaskManifestStoreRoot                  string
	EvidenceStoreRoot                      string
	OutputStoreRoot                        string
	ExternalAllowedSignersPath             string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
}

type ImpactResult struct {
	Manifest               ImpactManifest
	ManifestPath           string
	ManifestDocumentSHA256 string
}
