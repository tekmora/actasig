package main

type PostReviewRevocationStatementCore struct {
	SchemaVersion                      string `json:"schema_version"`
	StatementKind                      string `json:"statement_kind"`
	TaskEvidenceManifestID             string `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string `json:"task_evidence_manifest_document_sha256"`
	CandidateManifestID                string `json:"candidate_manifest_id"`
	CandidateManifestHash              string `json:"candidate_manifest_hash"`
	OverlayID                          string `json:"overlay_id"`
	OverlayPayloadSHA256               string `json:"overlay_payload_sha256"`
	OverlayDocumentSHA256              string `json:"overlay_document_sha256"`
	ReviewReceiptID                    string `json:"review_receipt_id"`
	ReviewReceiptPayloadSHA256         string `json:"review_receipt_payload_sha256"`
	ReviewReceiptDocumentSHA256        string `json:"review_receipt_document_sha256"`
	ReviewTrustPolicySHA256            string `json:"review_trust_policy_sha256"`
	RevocationTrustPolicySHA256        string `json:"revocation_trust_policy_sha256"`
	Issuer                             string `json:"issuer"`
	ReasonCode                         string `json:"reason_code"`
	EffectiveAt                        string `json:"effective_at"`
	IssuedAt                           string `json:"issued_at"`
	AuthorizationExpiresAt             string `json:"authorization_expires_at"`
	SignatureNamespace                 string `json:"signature_namespace"`
}

type PostReviewRevocationStatement struct {
	StatementID            string `json:"statement_id"`
	StatementPayloadSHA256 string `json:"statement_payload_sha256"`
	PostReviewRevocationStatementCore
}

type RevocationRegistryRecordCore struct {
	SchemaVersion           string `json:"schema_version"`
	RecordKind              string `json:"record_kind"`
	State                   string `json:"state"`
	StatementID             string `json:"statement_id"`
	StatementPayloadSHA256  string `json:"statement_payload_sha256"`
	StatementDocumentSHA256 string `json:"statement_document_sha256"`
	StatementObjectPath     string `json:"statement_object_path"`
	SignatureFormat         string `json:"signature_format"`
	SignatureNamespace      string `json:"signature_namespace"`
	SignatureSHA256         string `json:"signature_sha256"`
	SignatureObjectPath     string `json:"signature_object_path"`
	TrustPolicySHA256       string `json:"trust_policy_sha256"`
	TrustPolicyObjectPath   string `json:"trust_policy_object_path"`
	RegisteredAt            string `json:"registered_at"`
}

type RevocationRegistryRecord struct {
	RecordID            string `json:"record_id"`
	RecordPayloadSHA256 string `json:"record_payload_sha256"`
	RevocationRegistryRecordCore
}

type PrepareRevocationConfig struct {
	TaskManifestPath                       string
	TaskManifestDocumentSHA256             string
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	Issuer                                 string
	ReasonCode                             string
	EffectiveAt                            string
	IssuedAt                               string
	AuthorizationExpiresAt                 string
}

type PrepareRevocationResult struct {
	Statement               PostReviewRevocationStatement
	StatementPath           string
	StatementDocumentSHA256 string
}

type RegisterRevocationConfig struct {
	StatementPath                          string
	StatementDocumentSHA256                string
	SignaturePath                          string
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
}

type RegisterRevocationResult struct {
	Record               RevocationRegistryRecord
	RecordPath           string
	RecordDocumentSHA256 string
}

type RevocationRegistryMetrics struct {
	State                    string `json:"state"`
	EvaluatedRecordCount     int    `json:"evaluated_record_count"`
	EvaluatedRecordBytes     int64  `json:"evaluated_record_bytes"`
	EffectiveRevocationCount int    `json:"effective_revocation_count"`
	ClosureSHA256            string `json:"closure_sha256"`
	MaximumRecordCount       int    `json:"maximum_record_count"`
	MaximumRecordBytes       int64  `json:"maximum_record_bytes"`
	MaximumTraversalEntries  int    `json:"maximum_traversal_entries"`
}

type verifiedPostReviewRevocation struct {
	Statement PostReviewRevocationStatement
	Record    RevocationRegistryRecord
}

type revocationRegistryScan struct {
	ByAncestry map[string]verifiedPostReviewRevocation
	Metrics    RevocationRegistryMetrics
}
