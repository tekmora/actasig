package main

type GlobalRevocationGenerationEntry struct {
	AncestryKey                        string `json:"ancestry_key"`
	RecordID                           string `json:"record_id"`
	RecordPayloadSHA256                string `json:"record_payload_sha256"`
	RecordDocumentSHA256               string `json:"record_document_sha256"`
	RecordDocumentBytes                int64  `json:"record_document_bytes"`
	StatementID                        string `json:"statement_id"`
	StatementPayloadSHA256             string `json:"statement_payload_sha256"`
	StatementDocumentSHA256            string `json:"statement_document_sha256"`
	TaskEvidenceManifestID             string `json:"task_evidence_manifest_id"`
	TaskEvidenceManifestHash           string `json:"task_evidence_manifest_hash"`
	TaskEvidenceManifestDocumentSHA256 string `json:"task_evidence_manifest_document_sha256"`
	ReviewReceiptID                    string `json:"review_receipt_id"`
	ReviewReceiptPayloadSHA256         string `json:"review_receipt_payload_sha256"`
	ReviewReceiptDocumentSHA256        string `json:"review_receipt_document_sha256"`
	EffectiveAt                        string `json:"effective_at"`
	IssuedAt                           string `json:"issued_at"`
	AuthorizationExpiresAt             string `json:"authorization_expires_at"`
}

type GlobalRevocationGenerationCore struct {
	SchemaVersion                string                            `json:"schema_version"`
	GenerationKind               string                            `json:"generation_kind"`
	State                        string                            `json:"state"`
	BaseGenerationID             *string                           `json:"base_generation_id"`
	BaseGenerationDocumentSHA256 *string                           `json:"base_generation_document_sha256"`
	GeneratedAt                  string                            `json:"generated_at"`
	ExpiresAt                    string                            `json:"expires_at"`
	RegistryClosureSHA256        string                            `json:"registry_closure_sha256"`
	RecordCount                  int                               `json:"record_count"`
	RecordBytes                  int64                             `json:"record_bytes"`
	GenerationIssuer             string                            `json:"generation_issuer"`
	GenerationTrustPolicySHA256  string                            `json:"generation_trust_policy_sha256"`
	SignatureNamespace           string                            `json:"signature_namespace"`
	Entries                      []GlobalRevocationGenerationEntry `json:"entries"`
}

type GlobalRevocationGeneration struct {
	GenerationID            string `json:"generation_id"`
	GenerationPayloadSHA256 string `json:"generation_payload_sha256"`
	GlobalRevocationGenerationCore
}

type SignedGlobalRevocationGenerationCore struct {
	SchemaVersion            string `json:"schema_version"`
	RecordKind               string `json:"record_kind"`
	State                    string `json:"state"`
	GenerationID             string `json:"generation_id"`
	GenerationPayloadSHA256  string `json:"generation_payload_sha256"`
	GenerationDocumentSHA256 string `json:"generation_document_sha256"`
	GenerationObjectPath     string `json:"generation_object_path"`
	SignatureSHA256          string `json:"signature_sha256"`
	SignatureObjectPath      string `json:"signature_object_path"`
	TrustPolicySHA256        string `json:"trust_policy_sha256"`
	TrustPolicyObjectPath    string `json:"trust_policy_object_path"`
	Issuer                   string `json:"issuer"`
	SignatureNamespace       string `json:"signature_namespace"`
	RegisteredAt             string `json:"registered_at"`
}

type SignedGlobalRevocationGeneration struct {
	RegistrationID            string `json:"registration_id"`
	RegistrationPayloadSHA256 string `json:"registration_payload_sha256"`
	SignedGlobalRevocationGenerationCore
}

type GlobalRevocationPointerCore struct {
	SchemaVersion                      string  `json:"schema_version"`
	PointerKind                        string  `json:"pointer_kind"`
	Decision                           string  `json:"decision"`
	Revision                           int     `json:"revision"`
	CurrentGenerationID                string  `json:"current_generation_id"`
	CurrentGenerationDocumentSHA256    string  `json:"current_generation_document_sha256"`
	CurrentRegistrationID              string  `json:"current_registration_id"`
	CurrentRegistrationDocumentSHA256  string  `json:"current_registration_document_sha256"`
	PreviousGenerationID               *string `json:"previous_generation_id"`
	PreviousGenerationDocumentSHA256   *string `json:"previous_generation_document_sha256"`
	PreviousRegistrationID             *string `json:"previous_registration_id"`
	PreviousRegistrationDocumentSHA256 *string `json:"previous_registration_document_sha256"`
	PriorPointerID                     *string `json:"prior_pointer_id"`
	PriorPointerDocumentSHA256         *string `json:"prior_pointer_document_sha256"`
	UpdatedAt                          string  `json:"updated_at"`
	ExpiresAt                          string  `json:"expires_at"`
	Actor                              string  `json:"actor"`
	PointerTrustPolicySHA256           string  `json:"pointer_trust_policy_sha256"`
	SignatureNamespace                 string  `json:"signature_namespace"`
}

type GlobalRevocationPointer struct {
	PointerID            string `json:"pointer_id"`
	PointerPayloadSHA256 string `json:"pointer_payload_sha256"`
	GlobalRevocationPointerCore
}

type GlobalRevocationPointerPublicationCore struct {
	SchemaVersion         string                  `json:"schema_version"`
	RecordKind            string                  `json:"record_kind"`
	State                 string                  `json:"state"`
	Pointer               GlobalRevocationPointer `json:"pointer"`
	PointerDocumentSHA256 string                  `json:"pointer_document_sha256"`
	PointerObjectPath     string                  `json:"pointer_object_path"`
	SignatureSHA256       string                  `json:"signature_sha256"`
	SignatureObjectPath   string                  `json:"signature_object_path"`
	TrustPolicySHA256     string                  `json:"trust_policy_sha256"`
	TrustPolicyObjectPath string                  `json:"trust_policy_object_path"`
}

type GlobalRevocationPointerPublication struct {
	PublicationID            string `json:"publication_id"`
	PublicationPayloadSHA256 string `json:"publication_payload_sha256"`
	GlobalRevocationPointerPublicationCore
}

type PrepareGlobalRevocationGenerationConfig struct {
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
	Issuer                                 string
	GeneratedAt                            string
	ExpiresAt                              string
	BaseGenerationPath                     string
	BaseGenerationDocumentSHA256           string
}

type PrepareGlobalRevocationGenerationResult struct {
	Generation               GlobalRevocationGeneration
	GenerationPath           string
	GenerationDocumentSHA256 string
}

type RegisterGlobalRevocationGenerationConfig struct {
	GenerationPath                         string
	GenerationDocumentSHA256               string
	SignaturePath                          string
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
}

type RegisterGlobalRevocationGenerationResult struct {
	Registration               SignedGlobalRevocationGeneration
	RegistrationPath           string
	RegistrationDocumentSHA256 string
}

type PrepareGlobalRevocationPointerConfig struct {
	RegistrationPath                       string
	RegistrationDocumentSHA256             string
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	StateRoot                              string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
	ExternalPointerAllowedSignersPath      string
	Actor                                  string
	Decision                               string
	UpdatedAt                              string
	ExpiresAt                              string
	ExpectPointerID                        string
}

type PrepareGlobalRevocationPointerResult struct {
	Pointer               GlobalRevocationPointer
	PointerPath           string
	PointerDocumentSHA256 string
}

type ApplyGlobalRevocationPointerConfig struct {
	PointerPath                            string
	PointerDocumentSHA256                  string
	SignaturePath                          string
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	StateRoot                              string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
	ExternalPointerAllowedSignersPath      string
}

type ApplyGlobalRevocationPointerResult struct {
	State       string                             `json:"state"`
	Idempotent  bool                               `json:"idempotent"`
	Pointer     GlobalRevocationPointer            `json:"pointer"`
	Publication GlobalRevocationPointerPublication `json:"publication"`
}

type GlobalRevocationStatusConfig struct {
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	StateRoot                              string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
	ExternalPointerAllowedSignersPath      string
	AsOf                                   string
}

type GlobalRevocationStatus struct {
	State                 string                            `json:"state"`
	PointerID             string                            `json:"pointer_id"`
	Revision              int                               `json:"revision"`
	CurrentGenerationID   string                            `json:"current_generation_id"`
	CurrentRegistrationID string                            `json:"current_registration_id"`
	UpdatedAt             string                            `json:"updated_at"`
	ExpiresAt             string                            `json:"expires_at"`
	EffectiveRevocations  []GlobalRevocationGenerationEntry `json:"effective_revocations"`
}
