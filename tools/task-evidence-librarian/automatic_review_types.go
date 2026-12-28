package main

import (
	"fmt"
	"time"
)

const (
	automaticReviewPrincipal                = "cordana-task-evidence-review@local"
	automaticReviewPolicyIssuerPrincipal    = "cordana-task-evidence-policy-issuer@local"
	automaticReviewAdmissionMethod          = "automatic_exact_policy"
	automaticReviewPolicyKind               = "task_evidence_automatic_review_policy"
	automaticReviewIssuerPolicyKind         = "task_evidence_automatic_review_issuer_policy"
	automaticReviewIntentKind               = "task_evidence_automatic_review_intent"
	automaticReviewIssuerDecisionKind       = "task_evidence_automatic_review_issuer_decision"
	automaticReviewIssuerLedgerHeadKind     = "task_evidence_automatic_review_issuer_ledger_head"
	automaticReviewPolicySignatureNamespace = "cauda-task-evidence-automatic-review-policy-v1"
	automaticReviewValidationProfile        = "task-evidence-librarian-automatic-review-v1"
	automaticReviewIssuerValidationProfile  = "task-evidence-librarian-automatic-review-issuer-v1"
	automaticReviewDecisionKind             = "task_evidence_automatic_review_decision"
	automaticReviewLedgerHeadKind           = "task_evidence_automatic_review_ledger_head"
	maxAutomaticReviewPolicyBytes           = int64(1 << 20)
	maxAutomaticReviewDecisionBytes         = int64(1 << 20)
	maxAutomaticReviewDecisionLagSeconds    = 3600
	maxAutomaticReviewReceiptValidity       = 31 * 24 * 60 * 60
	maxAutomaticReviewLedgerDepth           = 65_536
	maxAutomaticReviewIntentBytes           = int64(1 << 20)
	maxAutomaticReviewIssuerPolicyBytes     = int64(1 << 20)
	maxAutomaticReviewIssuerDecisionBytes   = int64(1 << 20)
	maxAutomaticReviewIntentAgeSeconds      = 3600
	maxAutomaticReviewFutureSkewSeconds     = 60
)

type AutomaticReviewPolicyCore struct {
	SchemaVersion                   string `json:"schema_version"`
	PolicyKind                      string `json:"policy_kind"`
	State                           string `json:"state"`
	ValidationProfile               string `json:"validation_profile"`
	PolicyReviewerPrincipal         string `json:"policy_reviewer_principal"`
	PolicyReviewerKeySHA256         string `json:"policy_reviewer_key_sha256"`
	SignerPrincipal                 string `json:"signer_principal"`
	SignerKeySHA256                 string `json:"signer_key_sha256"`
	SignatureNamespace              string `json:"signature_namespace"`
	EffectiveFrom                   string `json:"effective_from"`
	EffectiveTo                     string `json:"effective_to"`
	RevokedAt                       string `json:"revoked_at,omitempty"`
	MaximumReceiptValiditySeconds   int    `json:"maximum_receipt_validity_seconds"`
	MaximumDecisionLagSeconds       int    `json:"maximum_decision_lag_seconds"`
	RequestDocumentSHA256           string `json:"request_document_sha256"`
	RequestID                       string `json:"request_id"`
	RequestPayloadSHA256            string `json:"request_payload_sha256"`
	CandidateManifestDocumentSHA256 string `json:"candidate_manifest_document_sha256"`
	CandidateManifestID             string `json:"candidate_manifest_id"`
	CandidateManifestHash           string `json:"candidate_manifest_hash"`
	OverlayDocumentSHA256           string `json:"overlay_document_sha256"`
	OverlayID                       string `json:"overlay_id"`
	OverlayPayloadSHA256            string `json:"overlay_payload_sha256"`
	ReviewIntentSHA256              string `json:"review_intent_sha256"`
	EvidenceBindingSHA256           string `json:"evidence_binding_sha256"`
	AdmissionPolicySHA256           string `json:"admission_policy_sha256"`
	Principal                       string `json:"principal"`
	PrincipalScope                  string `json:"principal_scope"`
	Workspace                       string `json:"workspace"`
	RoleJob                         string `json:"role_job"`
	ProjectID                       string `json:"project_id"`
	Stage                           string `json:"stage"`
	Classification                  string `json:"classification"`
	RightsUse                       string `json:"rights_use"`
	OutputProfile                   string `json:"output_profile"`
	IssuerPolicyID                  string `json:"issuer_policy_id,omitempty"`
	IssuerPolicyPayloadSHA256       string `json:"issuer_policy_payload_sha256,omitempty"`
	IssuerPolicyDocumentSHA256      string `json:"issuer_policy_document_sha256,omitempty"`
	IssuedAt                        string `json:"issued_at,omitempty"`
}

type AutomaticReviewPolicy struct {
	PolicyID            string `json:"policy_id"`
	PolicyPayloadSHA256 string `json:"policy_payload_sha256"`
	AutomaticReviewPolicyCore
}

type MaterializeAutomaticReviewPolicyConfig struct {
	PolicyCorePath  string
	OutputStoreRoot string
}

type MaterializeAutomaticReviewPolicyResult struct {
	Policy               AutomaticReviewPolicy
	PolicyDocumentSHA256 string
	PolicyPath           string
}

// AutomaticReviewIssuerPolicy is the one-time, versioned GitOps authority for
// unattended issuance. Per-task callers can select neither its scope gates nor
// either signing identity.
type AutomaticReviewIssuerPolicyCore struct {
	SchemaVersion                    string   `json:"schema_version"`
	PolicyKind                       string   `json:"policy_kind"`
	State                            string   `json:"state"`
	ValidationProfile                string   `json:"validation_profile"`
	IssuerPrincipal                  string   `json:"issuer_principal"`
	IssuerKeySHA256                  string   `json:"issuer_key_sha256"`
	ReceiptSignerPrincipal           string   `json:"receipt_signer_principal"`
	ReceiptSignerKeySHA256           string   `json:"receipt_signer_key_sha256"`
	PolicySignatureNamespace         string   `json:"policy_signature_namespace"`
	ReceiptSignatureNamespace        string   `json:"receipt_signature_namespace"`
	EffectiveFrom                    string   `json:"effective_from"`
	EffectiveTo                      string   `json:"effective_to"`
	RevokedAt                        string   `json:"revoked_at,omitempty"`
	MaximumReceiptValiditySeconds    int      `json:"maximum_receipt_validity_seconds"`
	MaximumDecisionLagSeconds        int      `json:"maximum_decision_lag_seconds"`
	MaximumIntentAgeSeconds          int      `json:"maximum_intent_age_seconds"`
	MaximumFutureSkewSeconds         int      `json:"maximum_future_skew_seconds"`
	CandidateManifestStoreRoot       string   `json:"candidate_manifest_store_root"`
	AllowedAdmissionPolicySHA256     []string `json:"allowed_admission_policy_sha256"`
	AllowedCompilerVersions          []string `json:"allowed_compiler_versions"`
	AllowedRetrievalExecutableSHA256 []string `json:"allowed_retrieval_executable_sha256"`
	AllowedRetrievalCandidateSHA256  []string `json:"allowed_retrieval_candidate_sha256"`
	AllowedRegistryGenerations       []string `json:"allowed_registry_generations"`
	AllowedEvidenceGenerations       []string `json:"allowed_evidence_generations"`
	AllowedPrincipalScopes           []string `json:"allowed_principal_scopes"`
	AllowedStages                    []string `json:"allowed_stages"`
	AllowedClassifications           []string `json:"allowed_classifications"`
	AllowedRightsUses                []string `json:"allowed_rights_uses"`
	AllowedOutputProfiles            []string `json:"allowed_output_profiles"`
}

type AutomaticReviewIssuerPolicy struct {
	PolicyID            string `json:"policy_id"`
	PolicyPayloadSHA256 string `json:"policy_payload_sha256"`
	AutomaticReviewIssuerPolicyCore
}

type MaterializeAutomaticReviewIssuerPolicyConfig struct {
	PolicyCorePath  string
	OutputStoreRoot string
}

type MaterializeAutomaticReviewIssuerPolicyResult struct {
	Policy               AutomaticReviewIssuerPolicy
	PolicyDocumentSHA256 string
	PolicyPath           string
}

type AutomaticReviewReceiptIntentCore struct {
	SchemaVersion         string `json:"schema_version"`
	IntentKind            string `json:"intent_kind"`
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
}

type AutomaticReviewReceiptIntent struct {
	IntentID            string `json:"intent_id"`
	IntentPayloadSHA256 string `json:"intent_payload_sha256"`
	AutomaticReviewReceiptIntentCore
}

type PrepareAutomaticReviewIntentConfig struct {
	RequestPath                     string
	RequestDocumentSHA256           string
	CandidateManifestPath           string
	CandidateManifestDocumentSHA256 string
	OutputStoreRoot                 string
	ReviewedAt                      string
	ExpiresAt                       string
}

type PrepareAutomaticReviewIntentResult struct {
	Overlay               ReviewOverlay
	OverlayDocumentSHA256 string
	OverlayPath           string
	Intent                AutomaticReviewReceiptIntent
	IntentDocumentSHA256  string
	IntentPath            string
}

type AutomaticReviewPolicyIssuerConfig struct {
	RequestPath                        string
	RequestDocumentSHA256              string
	CandidateManifestPath              string
	CandidateManifestDocumentSHA256    string
	ReviewOverlayPath                  string
	ReviewOverlayDocumentSHA256        string
	ReviewIntentPath                   string
	ReviewIntentDocumentSHA256         string
	StandingIssuerPolicyPath           string
	StandingIssuerPolicyDocumentSHA256 string
	IssuerAllowedSignersPath           string
	IssuerPrivateKeyPath               string
	ReceiptSignerAllowedSignersPath    string
	OutputStoreRoot                    string
	beforeSign                         func()
	afterSign                          func()
	afterPolicySign                    func() error
	afterIntent                        func() error
	beforePublish                      func()
	clock                              func() time.Time
}

type AutomaticReviewPolicyIssuerResult struct {
	State                  string
	StandingIssuerPolicyID string
	Policy                 AutomaticReviewPolicy
	PolicyDocumentSHA256   string
	PolicyPath             string
	PolicySignatureSHA256  string
	PolicySignaturePath    string
	Receipt                ReviewReceipt
	ReceiptDocumentSHA256  string
	ReceiptPath            string
	Decision               AutomaticReviewIssuerDecision
	DecisionDocumentSHA256 string
	DecisionPath           string
}

type AutomaticReviewIssuerInputDigests struct {
	RequestDocumentSHA256        string `json:"request_document_sha256"`
	CandidateDocumentSHA256      string `json:"candidate_document_sha256"`
	OverlayDocumentSHA256        string `json:"overlay_document_sha256"`
	IntentDocumentSHA256         string `json:"intent_document_sha256"`
	StandingPolicyDocumentSHA256 string `json:"standing_policy_document_sha256"`
	IssuerTrustSHA256            string `json:"issuer_trust_sha256"`
	ReceiptSignerTrustSHA256     string `json:"receipt_signer_trust_sha256"`
}

type AutomaticReviewIssuerDecisionCore struct {
	SchemaVersion          string                            `json:"schema_version"`
	DecisionKind           string                            `json:"decision_kind"`
	Sequence               uint64                            `json:"sequence"`
	PreviousDecisionID     string                            `json:"previous_decision_id,omitempty"`
	PreviousDocumentSHA256 string                            `json:"previous_document_sha256,omitempty"`
	State                  string                            `json:"state"`
	ReasonCode             string                            `json:"reason_code"`
	DecidedAt              string                            `json:"decided_at"`
	AttemptID              string                            `json:"attempt_id"`
	ReviewIntentID         string                            `json:"review_intent_id,omitempty"`
	StandingIssuerPolicyID string                            `json:"standing_issuer_policy_id,omitempty"`
	ReviewPolicyID         string                            `json:"review_policy_id,omitempty"`
	ReceiptID              string                            `json:"receipt_id,omitempty"`
	IssuerPrincipal        string                            `json:"issuer_principal"`
	IssuerKeySHA256        string                            `json:"issuer_key_sha256,omitempty"`
	PolicySignatureSHA256  string                            `json:"policy_signature_sha256,omitempty"`
	RelatedIntentID        string                            `json:"related_intent_id,omitempty"`
	Inputs                 AutomaticReviewIssuerInputDigests `json:"inputs"`
}

type AutomaticReviewIssuerDecision struct {
	DecisionID            string `json:"decision_id"`
	DecisionPayloadSHA256 string `json:"decision_payload_sha256"`
	AutomaticReviewIssuerDecisionCore
}

type AutomaticReviewIssuerLedgerHeadCore struct {
	SchemaVersion          string `json:"schema_version"`
	HeadKind               string `json:"head_kind"`
	Sequence               uint64 `json:"sequence"`
	DecisionID             string `json:"decision_id"`
	DecisionPayloadSHA256  string `json:"decision_payload_sha256"`
	DecisionDocumentSHA256 string `json:"decision_document_sha256"`
}

type AutomaticReviewIssuerLedgerHead struct {
	HeadID            string `json:"head_id"`
	HeadPayloadSHA256 string `json:"head_payload_sha256"`
	AutomaticReviewIssuerLedgerHeadCore
}

type AutomaticReviewSignerConfig struct {
	RequestPath                     string
	RequestDocumentSHA256           string
	CandidateManifestPath           string
	CandidateManifestDocumentSHA256 string
	ReviewOverlayPath               string
	ReviewOverlayDocumentSHA256     string
	ReviewReceiptPath               string
	ReviewReceiptDocumentSHA256     string
	ReviewPolicyPath                string
	ReviewPolicyDocumentSHA256      string
	ReviewPolicySignaturePath       string
	ReviewPolicyAllowedSignersPath  string
	SignerAllowedSignersPath        string
	SignerPrivateKeyPath            string
	IssuerLedgerStoreRoot           string
	IssuerDecisionPath              string
	IssuerDecisionDocumentSHA256    string
	OutputStoreRoot                 string
	beforeSign                      func()
	afterSign                       func()
	afterIntent                     func() error
	beforePublish                   func()
	clock                           func() time.Time
}

type AutomaticReviewSignerResult struct {
	State                  string
	ReceiptID              string
	ReceiptDocumentSHA256  string
	SignatureSHA256        string
	SignaturePath          string
	Decision               AutomaticReviewDecision
	DecisionDocumentSHA256 string
	DecisionPath           string
}

type AutomaticReviewInputDigests struct {
	RequestDocumentSHA256          string `json:"request_document_sha256"`
	CandidateDocumentSHA256        string `json:"candidate_document_sha256"`
	OverlayDocumentSHA256          string `json:"overlay_document_sha256"`
	ReceiptDocumentSHA256          string `json:"receipt_document_sha256"`
	ReviewPolicyDocumentSHA256     string `json:"review_policy_document_sha256"`
	ReviewPolicySignatureSHA256    string `json:"review_policy_signature_sha256"`
	ReviewPolicyTrustSHA256        string `json:"review_policy_trust_sha256"`
	SignerTrustSHA256              string `json:"signer_trust_sha256"`
	IssuerDecisionDocumentSHA256   string `json:"issuer_decision_document_sha256,omitempty"`
	IssuerLedgerHeadDocumentSHA256 string `json:"issuer_ledger_head_document_sha256,omitempty"`
	IssuerLedgerAnchorSHA256       string `json:"issuer_ledger_anchor_sha256,omitempty"`
}

type AutomaticReviewDecisionCore struct {
	SchemaVersion                   string                      `json:"schema_version"`
	DecisionKind                    string                      `json:"decision_kind"`
	Sequence                        uint64                      `json:"sequence"`
	PreviousDecisionID              string                      `json:"previous_decision_id,omitempty"`
	PreviousDocumentSHA256          string                      `json:"previous_document_sha256,omitempty"`
	State                           string                      `json:"state"`
	ReasonCode                      string                      `json:"reason_code"`
	DecidedAt                       string                      `json:"decided_at"`
	AttemptID                       string                      `json:"attempt_id"`
	ReceiptID                       string                      `json:"receipt_id,omitempty"`
	ReviewPolicyID                  string                      `json:"review_policy_id,omitempty"`
	SignerPrincipal                 string                      `json:"signer_principal"`
	SignerKeySHA256                 string                      `json:"signer_key_sha256,omitempty"`
	SignatureSHA256                 string                      `json:"signature_sha256,omitempty"`
	RelatedIntentID                 string                      `json:"related_intent_id,omitempty"`
	IssuerDecisionID                string                      `json:"issuer_decision_id,omitempty"`
	IssuerDecisionPayloadSHA256     string                      `json:"issuer_decision_payload_sha256,omitempty"`
	IssuerLedgerHeadID              string                      `json:"issuer_ledger_head_id,omitempty"`
	IssuerLedgerHeadPayloadSHA256   string                      `json:"issuer_ledger_head_payload_sha256,omitempty"`
	IssuerLedgerHeadSequence        uint64                      `json:"issuer_ledger_head_sequence,omitempty"`
	IssuerLedgerAnchorID            string                      `json:"issuer_ledger_anchor_id,omitempty"`
	IssuerLedgerAnchorPayloadSHA256 string                      `json:"issuer_ledger_anchor_payload_sha256,omitempty"`
	Inputs                          AutomaticReviewInputDigests `json:"inputs"`
}

type AutomaticReviewDecision struct {
	DecisionID            string `json:"decision_id"`
	DecisionPayloadSHA256 string `json:"decision_payload_sha256"`
	AutomaticReviewDecisionCore
}

type AutomaticReviewLedgerHeadCore struct {
	SchemaVersion          string `json:"schema_version"`
	HeadKind               string `json:"head_kind"`
	Sequence               uint64 `json:"sequence"`
	DecisionID             string `json:"decision_id"`
	DecisionPayloadSHA256  string `json:"decision_payload_sha256"`
	DecisionDocumentSHA256 string `json:"decision_document_sha256"`
}

type AutomaticReviewLedgerHead struct {
	HeadID            string `json:"head_id"`
	HeadPayloadSHA256 string `json:"head_payload_sha256"`
	AutomaticReviewLedgerHeadCore
}

type AutomaticReviewRejectedError struct {
	ReasonCode   string
	DecisionPath string
}

type AutomaticReviewLedgerCapacityError struct {
	Sequence  uint64
	Limit     uint64
	Remaining uint64
	Required  uint64
}

func (err *AutomaticReviewLedgerCapacityError) Error() string {
	return fmt.Sprintf("automatic review ledger capacity is insufficient: sequence=%d limit=%d remaining=%d required=%d",
		err.Sequence, err.Limit, err.Remaining, err.Required)
}

func (err *AutomaticReviewRejectedError) Error() string {
	return "automatic review rejected: " + err.ReasonCode + " (decision " + err.DecisionPath + ")"
}
