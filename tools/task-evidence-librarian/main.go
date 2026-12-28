package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "compile":
		runCompile(os.Args[2:])
	case "prepare-review":
		runPrepareReview(os.Args[2:])
	case "prepare-automatic-review-policy":
		runPrepareAutomaticReviewPolicy(os.Args[2:])
	case "prepare-automatic-review-issuer-policy":
		runPrepareAutomaticReviewIssuerPolicy(os.Args[2:])
	case "prepare-automatic-review-intent":
		runPrepareAutomaticReviewIntent(os.Args[2:])
	case "automatic-authorize-review-policy":
		runAutomaticAuthorizeReviewPolicy(os.Args[2:])
	case "automatic-sign-review":
		runAutomaticSignReview(os.Args[2:])
	case "materialize":
		runMaterialize(os.Args[2:])
	case "assess-invalidation":
		runAssessInvalidation(os.Args[2:])
	case "prepare-revocation":
		runPrepareRevocation(os.Args[2:])
	case "register-revocation":
		runRegisterRevocation(os.Args[2:])
	case "prepare-revocation-generation":
		runPrepareRevocationGeneration(os.Args[2:])
	case "register-revocation-generation":
		runRegisterRevocationGeneration(os.Args[2:])
	case "prepare-revocation-pointer":
		runPrepareRevocationPointer(os.Args[2:])
	case "apply-revocation-pointer":
		runApplyRevocationPointer(os.Args[2:])
	case "revocation-status":
		runRevocationStatus(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func parseArguments(flags *flag.FlagSet, arguments []string) {
	err := flags.Parse(arguments)
	if err == flag.ErrHelp {
		os.Exit(0)
	}
	if err != nil || flags.NArg() != 0 {
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian compile --request FILE --output-store DIR --retrieval-executable FILE --retrieval-executable-sha256 SHA256 --retrieval-candidate FILE --retrieval-candidate-sha256 SHA256 --retrieval-store DIR --evidence-store DIR --admission-policy FILE --admission-policy-sha256 SHA256 [--review-overlay FILE --review-receipt FILE --review-signature FILE --allowed-signers FILE --review-policy FILE --review-policy-signature FILE --review-policy-allowed-signers FILE --automatic-review-ledger-store DIR --automatic-review-decision FILE --automatic-review-decision-sha256 SHA256 --automatic-review-issuer-ledger-store DIR --automatic-review-issuer-decision FILE --automatic-review-issuer-decision-sha256 SHA256]")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-review --request FILE --candidate-manifest FILE --candidate-manifest-sha256 SHA256 --output-store DIR --reviewer PRINCIPAL --reviewed-at RFC3339 --expires-at RFC3339 [--revoked-at RFC3339]")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-automatic-review-policy --policy-core FILE --output-store DIR")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-automatic-review-issuer-policy --policy-core FILE --output-store DIR")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-automatic-review-intent --request FILE --request-sha256 SHA256 --candidate-manifest FILE --candidate-manifest-sha256 SHA256 --output-store DIR --reviewed-at RFC3339 --expires-at RFC3339")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian automatic-authorize-review-policy --request FILE --request-sha256 SHA256 --candidate-manifest FILE --candidate-manifest-sha256 SHA256 --review-overlay FILE --review-overlay-sha256 SHA256 --review-intent FILE --review-intent-sha256 SHA256 --standing-issuer-policy FILE --standing-issuer-policy-sha256 SHA256 --issuer-allowed-signers FILE --issuer-private-key FILE --receipt-signer-allowed-signers FILE --output-store DIR")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian automatic-sign-review --request FILE --request-sha256 SHA256 --candidate-manifest FILE --candidate-manifest-sha256 SHA256 --review-overlay FILE --review-overlay-sha256 SHA256 --review-receipt FILE --review-receipt-sha256 SHA256 --review-policy FILE --review-policy-sha256 SHA256 --review-policy-signature FILE --review-policy-allowed-signers FILE --signer-allowed-signers FILE --signer-private-key FILE [--issuer-ledger-store DIR --issuer-decision FILE --issuer-decision-sha256 SHA256] --output-store DIR")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian materialize --request FILE --task-manifest FILE --task-manifest-sha256 SHA256 --task-manifest-store DIR --retrieval-executable FILE --retrieval-executable-sha256 SHA256 --retrieval-store DIR --retrieval-state DIR --evidence-store DIR --admission-policy FILE --admission-policy-sha256 SHA256 --output-store DIR --allowed-signers FILE [--review-policy-allowed-signers FILE --automatic-review-ledger-store DIR --automatic-review-issuer-ledger-store DIR --revocation-output-store DIR --revocation-state DIR --revocation-allowed-signers FILE --generation-allowed-signers FILE --pointer-allowed-signers FILE]")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian assess-invalidation --request FILE --task-manifest FILE --task-manifest-sha256 SHA256 --task-manifest-store DIR --evidence-store DIR --output-store DIR --allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-revocation --task-manifest FILE --task-manifest-sha256 SHA256 --task-manifest-store DIR --output-store DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --issuer PRINCIPAL --reason CODE --effective-at RFC3339 --issued-at RFC3339 --authorization-expires-at RFC3339")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian register-revocation --statement FILE --statement-sha256 SHA256 --signature FILE --task-manifest-store DIR --output-store DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-revocation-generation --task-manifest-store DIR --output-store DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --generation-allowed-signers FILE --issuer PRINCIPAL --generated-at RFC3339 --expires-at RFC3339 [--base-generation FILE --base-generation-sha256 SHA256]")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian register-revocation-generation --generation FILE --generation-sha256 SHA256 --signature FILE --task-manifest-store DIR --output-store DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --generation-allowed-signers FILE")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian prepare-revocation-pointer --registration FILE --registration-sha256 SHA256 --task-manifest-store DIR --output-store DIR --state DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --generation-allowed-signers FILE --pointer-allowed-signers FILE --actor PRINCIPAL --decision bootstrap|promote|rollback --updated-at RFC3339 --expires-at RFC3339 [--expect-pointer ID]")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian apply-revocation-pointer --pointer FILE --pointer-sha256 SHA256 --signature FILE --task-manifest-store DIR --output-store DIR --state DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --generation-allowed-signers FILE --pointer-allowed-signers FILE")
	fmt.Fprintln(os.Stderr, "  task-evidence-librarian revocation-status --task-manifest-store DIR --output-store DIR --state DIR --review-allowed-signers FILE [--review-policy-allowed-signers FILE] --revocation-allowed-signers FILE --generation-allowed-signers FILE --pointer-allowed-signers FILE --as-of RFC3339")
}

func runPrepareRevocationGeneration(arguments []string) {
	flags := flag.NewFlagSet("prepare-revocation-generation", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := PrepareGlobalRevocationGenerationConfig{}
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable reviewed manifest store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable revocation registry and generation store")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external review trust root")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external statement-revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external global-generation trust root")
	flags.StringVar(&config.Issuer, "issuer", "", "global generation signer principal")
	flags.StringVar(&config.GeneratedAt, "generated-at", "", "explicit generation transaction time")
	flags.StringVar(&config.ExpiresAt, "expires-at", "", "bounded generation expiry")
	flags.StringVar(&config.BaseGenerationPath, "base-generation", "", "optional exact immutable base generation")
	flags.StringVar(&config.BaseGenerationDocumentSHA256, "base-generation-sha256", "", "optional base whole-document SHA-256")
	parseArguments(flags, arguments)
	result, err := PrepareGlobalRevocationGeneration(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                    string `json:"state"`
		AuthorityState           string `json:"authority_state"`
		GenerationID             string `json:"generation_id"`
		GenerationPayloadSHA256  string `json:"generation_payload_sha256"`
		GenerationDocumentSHA256 string `json:"generation_document_sha256"`
		GenerationPath           string `json:"generation_path"`
		RecordCount              int    `json:"record_count"`
		SignatureNamespace       string `json:"signature_namespace"`
	}{"unsigned_global_revocation_generation", "non_authoritative", result.Generation.GenerationID,
		result.Generation.GenerationPayloadSHA256, result.GenerationDocumentSHA256, result.GenerationPath,
		result.Generation.RecordCount, result.Generation.SignatureNamespace})
}

func runRegisterRevocationGeneration(arguments []string) {
	flags := flag.NewFlagSet("register-revocation-generation", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := RegisterGlobalRevocationGenerationConfig{}
	flags.StringVar(&config.GenerationPath, "generation", "", "exact immutable global revocation generation")
	flags.StringVar(&config.GenerationDocumentSHA256, "generation-sha256", "", "generation whole-document SHA-256")
	flags.StringVar(&config.SignaturePath, "signature", "", "detached generation SSHSIG")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable reviewed manifest store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable revocation generation store")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external review trust root")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external statement-revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external global-generation trust root")
	parseArguments(flags, arguments)
	result, err := RegisterGlobalRevocationGeneration(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                      string `json:"state"`
		RegistrationID             string `json:"registration_id"`
		RegistrationDocumentSHA256 string `json:"registration_document_sha256"`
		RegistrationPath           string `json:"registration_path"`
		GenerationID               string `json:"generation_id"`
	}{"verified_signed_global_revocation_generation", result.Registration.RegistrationID,
		result.RegistrationDocumentSHA256, result.RegistrationPath, result.Registration.GenerationID})
}

func runPrepareRevocationPointer(arguments []string) {
	flags := flag.NewFlagSet("prepare-revocation-pointer", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := PrepareGlobalRevocationPointerConfig{}
	flags.StringVar(&config.RegistrationPath, "registration", "", "exact signed generation registration")
	flags.StringVar(&config.RegistrationDocumentSHA256, "registration-sha256", "", "registration whole-document SHA-256")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable reviewed manifest store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable revocation generation store")
	flags.StringVar(&config.StateRoot, "state", "", "signed current-pointer state directory")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external review trust root")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external statement-revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external generation trust root")
	flags.StringVar(&config.ExternalPointerAllowedSignersPath, "pointer-allowed-signers", "", "external current-pointer trust root")
	flags.StringVar(&config.Actor, "actor", "", "pointer signer principal")
	flags.StringVar(&config.Decision, "decision", "", "bootstrap, promote or rollback")
	flags.StringVar(&config.UpdatedAt, "updated-at", "", "explicit pointer transaction time")
	flags.StringVar(&config.ExpiresAt, "expires-at", "", "bounded pointer expiry")
	flags.StringVar(&config.ExpectPointerID, "expect-pointer", "", "exact current pointer CAS identity")
	parseArguments(flags, arguments)
	result, err := PrepareGlobalRevocationPointer(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                 string `json:"state"`
		AuthorityState        string `json:"authority_state"`
		PointerID             string `json:"pointer_id"`
		PointerDocumentSHA256 string `json:"pointer_document_sha256"`
		PointerPath           string `json:"pointer_path"`
		Decision              string `json:"decision"`
		Revision              int    `json:"revision"`
		SignatureNamespace    string `json:"signature_namespace"`
	}{"unsigned_global_revocation_pointer", "non_authoritative", result.Pointer.PointerID,
		result.PointerDocumentSHA256, result.PointerPath, result.Pointer.Decision, result.Pointer.Revision,
		result.Pointer.SignatureNamespace})
}

func runApplyRevocationPointer(arguments []string) {
	flags := flag.NewFlagSet("apply-revocation-pointer", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := ApplyGlobalRevocationPointerConfig{}
	flags.StringVar(&config.PointerPath, "pointer", "", "exact immutable global revocation pointer")
	flags.StringVar(&config.PointerDocumentSHA256, "pointer-sha256", "", "pointer whole-document SHA-256")
	flags.StringVar(&config.SignaturePath, "signature", "", "detached pointer SSHSIG")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable reviewed manifest store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable revocation generation store")
	flags.StringVar(&config.StateRoot, "state", "", "signed current-pointer state directory")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external review trust root")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external statement-revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external generation trust root")
	flags.StringVar(&config.ExternalPointerAllowedSignersPath, "pointer-allowed-signers", "", "external current-pointer trust root")
	parseArguments(flags, arguments)
	result, err := ApplyGlobalRevocationPointer(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(result)
}

func runRevocationStatus(arguments []string) {
	flags := flag.NewFlagSet("revocation-status", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := GlobalRevocationStatusConfig{}
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable reviewed manifest store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable revocation generation store")
	flags.StringVar(&config.StateRoot, "state", "", "signed current-pointer state directory")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external review trust root")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external statement-revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external generation trust root")
	flags.StringVar(&config.ExternalPointerAllowedSignersPath, "pointer-allowed-signers", "", "external current-pointer trust root")
	flags.StringVar(&config.AsOf, "as-of", "", "explicit transaction time")
	parseArguments(flags, arguments)
	result, err := ReadGlobalRevocationStatus(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(result)
}

func runPrepareRevocation(arguments []string) {
	flags := flag.NewFlagSet("prepare-revocation", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := PrepareRevocationConfig{}
	flags.StringVar(&config.TaskManifestPath, "task-manifest", "", "exact accepted task evidence manifest")
	flags.StringVar(&config.TaskManifestDocumentSHA256, "task-manifest-sha256", "", "operator-pinned whole-document SHA-256")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable task evidence manifest and review-artifact store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "post-review revocation content-addressed store")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external operator trust root for the original review")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external operator trust root for post-review revocation")
	flags.StringVar(&config.Issuer, "issuer", "", "exact revocation authority principal")
	flags.StringVar(&config.ReasonCode, "reason", "", "bounded revocation reason code")
	flags.StringVar(&config.EffectiveAt, "effective-at", "", "explicit valid-time start of revocation")
	flags.StringVar(&config.IssuedAt, "issued-at", "", "explicit transaction time of the statement")
	flags.StringVar(&config.AuthorizationExpiresAt, "authorization-expires-at", "", "issuer authorization window end")
	parseArguments(flags, arguments)
	result, err := PreparePostReviewRevocation(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                   string `json:"state"`
		AuthorityState          string `json:"authority_state"`
		StatementID             string `json:"statement_id"`
		StatementPayloadSHA256  string `json:"statement_payload_sha256"`
		StatementDocumentSHA256 string `json:"statement_document_sha256"`
		StatementPath           string `json:"statement_path"`
		SignatureNamespace      string `json:"signature_namespace"`
	}{"unsigned_revocation_draft", "non_authoritative", result.Statement.StatementID,
		result.Statement.StatementPayloadSHA256, result.StatementDocumentSHA256, result.StatementPath,
		result.Statement.SignatureNamespace})
}

func runRegisterRevocation(arguments []string) {
	flags := flag.NewFlagSet("register-revocation", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := RegisterRevocationConfig{}
	flags.StringVar(&config.StatementPath, "statement", "", "exact canonical post-review revocation statement")
	flags.StringVar(&config.StatementDocumentSHA256, "statement-sha256", "", "operator-pinned whole-document SHA-256")
	flags.StringVar(&config.SignaturePath, "signature", "", "detached Ed25519 SSHSIG over the exact statement")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable task evidence manifest and review-artifact store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "post-review revocation content-addressed store")
	flags.StringVar(&config.ExternalReviewAllowedSignersPath, "review-allowed-signers", "", "external operator trust root for the original review")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external operator trust root for post-review revocation")
	parseArguments(flags, arguments)
	result, err := RegisterPostReviewRevocation(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                string `json:"state"`
		AuthorityState       string `json:"authority_state"`
		RecordID             string `json:"record_id"`
		RecordPayloadSHA256  string `json:"record_payload_sha256"`
		RecordDocumentSHA256 string `json:"record_document_sha256"`
		RecordPath           string `json:"record_path"`
	}{"registered", "verified_signed_post_review_revocation", result.Record.RecordID,
		result.Record.RecordPayloadSHA256, result.RecordDocumentSHA256, result.RecordPath})
}

func writeJSONResponse(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runPrepareAutomaticReviewPolicy(arguments []string) {
	flags := flag.NewFlagSet("prepare-automatic-review-policy", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := MaterializeAutomaticReviewPolicyConfig{}
	flags.StringVar(&config.PolicyCorePath, "policy-core", "", "strict canonical automatic review policy core")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable automatic review policy store")
	parseArguments(flags, arguments)
	result, err := MaterializeAutomaticReviewPolicy(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                string `json:"state"`
		AuthorityState       string `json:"authority_state"`
		PolicyID             string `json:"policy_id"`
		PolicyPayloadSHA256  string `json:"policy_payload_sha256"`
		PolicyDocumentSHA256 string `json:"policy_document_sha256"`
		PolicyPath           string `json:"policy_path"`
		SignatureNamespace   string `json:"signature_namespace"`
	}{"unsigned_automatic_review_policy", "non_authoritative", result.Policy.PolicyID,
		result.Policy.PolicyPayloadSHA256, result.PolicyDocumentSHA256, result.PolicyPath,
		automaticReviewPolicySignatureNamespace})
}

func runPrepareAutomaticReviewIssuerPolicy(arguments []string) {
	flags := flag.NewFlagSet("prepare-automatic-review-issuer-policy", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := MaterializeAutomaticReviewIssuerPolicyConfig{}
	flags.StringVar(&config.PolicyCorePath, "policy-core", "", "one-time strict canonical GitOps issuer policy core")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "immutable standing issuer policy store")
	parseArguments(flags, arguments)
	result, err := MaterializeAutomaticReviewIssuerPolicy(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                string `json:"state"`
		AuthorityState       string `json:"authority_state"`
		PolicyID             string `json:"policy_id"`
		PolicyPayloadSHA256  string `json:"policy_payload_sha256"`
		PolicyDocumentSHA256 string `json:"policy_document_sha256"`
		PolicyPath           string `json:"policy_path"`
	}{"standing_automatic_review_issuer_policy", "gitops_bootstrap_required", result.Policy.PolicyID,
		result.Policy.PolicyPayloadSHA256, result.PolicyDocumentSHA256, result.PolicyPath})
}

func runPrepareAutomaticReviewIntent(arguments []string) {
	flags := flag.NewFlagSet("prepare-automatic-review-intent", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := PrepareAutomaticReviewIntentConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "exact canonical task evidence request")
	flags.StringVar(&config.RequestDocumentSHA256, "request-sha256", "", "request whole-document SHA-256")
	flags.StringVar(&config.CandidateManifestPath, "candidate-manifest", "", "exact immutable candidate manifest")
	flags.StringVar(&config.CandidateManifestDocumentSHA256, "candidate-manifest-sha256", "", "candidate whole-document SHA-256")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "non-authoritative intent object store")
	flags.StringVar(&config.ReviewedAt, "reviewed-at", "", "canonical requested transaction time")
	flags.StringVar(&config.ExpiresAt, "expires-at", "", "bounded canonical receipt expiry")
	parseArguments(flags, arguments)
	result, err := PrepareAutomaticReviewIntent(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                 string `json:"state"`
		AuthorityState        string `json:"authority_state"`
		OverlayDocumentSHA256 string `json:"overlay_document_sha256"`
		OverlayPath           string `json:"overlay_path"`
		IntentID              string `json:"intent_id"`
		IntentDocumentSHA256  string `json:"intent_document_sha256"`
		IntentPath            string `json:"intent_path"`
	}{"automatic_review_intent", "non_authoritative", result.OverlayDocumentSHA256, result.OverlayPath,
		result.Intent.IntentID, result.IntentDocumentSHA256, result.IntentPath})
}

func runAutomaticAuthorizeReviewPolicy(arguments []string) {
	flags := flag.NewFlagSet("automatic-authorize-review-policy", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := AutomaticReviewPolicyIssuerConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "exact canonical task evidence request")
	flags.StringVar(&config.RequestDocumentSHA256, "request-sha256", "", "request whole-document SHA-256")
	flags.StringVar(&config.CandidateManifestPath, "candidate-manifest", "", "exact immutable candidate manifest")
	flags.StringVar(&config.CandidateManifestDocumentSHA256, "candidate-manifest-sha256", "", "candidate whole-document SHA-256")
	flags.StringVar(&config.ReviewOverlayPath, "review-overlay", "", "exact immutable derived review overlay")
	flags.StringVar(&config.ReviewOverlayDocumentSHA256, "review-overlay-sha256", "", "overlay whole-document SHA-256")
	flags.StringVar(&config.ReviewIntentPath, "review-intent", "", "exact policy-neutral review intent")
	flags.StringVar(&config.ReviewIntentDocumentSHA256, "review-intent-sha256", "", "intent whole-document SHA-256")
	flags.StringVar(&config.StandingIssuerPolicyPath, "standing-issuer-policy", "", "deployment-owned immutable standing issuer policy")
	flags.StringVar(&config.StandingIssuerPolicyDocumentSHA256, "standing-issuer-policy-sha256", "", "deployment-pinned standing policy SHA-256")
	flags.StringVar(&config.IssuerAllowedSignersPath, "issuer-allowed-signers", "", "external issuer trust root")
	flags.StringVar(&config.IssuerPrivateKeyPath, "issuer-private-key", "", "external mode-0600 issuer Ed25519 key")
	flags.StringVar(&config.ReceiptSignerAllowedSignersPath, "receipt-signer-allowed-signers", "", "external receipt-signer trust root")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "issuer decision ledger and immutable authorization store")
	parseArguments(flags, arguments)
	result, err := AutomaticAuthorizeReviewPolicy(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                        string `json:"state"`
		StandingIssuerPolicyID       string `json:"standing_issuer_policy_id"`
		PolicyID                     string `json:"policy_id"`
		PolicyDocumentSHA256         string `json:"policy_document_sha256"`
		PolicyPath                   string `json:"policy_path"`
		PolicySignatureSHA256        string `json:"policy_signature_sha256"`
		PolicySignaturePath          string `json:"policy_signature_path"`
		ReceiptID                    string `json:"receipt_id"`
		ReceiptDocumentSHA256        string `json:"receipt_document_sha256"`
		ReceiptPath                  string `json:"receipt_path"`
		IssuerDecisionID             string `json:"issuer_decision_id"`
		IssuerDecisionDocumentSHA256 string `json:"issuer_decision_document_sha256"`
		IssuerDecisionPath           string `json:"issuer_decision_path"`
	}{result.State, result.StandingIssuerPolicyID, result.Policy.PolicyID, result.PolicyDocumentSHA256,
		result.PolicyPath, result.PolicySignatureSHA256, result.PolicySignaturePath, result.Receipt.ReceiptID,
		result.ReceiptDocumentSHA256, result.ReceiptPath, result.Decision.DecisionID,
		result.DecisionDocumentSHA256, result.DecisionPath})
}

func runAutomaticSignReview(arguments []string) {
	flags := flag.NewFlagSet("automatic-sign-review", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := AutomaticReviewSignerConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "exact canonical task evidence request")
	flags.StringVar(&config.RequestDocumentSHA256, "request-sha256", "", "request whole-document SHA-256")
	flags.StringVar(&config.CandidateManifestPath, "candidate-manifest", "", "exact immutable candidate manifest")
	flags.StringVar(&config.CandidateManifestDocumentSHA256, "candidate-manifest-sha256", "", "candidate whole-document SHA-256")
	flags.StringVar(&config.ReviewOverlayPath, "review-overlay", "", "exact immutable review overlay")
	flags.StringVar(&config.ReviewOverlayDocumentSHA256, "review-overlay-sha256", "", "overlay whole-document SHA-256")
	flags.StringVar(&config.ReviewReceiptPath, "review-receipt", "", "exact immutable policy-bound receipt")
	flags.StringVar(&config.ReviewReceiptDocumentSHA256, "review-receipt-sha256", "", "receipt whole-document SHA-256")
	flags.StringVar(&config.ReviewPolicyPath, "review-policy", "", "separately reviewed exact automatic policy")
	flags.StringVar(&config.ReviewPolicyDocumentSHA256, "review-policy-sha256", "", "policy whole-document SHA-256")
	flags.StringVar(&config.ReviewPolicySignaturePath, "review-policy-signature", "", "detached policy SSHSIG")
	flags.StringVar(&config.ReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external policy-reviewer trust root")
	flags.StringVar(&config.SignerAllowedSignersPath, "signer-allowed-signers", "", "external dedicated-signer trust root")
	flags.StringVar(&config.SignerPrivateKeyPath, "signer-private-key", "", "external mode-0600 dedicated Ed25519 private key")
	flags.StringVar(&config.IssuerLedgerStoreRoot, "issuer-ledger-store", "", "external unattended policy-issuer decision ledger")
	flags.StringVar(&config.IssuerDecisionPath, "issuer-decision", "", "exact accepted policy-issuer decision")
	flags.StringVar(&config.IssuerDecisionDocumentSHA256, "issuer-decision-sha256", "", "accepted issuer decision whole-document SHA-256")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "automatic signature and decision-ledger store")
	parseArguments(flags, arguments)
	result, err := AutomaticSignReview(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	writeJSONResponse(struct {
		State                  string `json:"state"`
		ReceiptID              string `json:"receipt_id"`
		ReceiptDocumentSHA256  string `json:"receipt_document_sha256"`
		SignatureSHA256        string `json:"signature_sha256"`
		SignaturePath          string `json:"signature_path"`
		DecisionID             string `json:"decision_id"`
		DecisionDocumentSHA256 string `json:"decision_document_sha256"`
		DecisionPath           string `json:"decision_path"`
	}{result.State, result.ReceiptID, result.ReceiptDocumentSHA256, result.SignatureSHA256,
		result.SignaturePath, result.Decision.DecisionID, result.DecisionDocumentSHA256, result.DecisionPath})
}

func runPrepareReview(arguments []string) {
	flags := flag.NewFlagSet("prepare-review", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := PrepareReviewConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "exact canonical task evidence request")
	flags.StringVar(&config.CandidateManifestPath, "candidate-manifest", "", "exact unsigned candidate task evidence manifest")
	flags.StringVar(&config.CandidateManifestDocumentSHA256, "candidate-manifest-sha256", "", "operator-pinned whole-document SHA-256 of the candidate manifest")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "content-addressed unsigned review-draft store")
	flags.StringVar(&config.Reviewer, "reviewer", "", "exact reviewer principal that will sign the receipt")
	flags.StringVar(&config.ReviewedAt, "reviewed-at", "", "explicit canonical UTC review transaction time")
	flags.StringVar(&config.ExpiresAt, "expires-at", "", "explicit canonical UTC review expiry time")
	flags.StringVar(&config.RevokedAt, "revoked-at", "", "optional explicit canonical UTC revocation time")
	flags.StringVar(&config.AutomaticReviewPolicyPath, "automatic-review-policy", "", "exact immutable automatic review policy for the dedicated service principal")
	flags.StringVar(&config.AutomaticReviewPolicyDocumentSHA256, "automatic-review-policy-sha256", "", "whole-document SHA-256 of the automatic review policy")
	parseArguments(flags, arguments)
	result, err := PrepareReview(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	response := struct {
		State                 string `json:"state"`
		AuthorityState        string `json:"authority_state"`
		OverlayID             string `json:"overlay_id"`
		OverlayPayloadSHA256  string `json:"overlay_payload_sha256"`
		OverlayDocumentSHA256 string `json:"overlay_document_sha256"`
		OverlayPath           string `json:"overlay_path"`
		ReceiptID             string `json:"receipt_id"`
		ReceiptPayloadSHA256  string `json:"receipt_payload_sha256"`
		ReceiptDocumentSHA256 string `json:"receipt_document_sha256"`
		ReceiptPath           string `json:"receipt_path"`
		SignatureNamespace    string `json:"signature_namespace"`
	}{
		State: "unsigned_review_draft", AuthorityState: "non_authoritative",
		OverlayID: result.Overlay.OverlayID, OverlayPayloadSHA256: result.Overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: result.OverlayDocumentSHA256, OverlayPath: result.OverlayPath,
		ReceiptID: result.Receipt.ReceiptID, ReceiptPayloadSHA256: result.Receipt.ReceiptPayloadSHA256,
		ReceiptDocumentSHA256: result.ReceiptDocumentSHA256, ReceiptPath: result.ReceiptPath,
		SignatureNamespace: result.Receipt.SignatureNamespace,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runCompile(arguments []string) {
	flags := flag.NewFlagSet("compile", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := CompileConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "canonical immutable task evidence request")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "task evidence manifest content-addressed store")
	flags.StringVar(&config.RetrievalExecutablePath, "retrieval-executable", "", "exact immutable knowledge-retrieval executable")
	flags.StringVar(&config.RetrievalExecutableSHA256, "retrieval-executable-sha256", "", "operator-pinned whole-file SHA-256 of knowledge-retrieval")
	flags.StringVar(&config.RetrievalCandidatePath, "retrieval-candidate", "", "exact retrieval candidate document")
	flags.StringVar(&config.RetrievalCandidateSHA256, "retrieval-candidate-sha256", "", "operator-pinned whole-document SHA-256 of retrieval candidate")
	flags.StringVar(&config.RetrievalStoreRoot, "retrieval-store", "", "immutable retrieval candidate object store")
	flags.StringVar(&config.EvidenceStoreRoot, "evidence-store", "", "immutable normalized evidence object store")
	flags.StringVar(&config.AdmissionPolicyPath, "admission-policy", "", "exact public retrieval admission policy")
	flags.StringVar(&config.AdmissionPolicySHA256, "admission-policy-sha256", "", "operator-pinned whole-document SHA-256 of admission policy")
	flags.StringVar(&config.ReviewOverlayPath, "review-overlay", "", "optional exact canonical task-scoped review overlay")
	flags.StringVar(&config.ReviewReceiptPath, "review-receipt", "", "optional accepted review receipt binding the exact overlay and candidate")
	flags.StringVar(&config.ReviewSignaturePath, "review-signature", "", "optional detached Ed25519 SSHSIG over the exact review receipt")
	flags.StringVar(&config.AllowedSignersPath, "allowed-signers", "", "external operator trust root required with review admission")
	flags.StringVar(&config.ReviewPolicyPath, "review-policy", "", "automatic review policy bound by a dedicated-service receipt")
	flags.StringVar(&config.ReviewPolicySignaturePath, "review-policy-signature", "", "detached signature over the automatic review policy")
	flags.StringVar(&config.ReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external policy-reviewer trust root")
	flags.StringVar(&config.AutomaticReviewLedgerStoreRoot, "automatic-review-ledger-store", "", "external automatic review decision-ledger store")
	flags.StringVar(&config.AutomaticReviewDecisionPath, "automatic-review-decision", "", "exact accepted automatic review decision in the external ledger")
	flags.StringVar(&config.AutomaticReviewDecisionSHA256, "automatic-review-decision-sha256", "", "operator-pinned accepted automatic review decision whole-document SHA-256")
	flags.StringVar(&config.AutomaticReviewIssuerLedgerStoreRoot, "automatic-review-issuer-ledger-store", "", "external unattended policy-issuer decision ledger store")
	flags.StringVar(&config.AutomaticReviewIssuerDecisionPath, "automatic-review-issuer-decision", "", "exact accepted unattended policy-issuer decision")
	flags.StringVar(&config.AutomaticReviewIssuerDecisionSHA256, "automatic-review-issuer-decision-sha256", "", "receipt-signer-pinned issuer decision whole-document SHA-256")
	parseArguments(flags, arguments)
	result, err := Compile(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	response := struct {
		State                    string `json:"state"`
		AuthorityState           string `json:"authority_state"`
		ReviewState              string `json:"review_state"`
		SignatureState           string `json:"signature_state"`
		CoverageState            string `json:"coverage_state"`
		RequiredCoverageComplete bool   `json:"required_coverage_complete"`
		PublishableEligible      bool   `json:"publishable_eligible"`
		ManifestID               string `json:"manifest_id"`
		ManifestHash             string `json:"manifest_hash"`
		ManifestPath             string `json:"manifest_path"`
	}{
		result.Manifest.State, result.Manifest.AuthorityState, result.Manifest.ReviewState,
		result.Manifest.SignatureState, result.Manifest.CoverageState,
		result.Manifest.RequiredCoverageComplete, result.Manifest.PublishableEligible,
		result.Manifest.ManifestID, result.Manifest.ManifestHash, result.ManifestPath,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runMaterialize(arguments []string) {
	flags := flag.NewFlagSet("materialize", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := MaterializeConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "canonical immutable evidence pack materialization request")
	flags.StringVar(&config.TaskManifestPath, "task-manifest", "", "exact accepted task evidence manifest")
	flags.StringVar(&config.TaskManifestDocumentSHA256, "task-manifest-sha256", "", "operator-pinned whole-document SHA-256 of the task evidence manifest")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable task evidence manifest and review-artifact store")
	flags.StringVar(&config.RetrievalExecutablePath, "retrieval-executable", "", "exact evaluated immutable knowledge-retrieval executable")
	flags.StringVar(&config.RetrievalExecutableSHA256, "retrieval-executable-sha256", "", "operator-pinned whole-file SHA-256 of knowledge-retrieval")
	flags.StringVar(&config.RetrievalStoreRoot, "retrieval-store", "", "evaluated retrieval generation CAS")
	flags.StringVar(&config.RetrievalStateRoot, "retrieval-state", "", "signed retrieval generation pointer state root")
	flags.StringVar(&config.EvidenceStoreRoot, "evidence-store", "", "immutable normalized evidence object store")
	flags.StringVar(&config.AdmissionPolicyPath, "admission-policy", "", "exact current public retrieval admission policy")
	flags.StringVar(&config.AdmissionPolicySHA256, "admission-policy-sha256", "", "operator-pinned whole-document SHA-256 of the current admission policy")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "content-addressed evidence pack store")
	flags.StringVar(&config.ExternalAllowedSignersPath, "allowed-signers", "", "external operator trust root for revalidating the task review")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external policy-reviewer trust root required for automatic review ancestry")
	flags.StringVar(&config.ExternalAutomaticReviewLedgerStoreRoot, "automatic-review-ledger-store", "", "external automatic review decision-ledger store required for automatic review ancestry")
	flags.StringVar(&config.ExternalAutomaticReviewIssuerLedgerStoreRoot, "automatic-review-issuer-ledger-store", "", "external unattended policy-issuer ledger required for issued-policy ancestry")
	flags.StringVar(&config.RevocationOutputStoreRoot, "revocation-output-store", "", "signed global revocation generation store required for automatic review ancestry")
	flags.StringVar(&config.RevocationStateRoot, "revocation-state", "", "signed current global revocation pointer state required for automatic review ancestry")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external post-review revocation trust root")
	flags.StringVar(&config.ExternalGenerationAllowedSignersPath, "generation-allowed-signers", "", "external global revocation generation trust root")
	flags.StringVar(&config.ExternalPointerAllowedSignersPath, "pointer-allowed-signers", "", "external global revocation pointer trust root")
	parseArguments(flags, arguments)
	result, err := MaterializeEvidencePack(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	response := struct {
		State                    string `json:"state"`
		AuthorityState           string `json:"authority_state"`
		MaterializationState     string `json:"materialization_state"`
		RequiredCoverageComplete bool   `json:"required_coverage_complete"`
		ItemCount                int    `json:"item_count"`
		UniquePayloadCount       int    `json:"unique_payload_count"`
		UniquePayloadByteSize    int64  `json:"unique_payload_byte_size"`
		PackID                   string `json:"pack_id"`
		PackPayloadSHA256        string `json:"pack_payload_sha256"`
		PackDocumentSHA256       string `json:"pack_document_sha256"`
		PackPath                 string `json:"pack_path"`
		PointerID                string `json:"pointer_id"`
		PointerRevision          int    `json:"pointer_revision"`
		TransitionReceiptID      string `json:"transition_receipt_id"`
		CurrentGenerationID      string `json:"current_generation_id"`
		CurrentGenerationSHA256  string `json:"current_generation_document_sha256"`
	}{
		result.Pack.State, result.Pack.AuthorityState, result.Pack.MaterializationState,
		result.Pack.RequiredCoverageComplete, result.Pack.ItemCount, result.Pack.UniquePayloadCount,
		result.Pack.UniquePayloadByteSize, result.Pack.PackID, result.Pack.PackPayloadSHA256,
		result.PackDocumentSHA256, result.PackPath, result.Pack.RetrievalBinding.PointerID,
		result.Pack.RetrievalBinding.PointerRevision, result.Pack.RetrievalBinding.TransitionReceiptID,
		result.Pack.RetrievalBinding.CurrentGenerationID,
		result.Pack.RetrievalBinding.CurrentGenerationDocumentSHA256,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runAssessInvalidation(arguments []string) {
	flags := flag.NewFlagSet("assess-invalidation", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	config := ImpactConfig{}
	flags.StringVar(&config.RequestPath, "request", "", "canonical immutable task evidence impact request")
	flags.StringVar(&config.TaskManifestPath, "task-manifest", "", "exact accepted task evidence manifest")
	flags.StringVar(&config.TaskManifestDocumentSHA256, "task-manifest-sha256", "", "operator-pinned whole-document SHA-256 of the task evidence manifest")
	flags.StringVar(&config.TaskManifestStoreRoot, "task-manifest-store", "", "immutable task evidence manifest and review-artifact store")
	flags.StringVar(&config.EvidenceStoreRoot, "evidence-store", "", "immutable normalized evidence object store")
	flags.StringVar(&config.OutputStoreRoot, "output-store", "", "evidence-pack and impact-manifest content-addressed store")
	flags.StringVar(&config.ExternalAllowedSignersPath, "allowed-signers", "", "external operator trust root for revalidating the task review")
	flags.StringVar(&config.ExternalReviewPolicyAllowedSignersPath, "review-policy-allowed-signers", "", "external automatic policy-reviewer trust root")
	flags.StringVar(&config.ExternalRevocationAllowedSignersPath, "revocation-allowed-signers", "", "external operator trust root for post-review revocations")
	parseArguments(flags, arguments)
	result, err := AssessEvidenceImpact(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	response := struct {
		State                        string `json:"state"`
		ReferenceState               string `json:"reference_state"`
		ClosureState                 string `json:"closure_state"`
		CurrentProjectionEligible    bool   `json:"current_projection_eligible"`
		RebuildRequired              bool   `json:"rebuild_required"`
		ScannedPackCount             int    `json:"scanned_pack_count"`
		ImpactedPackCount            int    `json:"impacted_pack_count"`
		ImpactReasonCount            int    `json:"impact_reason_count"`
		ImpactManifestID             string `json:"impact_manifest_id"`
		ImpactManifestPayloadSHA256  string `json:"impact_manifest_payload_sha256"`
		ImpactManifestDocumentSHA256 string `json:"impact_manifest_document_sha256"`
		ImpactManifestPath           string `json:"impact_manifest_path"`
	}{
		State: result.Manifest.State, ReferenceState: result.Manifest.ReferenceState,
		ClosureState:                 result.Manifest.ClosureState,
		CurrentProjectionEligible:    result.Manifest.CurrentProjectionEligible,
		RebuildRequired:              result.Manifest.RebuildRequired,
		ScannedPackCount:             result.Manifest.Traversal.ScannedPackCount,
		ImpactedPackCount:            result.Manifest.Traversal.ImpactedPackCount,
		ImpactReasonCount:            result.Manifest.Traversal.ImpactReasonCount,
		ImpactManifestID:             result.Manifest.ImpactManifestID,
		ImpactManifestPayloadSHA256:  result.Manifest.ImpactManifestPayloadSHA256,
		ImpactManifestDocumentSHA256: result.ManifestDocumentSHA256,
		ImpactManifestPath:           result.ManifestPath,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
