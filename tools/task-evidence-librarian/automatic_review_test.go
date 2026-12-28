package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type automaticReviewFixture struct {
	fixture             *testFixture
	request             TaskEvidenceRequest
	requestBytes        []byte
	candidate           TaskEvidenceManifest
	candidateBytes      []byte
	policy              AutomaticReviewPolicy
	policyBytes         []byte
	policyPath          string
	policySignaturePath string
	policyTrustPath     string
	policyReviewerKey   string
	signerTrustPath     string
	signerKeyPath       string
	drafts              PrepareReviewResult
	signerConfig        AutomaticReviewSignerConfig
}

func newAutomaticReviewFixture(t *testing.T) *automaticReviewFixture {
	t.Helper()
	fixture := newFixture(t, map[string]retrievalResponse{
		"good": response("ok", "fresh", []retrievalHit{hit("span:automatic", "must remain outside receipt")}),
	})
	request := fixture.request("decision", []EvidenceSelector{selector("selector-1", "good", true)})
	fixture.writeRequest(request)
	requestBytes, err := os.ReadFile(fixture.config.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	candidateResult, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	candidateBytes, err := os.ReadFile(candidateResult.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	overlay := buildReviewOverlay(request, candidateResult.Manifest)
	overlayBytes, err := marshalDocument(overlay)
	if err != nil {
		t.Fatal(err)
	}

	policyReviewerKey := generateReviewKey(t, fixture.root, "automatic-policy-reviewer-key")
	signerKey := generateReviewKey(t, fixture.root, "automatic-signer-key")
	policyTrust := filepath.Join(fixture.root, "automatic-policy-reviewer.allowed_signers")
	signerTrust := filepath.Join(fixture.root, "automatic-signer.allowed_signers")
	writeAllowedSigners(t, policyTrust, "automatic-policy-reviewer", policyReviewerKey+".pub")
	writeAllowedSigners(t, signerTrust, automaticReviewPrincipal, signerKey+".pub")
	policyTrustBytes, _ := os.ReadFile(policyTrust)
	signerTrustBytes, _ := os.ReadFile(signerTrust)
	policyReviewerDigest, err := principalKeyDigest(policyTrustBytes, "automatic-policy-reviewer")
	if err != nil {
		t.Fatal(err)
	}
	signerDigest, err := principalKeyDigest(signerTrustBytes, automaticReviewPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	intent := ReviewReceiptCore{
		SchemaVersion: schemaVersion, ReceiptKind: "task_evidence_overlay_review",
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), CandidateManifestID: candidateResult.Manifest.ManifestID,
		CandidateManifestHash: candidateResult.Manifest.ManifestHash, RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, Reviewer: automaticReviewPrincipal,
		Decision: "accepted", ReviewedAt: "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
		SignatureNamespace: reviewSignatureNamespace,
	}
	policyCore := AutomaticReviewPolicyCore{
		SchemaVersion: schemaVersion, PolicyKind: automaticReviewPolicyKind, State: "accepted",
		ValidationProfile:       automaticReviewValidationProfile,
		PolicyReviewerPrincipal: "automatic-policy-reviewer", PolicyReviewerKeySHA256: policyReviewerDigest,
		SignerPrincipal: automaticReviewPrincipal, SignerKeySHA256: signerDigest,
		SignatureNamespace: automaticReviewPolicySignatureNamespace,
		EffectiveFrom:      "2026-07-16T12:30:00Z", EffectiveTo: "2026-07-16T14:00:00Z",
		MaximumReceiptValiditySeconds: 3600, MaximumDecisionLagSeconds: 600,
		RequestDocumentSHA256: digestBytes(requestBytes), RequestID: request.RequestID,
		RequestPayloadSHA256:            request.RequestPayloadSHA256,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		CandidateManifestID:             candidateResult.Manifest.ManifestID, CandidateManifestHash: candidateResult.Manifest.ManifestHash,
		OverlayDocumentSHA256: digestBytes(overlayBytes), OverlayID: overlay.OverlayID,
		OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		ReviewIntentSHA256:   reviewIntentSHA256(intent), EvidenceBindingSHA256: automaticEvidenceBindingSHA256(overlay),
		AdmissionPolicySHA256: candidateResult.Manifest.AdmissionPolicySHA256,
		Principal:             request.Principal, PrincipalScope: request.PrincipalScope, Workspace: request.Workspace,
		RoleJob: request.RoleJob, ProjectID: request.ProjectID, Stage: request.Stage,
		Classification: request.Classification, RightsUse: request.RightsUse, OutputProfile: request.OutputProfile,
	}
	coreBytes, err := marshalDocument(policyCore)
	if err != nil {
		t.Fatal(err)
	}
	corePath := filepath.Join(fixture.root, "automatic-policy-core.json")
	if err := os.WriteFile(corePath, coreBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	policyResult, err := MaterializeAutomaticReviewPolicy(MaterializeAutomaticReviewPolicyConfig{
		PolicyCorePath: corePath, OutputStoreRoot: filepath.Join(fixture.root, "automatic-policy-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	policySignaturePath := signTestNamespace(t, policyReviewerKey, policyResult.PolicyPath,
		automaticReviewPolicySignatureNamespace)
	drafts, err := PrepareReview(PrepareReviewConfig{
		RequestPath: fixture.config.RequestPath, CandidateManifestPath: candidateResult.ManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		OutputStoreRoot:                 filepath.Join(fixture.root, "automatic-review-drafts"),
		Reviewer:                        automaticReviewPrincipal, ReviewedAt: intent.ReviewedAt, ExpiresAt: intent.ExpiresAt,
		AutomaticReviewPolicyPath:           policyResult.PolicyPath,
		AutomaticReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	policyBytes, err := os.ReadFile(policyResult.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	return &automaticReviewFixture{
		fixture: fixture, request: request, requestBytes: requestBytes,
		candidate: candidateResult.Manifest, candidateBytes: candidateBytes,
		policy: policyResult.Policy, policyBytes: policyBytes, policyPath: policyResult.PolicyPath,
		policySignaturePath: policySignaturePath, policyTrustPath: policyTrust,
		policyReviewerKey: policyReviewerKey,
		signerTrustPath:   signerTrust, signerKeyPath: signerKey, drafts: drafts,
		signerConfig: AutomaticReviewSignerConfig{
			RequestPath: fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(requestBytes),
			CandidateManifestPath:           candidateResult.ManifestPath,
			CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
			ReviewOverlayPath:               drafts.OverlayPath, ReviewOverlayDocumentSHA256: drafts.OverlayDocumentSHA256,
			ReviewReceiptPath: drafts.ReceiptPath, ReviewReceiptDocumentSHA256: drafts.ReceiptDocumentSHA256,
			ReviewPolicyPath: policyResult.PolicyPath, ReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
			ReviewPolicySignaturePath: policySignaturePath, ReviewPolicyAllowedSignersPath: policyTrust,
			SignerAllowedSignersPath: signerTrust, SignerPrivateKeyPath: signerKey,
			OutputStoreRoot: filepath.Join(fixture.root, "automatic-review-signer-store"),
		},
	}
}

func appendAllowedSigner(t *testing.T, path, principal, publicKeyPath string) {
	t.Helper()
	existing, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := os.ReadFile(publicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(publicKey))
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		t.Fatal("generated public key is invalid")
	}
	line := fmt.Sprintf("%s ssh-ed25519 %s\n", principal, fields[1])
	if err := os.WriteFile(path, append(existing, []byte(line)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func signerConfigForPolicy(t *testing.T, setup *automaticReviewFixture, core AutomaticReviewPolicyCore,
	signerKeyPath, label string) AutomaticReviewSignerConfig {
	t.Helper()
	coreBytes, err := marshalDocument(core)
	if err != nil {
		t.Fatal(err)
	}
	corePath := filepath.Join(setup.fixture.root, label+"-policy-core.json")
	if err := os.WriteFile(corePath, coreBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	policyResult, err := MaterializeAutomaticReviewPolicy(MaterializeAutomaticReviewPolicyConfig{
		PolicyCorePath: corePath, OutputStoreRoot: filepath.Join(setup.fixture.root, label+"-policy-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	policySignature := signTestNamespace(t, setup.policyReviewerKey, policyResult.PolicyPath,
		automaticReviewPolicySignatureNamespace)
	drafts, err := PrepareReview(PrepareReviewConfig{
		RequestPath: setup.fixture.config.RequestPath, CandidateManifestPath: setup.signerConfig.CandidateManifestPath,
		CandidateManifestDocumentSHA256: setup.signerConfig.CandidateManifestDocumentSHA256,
		OutputStoreRoot:                 filepath.Join(setup.fixture.root, label+"-drafts"),
		Reviewer:                        automaticReviewPrincipal, ReviewedAt: "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
		AutomaticReviewPolicyPath: policyResult.PolicyPath, AutomaticReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	config := setup.signerConfig
	config.ReviewOverlayPath = drafts.OverlayPath
	config.ReviewOverlayDocumentSHA256 = drafts.OverlayDocumentSHA256
	config.ReviewReceiptPath = drafts.ReceiptPath
	config.ReviewReceiptDocumentSHA256 = drafts.ReceiptDocumentSHA256
	config.ReviewPolicyPath = policyResult.PolicyPath
	config.ReviewPolicyDocumentSHA256 = policyResult.PolicyDocumentSHA256
	config.ReviewPolicySignaturePath = policySignature
	config.SignerPrivateKeyPath = signerKeyPath
	return config
}

func signTestNamespace(t *testing.T, keyPath, documentPath, namespace string) string {
	t.Helper()
	signaturePath := documentPath + ".sig"
	_ = os.Remove(signaturePath)
	command := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", keyPath,
		"-n", namespace, documentPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sign test document: %v: %s", err, output)
	}
	return signaturePath
}

// TestAutomaticReviewPolicySignsExactReceiptAndCompiles checks that the signature covers the exact
// receipt and that compilation retains replayable policy ancestry while preserving the unsigned
// candidate.
func TestAutomaticReviewPolicySignsExactReceiptAndCompiles(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	result, err := automaticSignReviewAt(setup.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if result.State != "accepted" || result.ReceiptID != setup.drafts.Receipt.ReceiptID ||
		result.Decision.State != "accepted" || result.SignaturePath == "" {
		t.Fatalf("automatic review acceptance is incomplete: %#v", result)
	}
	signature, err := os.ReadFile(result.SignaturePath)
	if err != nil {
		t.Fatal(err)
	}
	signerTrust, _ := os.ReadFile(setup.signerTrustPath)
	receiptBytes, _ := os.ReadFile(setup.drafts.ReceiptPath)
	if err := verifyReviewSSHSIG(receiptBytes, signature, signerTrust, automaticReviewPrincipal); err != nil {
		t.Fatalf("independent receipt verification failed: %v", err)
	}
	if err := verifyReviewSSHSIG([]byte("arbitrary payload\n"), signature, signerTrust, automaticReviewPrincipal); err == nil {
		t.Fatal("automatic signature became a generic signing surface")
	}

	setup.fixture.config.ReviewOverlayPath = setup.drafts.OverlayPath
	setup.fixture.config.ReviewReceiptPath = setup.drafts.ReceiptPath
	setup.fixture.config.ReviewSignaturePath = result.SignaturePath
	setup.fixture.config.AllowedSignersPath = setup.signerTrustPath
	setup.fixture.config.ReviewPolicyPath = setup.policyPath
	setup.fixture.config.ReviewPolicySignaturePath = setup.policySignaturePath
	setup.fixture.config.ReviewPolicyAllowedSignersPath = setup.policyTrustPath
	setup.fixture.config.AutomaticReviewLedgerStoreRoot = setup.signerConfig.OutputStoreRoot
	setup.fixture.config.AutomaticReviewDecisionPath = result.DecisionPath
	setup.fixture.config.AutomaticReviewDecisionSHA256 = result.DecisionDocumentSHA256
	compiled, err := Compile(setup.fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	admission := compiled.Manifest.ReviewAdmission
	if admission == nil || admission.AdmissionMethod != automaticReviewAdmissionMethod ||
		admission.ReviewPolicyID != setup.policy.PolicyID ||
		admission.ReviewPolicyDocumentSHA256 != digestBytes(setup.policyBytes) {
		t.Fatalf("compiled manifest lost automatic policy ancestry: %#v", admission)
	}
	if _, err := validateReviewedManifestReference(setup.fixture.config.OutputStoreRoot,
		setup.signerTrustPath, setup.policyTrustPath, compiled.Manifest); err != nil {
		t.Fatalf("retained automatic review ancestry did not replay: %v", err)
	}
	currentCandidate, err := os.ReadFile(filepath.Join(setup.fixture.config.OutputStoreRoot,
		filepath.FromSlash("task-evidence-manifests/sha256/"+strings.TrimPrefix(setup.candidate.ManifestHash, "sha256:")[:2]+"/"+
			strings.TrimPrefix(setup.candidate.ManifestHash, "sha256:")+".json")))
	if err != nil || !bytes.Equal(currentCandidate, setup.candidateBytes) {
		t.Fatal("automatic admission changed the immutable unsigned candidate")
	}
}

// TestAutomaticReviewRequiresPolicyAndRejectsTamper checks that automatic review requires an exact
// policy and rejects changed receipt bytes, invalid policy signatures or fields, and unsafe signer
// key files.
func TestAutomaticReviewRequiresPolicyAndRejectsTamper(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	manualConfig := PrepareReviewConfig{
		RequestPath:                     setup.fixture.config.RequestPath,
		CandidateManifestPath:           setup.signerConfig.CandidateManifestPath,
		CandidateManifestDocumentSHA256: setup.signerConfig.CandidateManifestDocumentSHA256,
		OutputStoreRoot:                 filepath.Join(setup.fixture.root, "missing-policy-drafts"),
		Reviewer:                        automaticReviewPrincipal, ReviewedAt: "2026-07-16T13:00:00Z",
		ExpiresAt: "2026-07-16T13:30:00Z",
	}
	if _, err := PrepareReview(manualConfig); err == nil || !strings.Contains(err.Error(), "requires an exact policy") {
		t.Fatalf("dedicated automatic principal bypassed policy preparation: %v", err)
	}

	t.Run("receipt bytes", func(t *testing.T) {
		current := newAutomaticReviewFixture(t)
		if err := os.Chmod(current.drafts.ReceiptPath, 0o644); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(current.drafts.ReceiptPath)
		data[len(data)-2] ^= 1
		if err := os.WriteFile(current.drafts.ReceiptPath, data, 0o444); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(current.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "receipt_invalid" {
			t.Fatalf("tampered receipt was not audit-rejected: %v", err)
		}
		if matches, _ := filepath.Glob(filepath.Join(current.signerConfig.OutputStoreRoot,
			"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
			t.Fatal("tampered receipt produced a signature")
		}
	})

	t.Run("forged policy signature", func(t *testing.T) {
		current := newAutomaticReviewFixture(t)
		data, _ := os.ReadFile(current.policySignaturePath)
		data[bytes.IndexByte(data, '\n')+1] ^= 1
		if err := os.WriteFile(current.policySignaturePath, data, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(current.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "review_policy_signature_invalid" {
			t.Fatalf("forged policy signature was not rejected: %v", err)
		}
	})

	t.Run("unsafe private key mode", func(t *testing.T) {
		current := newAutomaticReviewFixture(t)
		if err := os.Chmod(current.signerKeyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(current.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "signer_key_invalid" {
			t.Fatalf("unsafe private key was not rejected: %v", err)
		}
	})

	t.Run("symlink private key", func(t *testing.T) {
		current := newAutomaticReviewFixture(t)
		link := filepath.Join(current.fixture.root, "automatic-signer-symlink")
		if err := os.Symlink(current.signerKeyPath, link); err != nil {
			t.Fatal(err)
		}
		current.signerConfig.SignerPrivateKeyPath = link
		_, err := automaticSignReviewAt(current.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "signer_key_invalid" {
			t.Fatalf("symlink private key was not audit-rejected: %v", err)
		}
	})

	t.Run("unknown policy field", func(t *testing.T) {
		current := newAutomaticReviewFixture(t)
		var document map[string]any
		if err := json.Unmarshal(current.policyBytes, &document); err != nil {
			t.Fatal(err)
		}
		document["unexpected_authority"] = true
		altered, err := marshalDocument(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(current.policyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(current.policyPath, altered, 0o444); err != nil {
			t.Fatal(err)
		}
		current.signerConfig.ReviewPolicyDocumentSHA256 = digestBytes(altered)
		_, err = automaticSignReviewAt(current.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "review_policy_invalid" {
			t.Fatalf("policy with unknown authority field was not audit-rejected: %v", err)
		}
	})
	_ = setup
}

// TestAutomaticReviewTemporalAndTOCTOUFailureClosure checks that signing rejects invalid timing,
// changed inputs, and unsafe ledger state. It also checks that a retry recovers an accepted
// signature after publication fails.
func TestAutomaticReviewTemporalAndTOCTOUFailureClosure(t *testing.T) {
	t.Run("not yet effective", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		_, err := automaticSignReviewAt(setup.signerConfig, time.Date(2026, 7, 16, 12, 20, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "policy_not_effective" {
			t.Fatalf("future policy was not rejected: %v", err)
		}
	})
	t.Run("expired receipt", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		_, err := automaticSignReviewAt(setup.signerConfig, time.Date(2026, 7, 16, 13, 30, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "receipt_expired" {
			t.Fatalf("expired receipt was not rejected: %v", err)
		}
	})
	t.Run("receipt swap before signing", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		setup.signerConfig.beforeSign = func() {
			_ = os.Chmod(setup.drafts.ReceiptPath, 0o644)
			_ = os.WriteFile(setup.drafts.ReceiptPath, append([]byte{}, setup.policyBytes...), 0o444)
		}
		_, err := automaticSignReviewAt(setup.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "input_changed" {
			t.Fatalf("TOCTOU receipt swap was not rejected: %v", err)
		}
		if matches, _ := filepath.Glob(filepath.Join(setup.signerConfig.OutputStoreRoot,
			"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
			t.Fatal("TOCTOU receipt swap published a signature")
		}
	})
	t.Run("receipt expires while signing", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		times := []time.Time{
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC),
			time.Date(2026, 7, 16, 13, 5, 1, 0, time.UTC),
			time.Date(2026, 7, 16, 13, 30, 0, 0, time.UTC),
		}
		index := 0
		setup.signerConfig.clock = func() time.Time {
			current := times[index]
			if index < len(times)-1 {
				index++
			}
			return current
		}
		_, err := automaticSignReview(setup.signerConfig)
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "receipt_expired" {
			t.Fatalf("receipt expiry during signing was not rejected: %v", err)
		}
		if matches, _ := filepath.Glob(filepath.Join(setup.signerConfig.OutputStoreRoot,
			"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
			t.Fatal("receipt that expired during signing published a signature")
		}
	})
	t.Run("tampered ledger head cannot orphan a signature", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		setup.signerConfig.afterSign = func() {
			head := filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerHead)
			_ = os.Chmod(head, 0o644)
			_ = os.WriteFile(head, []byte("{}\n"), 0o444)
		}
		if _, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)); err == nil {
			t.Fatal("tampered ledger head did not stop automatic signing")
		}
		if matches, _ := filepath.Glob(filepath.Join(setup.signerConfig.OutputStoreRoot,
			"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
			t.Fatal("audit-head failure left an exposed automatic signature")
		}
	})

	t.Run("output root replacement cannot redirect authority artifacts", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		original := setup.signerConfig.OutputStoreRoot
		moved := original + "-moved"
		setup.signerConfig.afterSign = func() {
			_ = os.Rename(original, moved)
			_ = os.Mkdir(original, 0o700)
		}
		if _, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)); err == nil {
			t.Fatal("replaced output root did not stop automatic signing")
		}
		for _, root := range []string{original, moved} {
			if matches, _ := filepath.Glob(filepath.Join(root,
				"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
				t.Fatalf("root substitution published an automatic signature under %s", root)
			}
		}
	})

	t.Run("unsafe existing lock mode", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		if err := os.MkdirAll(setup.signerConfig.OutputStoreRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		lock := filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerLock)
		if err := os.WriteFile(lock, []byte("unsafe\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)); err == nil ||
			!strings.Contains(err.Error(), "ledger lock is unsafe") {
			t.Fatalf("unsafe existing ledger lock was accepted: %v", err)
		}
	})

	t.Run("accepted audit recovers transient signature publication failure", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		obstruction := filepath.Join(setup.signerConfig.OutputStoreRoot,
			"task-evidence-automatic-review-signatures")
		setup.signerConfig.beforePublish = func() {
			_ = os.WriteFile(obstruction, []byte("temporary obstruction\n"), 0o444)
		}
		if _, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)); err == nil ||
			!strings.Contains(err.Error(), "signature publication failed after accepted audit") {
			t.Fatalf("transient publication failure was not surfaced after the accepted audit: %v", err)
		}
		if err := os.Remove(obstruction); err != nil {
			t.Fatal(err)
		}
		recovered, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 31, 0, 0, time.UTC))
		if err != nil || recovered.State != "accepted" || recovered.SignaturePath == "" ||
			recovered.Decision.State != "accepted" {
			t.Fatalf("accepted automatic signature was not recovered exactly: %#v %v", recovered, err)
		}
		head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
		if err != nil || head.Sequence != 2 || head.DecisionID != recovered.Decision.DecisionID {
			t.Fatalf("signature recovery rewrote accepted audit history: %#v %v", head, err)
		}
	})
}

// TestAutomaticReviewConcurrentClaimAndReplay checks that concurrent calls retain one claim,
// publish one signature, and audit all other calls as replays.
func TestAutomaticReviewConcurrentClaimAndReplay(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	const workers = 8
	results := make(chan error, workers)
	var wait sync.WaitGroup
	for range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := automaticSignReviewAt(setup.signerConfig, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	accepted := 0
	replayed := 0
	for err := range results {
		if err == nil {
			accepted++
			continue
		}
		var rejected *AutomaticReviewRejectedError
		if errors.As(err, &rejected) && rejected.ReasonCode == "receipt_replay" {
			replayed++
			continue
		}
		t.Fatalf("unexpected concurrent result: %v", err)
	}
	if accepted != 1 || replayed != workers-1 {
		t.Fatalf("concurrent claim outcome is wrong: accepted=%d replayed=%d", accepted, replayed)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil {
		t.Fatal(err)
	}
	if head == nil || head.Sequence != workers+1 {
		t.Fatalf("automatic review hash chain did not retain every decision: %#v", head)
	}
	claim, err := readAutomaticReviewClaim(setup.signerConfig.OutputStoreRoot, setup.drafts.ReceiptDocumentSHA256)
	if err != nil || claim == nil || claim.State != "intent" {
		t.Fatalf("automatic review receipt claim is missing: %#v %v", claim, err)
	}
	if matches, _ := filepath.Glob(filepath.Join(setup.signerConfig.OutputStoreRoot,
		"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 1 {
		t.Fatalf("concurrent review published %d signatures", len(matches))
	}
}

// TestAutomaticReviewResumesExactOpenIntentAfterCrash checks that signing resumes a pending ledger
// intent with an existing receipt claim and closes it exactly once.
func TestAutomaticReviewResumesExactOpenIntentAfterCrash(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	if err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
		func(store *automaticReviewLedgerStore) error {
			inputs, err := loadAutomaticReviewInputs(setup.signerConfig)
			if err != nil {
				return err
			}
			_, _, intentPath, err := appendAutomaticReviewDecision(store, nil,
				newAutomaticReviewDecisionCore(nil, inputs, now, "intent", "validated_for_signing", "", ""))
			if err != nil {
				return err
			}
			return claimAutomaticReviewReceipt(store, inputs.digests.ReceiptDocumentSHA256, intentPath)
		}); err != nil {
		t.Fatal(err)
	}
	result, err := automaticSignReviewAt(setup.signerConfig, now.Add(time.Minute))
	if err != nil || result.State != "accepted" {
		t.Fatalf("exact open automatic intent was not resumed: %#v %v", result, err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.Sequence != 2 || head.DecisionID != result.Decision.DecisionID {
		t.Fatalf("resumed automatic intent did not close exactly once: %#v %v", head, err)
	}
}

// TestAutomaticReviewCrashImmediatelyAfterIntentRecoversExactClaim checks that recovery
// reconstructs the original receipt claim after a crash between appending the intent and writing
// the claim.
func TestAutomaticReviewCrashImmediatelyAfterIntentRecoversExactClaim(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	crash := errors.New("simulated crash immediately after intent append")
	setup.signerConfig.afterIntent = func() error { return crash }

	if _, err := automaticSignReviewAt(setup.signerConfig, now); !errors.Is(err, crash) {
		t.Fatalf("post-intent crash was not surfaced exactly: %v", err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head == nil || head.Sequence != 1 {
		t.Fatalf("post-intent crash did not leave one verified open intent: %#v %v", head, err)
	}
	intent, err := readAutomaticReviewDecisionFromTestLedger(setup.signerConfig.OutputStoreRoot,
		head.DecisionDocumentSHA256)
	if err != nil || intent.State != "intent" {
		t.Fatalf("post-intent crash head is not the durable intent: %#v %v", intent, err)
	}
	claim, err := readAutomaticReviewClaim(setup.signerConfig.OutputStoreRoot,
		setup.drafts.ReceiptDocumentSHA256)
	if err != nil || claim != nil {
		t.Fatalf("post-intent crash unexpectedly created a claim: %#v %v", claim, err)
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != 1 {
		t.Fatalf("post-intent crash retained %d decision objects, want 1", count)
	}

	setup.signerConfig.afterIntent = nil
	result, err := automaticSignReviewAt(setup.signerConfig, now.Add(time.Minute))
	if err != nil || result.State != "accepted" {
		t.Fatalf("open intent was not resumed after claim reconstruction: %#v %v", result, err)
	}
	head, err = readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head == nil || head.Sequence != 2 || head.DecisionID != result.Decision.DecisionID {
		t.Fatalf("resumed intent did not close exactly once: %#v %v", head, err)
	}
	claim, err = readAutomaticReviewClaim(setup.signerConfig.OutputStoreRoot,
		setup.drafts.ReceiptDocumentSHA256)
	if err != nil || claim == nil || claim.DecisionID != intent.DecisionID ||
		claim.DecisionPayloadSHA256 != intent.DecisionPayloadSHA256 {
		t.Fatalf("reconstructed claim is not the exact original intent: %#v %v", claim, err)
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != 2 {
		t.Fatalf("resume duplicated an intent or terminal: %d decision objects", count)
	}
}

// TestAutomaticReviewOpenIntentBlocksUnrelatedWorkAndRecovers checks that unrelated or malformed
// work leaves the open intent intact and that the matching retry closes it exactly once.
func TestAutomaticReviewOpenIntentBlocksUnrelatedWorkAndRecovers(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	if err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
		func(store *automaticReviewLedgerStore) error {
			inputs, err := loadAutomaticReviewInputs(setup.signerConfig)
			if err != nil {
				return err
			}
			intent, _, intentPath, err := appendAutomaticReviewDecision(store, nil,
				newAutomaticReviewDecisionCore(nil, inputs, now, "intent", "validated_for_signing", "", ""))
			if err != nil {
				return err
			}
			if err := claimAutomaticReviewReceipt(store, inputs.digests.ReceiptDocumentSHA256, intentPath); err != nil {
				return err
			}
			head, err := readAndVerifyAutomaticReviewLedgerBound(store)
			if err != nil {
				return err
			}
			other := inputs
			other.digests.ReceiptDocumentSHA256 = "sha256:" + strings.Repeat("7", 64)
			if _, _, _, err := appendAutomaticReviewDecision(store, head,
				newAutomaticReviewDecisionCore(head, other, now.Add(time.Minute),
					"intent", "validated_for_signing", "", "")); err == nil ||
				!strings.Contains(err.Error(), "open intent must be closed") {
				return fmt.Errorf("unrelated intent bypassed %s: %v", intent.DecisionID, err)
			}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	headBefore := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerHead))
	malformed := setup.signerConfig
	malformed.ReviewReceiptPath += "-missing"
	if _, err := automaticSignReviewAt(malformed, now.Add(time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "open intent must be closed") {
		t.Fatalf("malformed invocation bypassed the open intent: %v", err)
	}
	if headAfter := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot,
		automaticReviewLedgerHead)); !bytes.Equal(headAfter, headBefore) {
		t.Fatal("unrelated work changed the open-intent ledger head")
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != 1 {
		t.Fatalf("unrelated work wrote %d decisions while one intent was open", count)
	}
	result, err := automaticSignReviewAt(setup.signerConfig, now.Add(2*time.Minute))
	if err != nil || result.State != "accepted" || result.Decision.RelatedIntentID == "" {
		t.Fatalf("exact work could not recover after unrelated work was blocked: %#v %v", result, err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.Sequence != 2 || head.DecisionID != result.Decision.DecisionID {
		t.Fatalf("recovered work did not close its original intent exactly once: %#v %v", head, err)
	}
}

// TestAutomaticReviewLedgerCapacityFailsBeforeWrites checks that a two-record reservation and a
// terminal append fail at their capacity limits without writing a head or decision object.
func TestAutomaticReviewLedgerCapacityFailsBeforeWrites(t *testing.T) {
	requireMappedRoot(t)
	root := filepath.Join(t.TempDir(), "automatic-review-capacity")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	reservationHead := &AutomaticReviewLedgerHead{AutomaticReviewLedgerHeadCore: AutomaticReviewLedgerHeadCore{
		Sequence: uint64(maxAutomaticReviewLedgerDepth - 1),
	}}
	err := requireAutomaticReviewLedgerCapacity(reservationHead, 2)
	var capacity *AutomaticReviewLedgerCapacityError
	if !errors.As(err, &capacity) || capacity.Sequence != uint64(maxAutomaticReviewLedgerDepth-1) ||
		capacity.Limit != uint64(maxAutomaticReviewLedgerDepth) || capacity.Remaining != 1 ||
		capacity.Required != 2 {
		t.Fatalf("new-intent reservation did not return exact capacity state: %#v %v", capacity, err)
	}
	wantMessage := fmt.Sprintf(
		"automatic review ledger capacity is insufficient: sequence=%d limit=%d remaining=1 required=2",
		maxAutomaticReviewLedgerDepth-1, maxAutomaticReviewLedgerDepth)
	if err.Error() != wantMessage {
		t.Fatalf("capacity error is not deterministic: got %q want %q", err, wantMessage)
	}
	if _, statErr := os.Lstat(filepath.Join(root, automaticReviewLedgerHead)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("capacity reservation changed the empty ledger head: %v", statErr)
	}

	err = withAutomaticReviewLedgerLock(root, func(store *automaticReviewLedgerStore) error {
		atCapacity := &AutomaticReviewLedgerHead{AutomaticReviewLedgerHeadCore: AutomaticReviewLedgerHeadCore{
			Sequence: uint64(maxAutomaticReviewLedgerDepth),
		}}
		_, _, _, appendErr := appendAutomaticReviewDecision(store, atCapacity, AutomaticReviewDecisionCore{})
		if !errors.As(appendErr, &capacity) || capacity.Sequence != uint64(maxAutomaticReviewLedgerDepth) ||
			capacity.Remaining != 0 || capacity.Required != 1 {
			return fmt.Errorf("terminal append did not fail at capacity: %#v %w", capacity, appendErr)
		}
		if _, statErr := store.root.Lstat(automaticReviewLedgerHead); !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("capacity failure wrote a ledger head: %w", statErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count := automaticReviewDecisionObjectCount(t, root); count != 0 {
		t.Fatalf("capacity failure wrote %d decision objects", count)
	}
}

// TestAutomaticReviewAppendRejectsClockRegressionBeforeWrites checks that a backdated append leaves
// the verified ledger head and decision object count intact.
func TestAutomaticReviewAppendRejectsClockRegressionBeforeWrites(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	result, err := automaticSignReviewAt(setup.signerConfig, now)
	if err != nil {
		t.Fatal(err)
	}
	headBefore := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerHead))
	objectsBefore := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot)

	err = withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
		func(store *automaticReviewLedgerStore) error {
			head, readErr := readAndVerifyAutomaticReviewLedgerBound(store)
			if readErr != nil {
				return readErr
			}
			inputs, loadErr := loadAutomaticReviewInputs(setup.signerConfig)
			if loadErr != nil {
				return loadErr
			}
			_, _, _, appendErr := appendAutomaticReviewDecision(store, head,
				newAutomaticReviewDecisionCore(head, inputs, now.Add(-time.Minute),
					"rejected", "clock_regression_test", "", ""))
			if appendErr == nil || !strings.Contains(appendErr.Error(), "time precedes") {
				return fmt.Errorf("clock-regressed append was not rejected: %v", appendErr)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if headAfter := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot,
		automaticReviewLedgerHead)); !bytes.Equal(headAfter, headBefore) {
		t.Fatal("clock-regressed append changed the ledger head")
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != objectsBefore {
		t.Fatalf("clock-regressed append changed decision objects: before=%d after=%d", objectsBefore, count)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.DecisionID != result.Decision.DecisionID {
		t.Fatalf("clock-regression rejection damaged the verified ledger: %#v %v", head, err)
	}
}

// TestAutomaticReviewClockStepDuringSigningFailsClosedAndResumes checks that a backward clock step
// leaves one open intent and no signature, then verifies that signing resumes when the clock
// recovers.
func TestAutomaticReviewClockStepDuringSigningFailsClosedAndResumes(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	base := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	steppedBack := false
	setup.signerConfig.clock = func() time.Time {
		if steppedBack {
			return base.Add(-time.Minute)
		}
		return base
	}
	setup.signerConfig.beforeSign = func() { steppedBack = true }

	if _, err := automaticSignReview(setup.signerConfig); err == nil ||
		!strings.Contains(err.Error(), "time precedes") {
		t.Fatalf("clock step during signing was not rejected at append: %v", err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head == nil || head.Sequence != 1 {
		t.Fatalf("clock-step failure did not retain one verified intent: %#v %v", head, err)
	}
	intent, err := readAutomaticReviewDecisionFromTestLedger(setup.signerConfig.OutputStoreRoot,
		head.DecisionDocumentSHA256)
	if err != nil || intent.State != "intent" {
		t.Fatalf("clock-step failure replaced its open intent: %#v %v", intent, err)
	}
	if matches, _ := filepath.Glob(filepath.Join(setup.signerConfig.OutputStoreRoot,
		"task-evidence-automatic-review-signatures", "sha256", "*", "*.sshsig")); len(matches) != 0 {
		t.Fatal("clock-step failure published a signature")
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != 1 {
		t.Fatalf("clock-step failure wrote %d decisions, want only the intent", count)
	}

	setup.signerConfig.beforeSign = nil
	setup.signerConfig.clock = func() time.Time { return base.Add(time.Minute) }
	result, err := automaticSignReview(setup.signerConfig)
	if err != nil || result.State != "accepted" {
		t.Fatalf("clock-step intent could not resume after clock recovery: %#v %v", result, err)
	}
	head, err = readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.Sequence != 2 || result.Decision.RelatedIntentID != intent.DecisionID {
		t.Fatalf("clock-step recovery did not close the exact intent: %#v %#v %v", head, result.Decision, err)
	}
}

// TestAutomaticReviewVerifierRejectsChronologyAndConflictingTerminals checks that ledger
// verification rejects backward timestamps, multiple terminal records for one intent, and
// historical unresolved intents.
func TestAutomaticReviewVerifierRejectsChronologyAndConflictingTerminals(t *testing.T) {
	requireMappedRoot(t)
	t.Run("chronology regression", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
			func(store *automaticReviewLedgerStore) error {
				inputs, loadErr := loadAutomaticReviewInputs(setup.signerConfig)
				if loadErr != nil {
					return loadErr
				}
				first, firstHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(nil, inputs,
						time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC),
						"rejected", "chronology_test", "", ""))
				firstHead := automaticReviewTestHead(first, firstHash)
				second, secondHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(firstHead, inputs,
						time.Date(2026, 7, 16, 13, 4, 0, 0, time.UTC),
						"rejected", "chronology_test", "", ""))
				writeAutomaticReviewTestHead(t, store, automaticReviewTestHead(second, secondHash))
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot); err == nil ||
			!strings.Contains(err.Error(), "chronology regresses") {
			t.Fatalf("full verifier accepted a time-regressed chain: %v", err)
		}
	})

	t.Run("multiple terminal decisions", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
			func(store *automaticReviewLedgerStore) error {
				inputs, loadErr := loadAutomaticReviewInputs(setup.signerConfig)
				if loadErr != nil {
					return loadErr
				}
				intent, intentHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(nil, inputs,
						time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC),
						"intent", "validated_for_signing", "", ""))
				intentHead := automaticReviewTestHead(intent, intentHash)
				firstTerminal, firstTerminalHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(intentHead, inputs,
						time.Date(2026, 7, 16, 13, 6, 0, 0, time.UTC),
						"rejected", "terminal_test", "", intent.DecisionID))
				firstTerminalHead := automaticReviewTestHead(firstTerminal, firstTerminalHash)
				secondTerminal, secondTerminalHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(firstTerminalHead, inputs,
						time.Date(2026, 7, 16, 13, 7, 0, 0, time.UTC),
						"rejected", "terminal_test", "", intent.DecisionID))
				writeAutomaticReviewTestHead(t, store,
					automaticReviewTestHead(secondTerminal, secondTerminalHash))
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot); err == nil ||
			!strings.Contains(err.Error(), "does not immediately follow its intent") {
			t.Fatalf("full verifier accepted multiple terminals for one intent: %v", err)
		}
	})

	t.Run("historical unresolved intent", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
			func(store *automaticReviewLedgerStore) error {
				inputs, loadErr := loadAutomaticReviewInputs(setup.signerConfig)
				if loadErr != nil {
					return loadErr
				}
				intent, intentHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(nil, inputs,
						time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC),
						"intent", "validated_for_signing", "", ""))
				intentHead := automaticReviewTestHead(intent, intentHash)
				unrelated, unrelatedHash := writeAutomaticReviewTestDecision(t, store,
					newAutomaticReviewDecisionCore(intentHead, inputs,
						time.Date(2026, 7, 16, 13, 6, 0, 0, time.UTC),
						"rejected", "unrelated_failure", "", ""))
				writeAutomaticReviewTestHead(t, store, automaticReviewTestHead(unrelated, unrelatedHash))
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot); err == nil ||
			!strings.Contains(err.Error(), "historical unresolved intent") {
			t.Fatalf("full verifier accepted a bypassed unresolved intent: %v", err)
		}
	})
}

// TestAutomaticReviewRejectsOrphanReceiptClaimWithoutCorruptingLedger checks that a claim backed by
// an intent outside the ledger yields an audited rejection and a verifiable ledger head.
func TestAutomaticReviewRejectsOrphanReceiptClaimWithoutCorruptingLedger(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	if err := withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
		func(store *automaticReviewLedgerStore) error {
			inputs, err := loadAutomaticReviewInputs(setup.signerConfig)
			if err != nil {
				return err
			}
			intent, err := sealAutomaticReviewDecision(
				newAutomaticReviewDecisionCore(nil, inputs, now, "intent", "validated_for_signing", "", ""))
			if err != nil {
				return err
			}
			data, err := marshalDocument(intent)
			if err != nil {
				return err
			}
			path, err := store.writeImmutable("task-evidence-automatic-review-decisions", digestBytes(data),
				data, maxAutomaticReviewDecisionBytes, ".json")
			if err != nil {
				return err
			}
			return claimAutomaticReviewReceipt(store, inputs.digests.ReceiptDocumentSHA256, path)
		}); err != nil {
		t.Fatal(err)
	}
	_, err := automaticSignReviewAt(setup.signerConfig, now)
	var rejected *AutomaticReviewRejectedError
	if !errors.As(err, &rejected) || rejected.ReasonCode != "claim_invalid" {
		t.Fatalf("orphan automatic receipt claim was not audit-rejected: %v", err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.Sequence != 1 {
		t.Fatalf("orphan claim corrupted the verified ledger: %#v %v", head, err)
	}
}

// TestAutomaticReviewAcceptedDecisionMustCloseCurrentExactIntent checks that an acceptance linked
// to a terminal head is rejected and leaves the verified head intact.
func TestAutomaticReviewAcceptedDecisionMustCloseCurrentExactIntent(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	result, err := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	store, err := openAutomaticReviewLedgerStore(setup.signerConfig.OutputStoreRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.root.Close() }()
	head, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil || head == nil {
		t.Fatalf("accepted automatic ledger is unavailable: %#v %v", head, err)
	}
	accepted, err := readAutomaticReviewDecision(store, head.DecisionDocumentSHA256)
	if err != nil {
		t.Fatal(err)
	}
	forged := accepted.AutomaticReviewDecisionCore
	forged.Sequence = head.Sequence + 1
	forged.PreviousDecisionID = head.DecisionID
	forged.PreviousDocumentSHA256 = head.DecisionDocumentSHA256
	forged.RelatedIntentID = head.DecisionID
	forged.DecidedAt = "2026-07-16T13:06:00Z"
	if _, _, _, err := appendAutomaticReviewDecision(store, head, forged); err == nil ||
		!strings.Contains(err.Error(), "immediately close its exact intent") {
		t.Fatalf("accepted decision linked to a terminal head was appended: %v", err)
	}
	unchanged, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil || unchanged.DecisionID != result.Decision.DecisionID || unchanged.Sequence != head.Sequence {
		t.Fatalf("rejected forged acceptance changed the ledger head: %#v %v", unchanged, err)
	}
}

// TestAutomaticReviewRejectedTerminalCannotReuseOldClosedIntent checks that a rejection cannot
// close an already completed intent or alter the head or decision object count.
func TestAutomaticReviewRejectedTerminalCannotReuseOldClosedIntent(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	now := time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)
	result, err := automaticSignReviewAt(setup.signerConfig, now)
	if err != nil {
		t.Fatal(err)
	}
	headBefore := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerHead))
	objectsBefore := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot)

	err = withAutomaticReviewLedgerLock(setup.signerConfig.OutputStoreRoot,
		func(store *automaticReviewLedgerStore) error {
			head, readErr := readAndVerifyAutomaticReviewLedgerBound(store)
			if readErr != nil {
				return readErr
			}
			inputs, loadErr := loadAutomaticReviewInputs(setup.signerConfig)
			if loadErr != nil {
				return loadErr
			}
			_, _, _, appendErr := appendAutomaticReviewDecision(store, head,
				newAutomaticReviewDecisionCore(head, inputs, now.Add(time.Minute),
					"rejected", "stale_intent_terminal_test", "", result.Decision.RelatedIntentID))
			if appendErr == nil {
				return errors.New("rejected terminal reused an already closed intent")
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if headAfter := mustReadFile(t, filepath.Join(setup.signerConfig.OutputStoreRoot,
		automaticReviewLedgerHead)); !bytes.Equal(headAfter, headBefore) {
		t.Fatal("stale-intent terminal rejection changed the ledger head")
	}
	if count := automaticReviewDecisionObjectCount(t, setup.signerConfig.OutputStoreRoot); count != objectsBefore {
		t.Fatalf("stale-intent terminal rejection changed decision objects: before=%d after=%d",
			objectsBefore, count)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.DecisionID != result.Decision.DecisionID {
		t.Fatalf("stale-intent terminal rejection damaged the ledger: %#v %v", head, err)
	}
}

// TestAutomaticReviewRejectsCandidateScopePolicyAndKeyDrift checks rejection of unsafe trust paths,
// altered candidates, mismatched scope, removed signer keys, and expired or revoked policy. It also
// checks that the audit records the altered candidate digest.
func TestAutomaticReviewRejectsCandidateScopePolicyAndKeyDrift(t *testing.T) {
	t.Run("writable policy trust root", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		if err := os.Chmod(setup.policyTrustPath, 0o664); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "review_policy_trust_invalid" {
			t.Fatalf("writable policy trust root was not rejected: %v", err)
		}
	})
	t.Run("writable signer trust root", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		if err := os.Chmod(setup.signerTrustPath, 0o666); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "signer_trust_invalid" {
			t.Fatalf("writable signer trust root was not rejected: %v", err)
		}
	})
	t.Run("trust root below writable ancestor", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		unsafeParent := filepath.Join(setup.fixture.root, "writable-authority-parent")
		nested := filepath.Join(unsafeParent, "nested")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafeParent, 0o777); err != nil {
			t.Fatal(err)
		}
		unsafeTrust := filepath.Join(nested, "policy.allowed_signers")
		if err := os.WriteFile(unsafeTrust, mustReadFile(t, setup.policyTrustPath), 0o644); err != nil {
			t.Fatal(err)
		}
		setup.signerConfig.ReviewPolicyAllowedSignersPath = unsafeTrust
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "review_policy_trust_invalid" {
			t.Fatalf("trust root under writable ancestor was not rejected: %v", err)
		}
	})
	t.Run("altered candidate", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		if err := os.Chmod(setup.signerConfig.CandidateManifestPath, 0o644); err != nil {
			t.Fatal(err)
		}
		data := append([]byte(nil), setup.candidateBytes...)
		data[len(data)-2] ^= 1
		if err := os.WriteFile(setup.signerConfig.CandidateManifestPath, data, 0o444); err != nil {
			t.Fatal(err)
		}
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "candidate_invalid" {
			t.Fatalf("altered candidate was not audit-rejected: %v", err)
		}
		decisionBytes, readErr := os.ReadFile(rejected.DecisionPath)
		var decision AutomaticReviewDecision
		if readErr != nil || decodeStrictCanonical(decisionBytes, &decision) != nil ||
			decision.Inputs.CandidateDocumentSHA256 != digestBytes(data) ||
			decision.Inputs.CandidateDocumentSHA256 == setup.signerConfig.CandidateManifestDocumentSHA256 {
			t.Fatalf("rejection audit did not retain the observed altered candidate digest: %#v %v",
				decision.Inputs, readErr)
		}
	})

	t.Run("wrong scope", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		core := setup.policy.AutomaticReviewPolicyCore
		core.Workspace = "different-workspace"
		coreBytes, err := marshalDocument(core)
		if err != nil {
			t.Fatal(err)
		}
		corePath := filepath.Join(setup.fixture.root, "wrong-scope-policy-core.json")
		if err := os.WriteFile(corePath, coreBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		policyResult, err := MaterializeAutomaticReviewPolicy(MaterializeAutomaticReviewPolicyConfig{
			PolicyCorePath: corePath, OutputStoreRoot: filepath.Join(setup.fixture.root, "wrong-scope-policy-store"),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = PrepareReview(PrepareReviewConfig{
			RequestPath: setup.fixture.config.RequestPath, CandidateManifestPath: setup.signerConfig.CandidateManifestPath,
			CandidateManifestDocumentSHA256: setup.signerConfig.CandidateManifestDocumentSHA256,
			OutputStoreRoot:                 filepath.Join(setup.fixture.root, "wrong-scope-drafts"),
			Reviewer:                        automaticReviewPrincipal, ReviewedAt: "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
			AutomaticReviewPolicyPath: policyResult.PolicyPath, AutomaticReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
		})
		if err == nil || !strings.Contains(err.Error(), "exact task identity and scope") {
			t.Fatalf("wrong-scope policy prepared an automatic receipt: %v", err)
		}
	})

	t.Run("revoked signer key", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		replacement := generateReviewKey(t, setup.fixture.root, "revoked-key-replacement")
		writeAllowedSigners(t, setup.signerTrustPath, automaticReviewPrincipal, replacement+".pub")
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "signer_trust_invalid" {
			t.Fatalf("removed signer key was not audit-rejected: %v", err)
		}
	})

	t.Run("expired and revoked policy", func(t *testing.T) {
		requireMappedRoot(t)
		setup := newAutomaticReviewFixture(t)
		_, err := automaticSignReviewAt(setup.signerConfig,
			time.Date(2026, 7, 16, 14, 0, 0, 0, time.UTC))
		var rejected *AutomaticReviewRejectedError
		if !errors.As(err, &rejected) || rejected.ReasonCode != "policy_not_effective" {
			t.Fatalf("expired policy was not audit-rejected: %v", err)
		}

		setup = newAutomaticReviewFixture(t)
		core := setup.policy.AutomaticReviewPolicyCore
		core.RevokedAt = "2026-07-16T13:04:00Z"
		config := signerConfigForPolicy(t, setup, core, setup.signerKeyPath, "revoked")
		_, err = automaticSignReviewAt(config, time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
		if !errors.As(err, &rejected) || rejected.ReasonCode != "policy_revoked" {
			t.Fatalf("revoked policy was not audit-rejected: %v", err)
		}
	})
}

// TestAutomaticReviewKeyRotationHasNoEmptyTrustWindow checks that the retiring key can still sign
// during trust overlap and that a policy pinned to the replacement key can take over.
func TestAutomaticReviewKeyRotationHasNoEmptyTrustWindow(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	replacement := generateReviewKey(t, setup.fixture.root, "automatic-signer-replacement")
	appendAllowedSigner(t, setup.signerTrustPath, automaticReviewPrincipal, replacement+".pub")

	oldResult, err := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
	if err != nil || oldResult.State != "accepted" {
		t.Fatalf("retiring key stopped working during overlap: %#v %v", oldResult, err)
	}

	trust, err := os.ReadFile(setup.signerTrustPath)
	if err != nil {
		t.Fatal(err)
	}
	replacementDigest, err := publicDigestFromPrivateKey(mustReadFile(t, replacement))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exactPrincipalTrustPolicy(trust, automaticReviewPrincipal, replacementDigest); err != nil {
		t.Fatalf("replacement key is not selectable during overlap: %v", err)
	}
	core := setup.policy.AutomaticReviewPolicyCore
	core.SignerKeySHA256 = replacementDigest
	rotatedConfig := signerConfigForPolicy(t, setup, core, replacement, "rotated")
	rotatedResult, err := automaticSignReviewAt(rotatedConfig,
		time.Date(2026, 7, 16, 13, 6, 0, 0, time.UTC))
	if err != nil || rotatedResult.State != "accepted" {
		t.Fatalf("replacement key could not take over under overlapping trust: %#v %v", rotatedResult, err)
	}
}

// TestAutomaticReviewReplayAfterTrustOverlapKeepsLedgerValid checks that adding a trusted
// replacement key leaves an earlier receipt subject to replay rejection and keeps the ledger
// verifiable.
func TestAutomaticReviewReplayAfterTrustOverlapKeepsLedgerValid(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	if _, err := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	replacement := generateReviewKey(t, setup.fixture.root, "automatic-replay-overlap")
	appendAllowedSigner(t, setup.signerTrustPath, automaticReviewPrincipal, replacement+".pub")
	_, err := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 6, 0, 0, time.UTC))
	var rejected *AutomaticReviewRejectedError
	if !errors.As(err, &rejected) || rejected.ReasonCode != "receipt_replay" {
		t.Fatalf("trust-overlap replay was not audit-rejected: %v", err)
	}
	head, err := readAndVerifyAutomaticReviewLedger(setup.signerConfig.OutputStoreRoot)
	if err != nil || head.Sequence != 3 {
		t.Fatalf("trust-overlap replay corrupted the automatic ledger: %#v %v", head, err)
	}
}

func readAutomaticReviewDecisionFromTestLedger(rootPath, documentHash string) (AutomaticReviewDecision, error) {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return AutomaticReviewDecision{}, err
	}
	defer func() { _ = store.root.Close() }()
	return readAutomaticReviewDecision(store, documentHash)
}

func automaticReviewDecisionObjectCount(t *testing.T, rootPath string) int {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(rootPath,
		"task-evidence-automatic-review-decisions", "sha256", "*", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(matches)
}

func writeAutomaticReviewTestDecision(t *testing.T, store *automaticReviewLedgerStore,
	core AutomaticReviewDecisionCore) (AutomaticReviewDecision, string) {
	t.Helper()
	decision, err := sealAutomaticReviewDecision(core)
	if err != nil {
		t.Fatal(err)
	}
	data, err := marshalDocument(decision)
	if err != nil {
		t.Fatal(err)
	}
	documentHash := digestBytes(data)
	if _, err := store.writeImmutable("task-evidence-automatic-review-decisions", documentHash,
		data, maxAutomaticReviewDecisionBytes, ".json"); err != nil {
		t.Fatal(err)
	}
	return decision, documentHash
}

func automaticReviewTestHead(decision AutomaticReviewDecision, documentHash string) *AutomaticReviewLedgerHead {
	core := AutomaticReviewLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewLedgerHeadKind,
		Sequence: decision.Sequence, DecisionID: decision.DecisionID,
		DecisionPayloadSHA256: decision.DecisionPayloadSHA256, DecisionDocumentSHA256: documentHash,
	}
	coreBytes, _ := json.Marshal(core)
	payloadHash := digestBytes(coreBytes)
	return &AutomaticReviewLedgerHead{
		HeadID:            "task-evidence-automatic-review-head:" + strings.TrimPrefix(payloadHash, "sha256:"),
		HeadPayloadSHA256: payloadHash, AutomaticReviewLedgerHeadCore: core,
	}
}

func writeAutomaticReviewTestHead(t *testing.T, store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead) {
	t.Helper()
	data, err := marshalDocument(head)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicAutomaticReviewHead(store, data); err != nil {
		t.Fatal(err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func configureAutomaticAcceptedReview(t *testing.T, fixture *testFixture, request TaskEvidenceRequest,
	candidate CompileResult) string {
	t.Helper()
	requestBytes := mustReadFile(t, fixture.config.RequestPath)
	candidateBytes := mustReadFile(t, candidate.ManifestPath)
	overlay := buildReviewOverlay(request, candidate.Manifest)
	overlayBytes, err := marshalDocument(overlay)
	if err != nil {
		t.Fatal(err)
	}
	policyReviewerKey := generateReviewKey(t, fixture.root, "materialize-auto-policy-reviewer")
	signerKey := generateReviewKey(t, fixture.root, "materialize-auto-signer")
	policyTrust := filepath.Join(fixture.root, "materialize-auto-policy.allowed_signers")
	signerTrust := filepath.Join(fixture.root, "materialize-auto-signer.allowed_signers")
	writeAllowedSigners(t, policyTrust, "materialize-auto-policy-reviewer", policyReviewerKey+".pub")
	writeAllowedSigners(t, signerTrust, automaticReviewPrincipal, signerKey+".pub")
	policyReviewerDigest, err := principalKeyDigest(mustReadFile(t, policyTrust), "materialize-auto-policy-reviewer")
	if err != nil {
		t.Fatal(err)
	}
	signerDigest, err := principalKeyDigest(mustReadFile(t, signerTrust), automaticReviewPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	intent := ReviewReceiptCore{
		SchemaVersion: schemaVersion, ReceiptKind: "task_evidence_overlay_review",
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), CandidateManifestID: candidate.Manifest.ManifestID,
		CandidateManifestHash: candidate.Manifest.ManifestHash, RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, Reviewer: automaticReviewPrincipal,
		Decision: "accepted", ReviewedAt: "2026-07-16T12:20:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
		SignatureNamespace: reviewSignatureNamespace,
	}
	core := AutomaticReviewPolicyCore{
		SchemaVersion: schemaVersion, PolicyKind: automaticReviewPolicyKind, State: "accepted",
		ValidationProfile:       automaticReviewValidationProfile,
		PolicyReviewerPrincipal: "materialize-auto-policy-reviewer", PolicyReviewerKeySHA256: policyReviewerDigest,
		SignerPrincipal: automaticReviewPrincipal, SignerKeySHA256: signerDigest,
		SignatureNamespace: automaticReviewPolicySignatureNamespace,
		EffectiveFrom:      "2026-07-16T12:00:00Z", EffectiveTo: "2026-07-16T14:00:00Z",
		MaximumReceiptValiditySeconds: 7200, MaximumDecisionLagSeconds: 3600,
		RequestDocumentSHA256: digestBytes(requestBytes), RequestID: request.RequestID,
		RequestPayloadSHA256:            request.RequestPayloadSHA256,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes), CandidateManifestID: candidate.Manifest.ManifestID,
		CandidateManifestHash: candidate.Manifest.ManifestHash,
		OverlayDocumentSHA256: digestBytes(overlayBytes), OverlayID: overlay.OverlayID,
		OverlayPayloadSHA256: overlay.OverlayPayloadSHA256, ReviewIntentSHA256: reviewIntentSHA256(intent),
		EvidenceBindingSHA256: automaticEvidenceBindingSHA256(overlay), AdmissionPolicySHA256: candidate.Manifest.AdmissionPolicySHA256,
		Principal: request.Principal, PrincipalScope: request.PrincipalScope, Workspace: request.Workspace,
		RoleJob: request.RoleJob, ProjectID: request.ProjectID, Stage: request.Stage,
		Classification: request.Classification, RightsUse: request.RightsUse, OutputProfile: request.OutputProfile,
	}
	coreBytes, _ := marshalDocument(core)
	corePath := filepath.Join(fixture.root, "materialize-auto-policy-core.json")
	if err := os.WriteFile(corePath, coreBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	policyResult, err := MaterializeAutomaticReviewPolicy(MaterializeAutomaticReviewPolicyConfig{
		PolicyCorePath: corePath, OutputStoreRoot: filepath.Join(fixture.root, "materialize-auto-policy-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	policySignature := signTestNamespace(t, policyReviewerKey, policyResult.PolicyPath,
		automaticReviewPolicySignatureNamespace)
	drafts, err := PrepareReview(PrepareReviewConfig{
		RequestPath: fixture.config.RequestPath, CandidateManifestPath: candidate.ManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		OutputStoreRoot:                 filepath.Join(fixture.root, "materialize-auto-drafts"),
		Reviewer:                        automaticReviewPrincipal, ReviewedAt: intent.ReviewedAt, ExpiresAt: intent.ExpiresAt,
		AutomaticReviewPolicyPath: policyResult.PolicyPath, AutomaticReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := automaticSignReviewAt(AutomaticReviewSignerConfig{
		RequestPath: fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(requestBytes),
		CandidateManifestPath: candidate.ManifestPath, CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		ReviewOverlayPath: drafts.OverlayPath, ReviewOverlayDocumentSHA256: drafts.OverlayDocumentSHA256,
		ReviewReceiptPath: drafts.ReceiptPath, ReviewReceiptDocumentSHA256: drafts.ReceiptDocumentSHA256,
		ReviewPolicyPath: policyResult.PolicyPath, ReviewPolicyDocumentSHA256: policyResult.PolicyDocumentSHA256,
		ReviewPolicySignaturePath: policySignature, ReviewPolicyAllowedSignersPath: policyTrust,
		SignerAllowedSignersPath: signerTrust, SignerPrivateKeyPath: signerKey,
		OutputStoreRoot: filepath.Join(fixture.root, "materialize-auto-signer-store"),
	}, time.Date(2026, 7, 16, 12, 25, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	fixture.config.ReviewOverlayPath = drafts.OverlayPath
	fixture.config.ReviewReceiptPath = drafts.ReceiptPath
	fixture.config.ReviewSignaturePath = signed.SignaturePath
	fixture.config.AllowedSignersPath = signerTrust
	fixture.config.ReviewPolicyPath = policyResult.PolicyPath
	fixture.config.ReviewPolicySignaturePath = policySignature
	fixture.config.ReviewPolicyAllowedSignersPath = policyTrust
	fixture.config.AutomaticReviewLedgerStoreRoot = filepath.Join(fixture.root, "materialize-auto-signer-store")
	fixture.config.AutomaticReviewDecisionPath = signed.DecisionPath
	fixture.config.AutomaticReviewDecisionSHA256 = signed.DecisionDocumentSHA256
	return policyTrust
}
