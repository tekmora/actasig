package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAcceptedSignedReviewProducesTaskScopedSparseManifest checks that signed review produces a
// distinct task-scoped manifest with exact review bindings and immutable relative references,
// without embedding source text or granting publishable eligibility.
func TestAcceptedSignedReviewProducesTaskScopedSparseManifest(t *testing.T) {
	requireMappedRoot(t)
	fixture := newFixture(t, map[string]retrievalResponse{
		"good": response("ok", "fresh", []retrievalHit{hit("span:reviewed", "NEVER COPY THIS BODY")}),
	})
	request := fixture.request("publishable", []EvidenceSelector{selector("selector-1", "good", true)})
	fixture.writeRequest(request)
	candidate, overlay, receipt := configureAcceptedReview(t, fixture, request, nil, nil)
	result, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	manifest := result.Manifest
	if manifest.ManifestID == candidate.ManifestID || manifest.State != "complete" ||
		manifest.AuthorityState != "reviewed_task_scoped" || manifest.ReviewState != "accepted" ||
		manifest.SignatureState != "verified_detached_review" {
		t.Fatalf("reviewed admission state is wrong: %#v", manifest)
	}
	if len(manifest.OverlayIDs) != 1 || manifest.OverlayIDs[0] != overlay.OverlayID || manifest.ReviewAdmission == nil {
		t.Fatalf("reviewed overlay admission is missing: %#v", manifest.ReviewAdmission)
	}
	if manifest.ReviewAdmission.ReceiptID != receipt.ReceiptID ||
		manifest.ReviewAdmission.CandidateManifestID != candidate.ManifestID ||
		manifest.ReviewAdmission.SignatureNamespace != reviewSignatureNamespace {
		t.Fatalf("review admission did not retain exact bindings: %#v", manifest.ReviewAdmission)
	}
	if manifest.PublishableEligible {
		t.Fatal("task-scoped evidence review incorrectly approved publishable claims")
	}
	document, err := os.ReadFile(result.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"NEVER COPY THIS BODY", `"excerpt"`, "payload_object_path", "payload_byte_size"} {
		if bytes.Contains(document, []byte(forbidden)) {
			t.Fatalf("signed sparse manifest copied forbidden body material %q", forbidden)
		}
	}
	for _, relative := range []string{
		manifest.ReviewAdmission.OverlayObjectPath,
		manifest.ReviewAdmission.ReceiptObjectPath,
		manifest.ReviewAdmission.SignatureObjectPath,
		manifest.ReviewAdmission.TrustPolicyObjectPath,
	} {
		if filepath.IsAbs(relative) || strings.HasPrefix(relative, "..") {
			t.Fatalf("review CAS reference is not sparse and relative: %q", relative)
		}
		info, statErr := os.Stat(filepath.Join(fixture.config.OutputStoreRoot, filepath.FromSlash(relative)))
		if statErr != nil || info.Mode().Perm() != 0o444 {
			t.Fatalf("review artifact is not immutable: %s %v", relative, statErr)
		}
	}
}

// TestSignedReviewRejectsTamperWrongKeyStaleRevokedAndMismatch checks that compilation rejects
// mismatched pins, invalid review times, revocation, altered overlays or signatures, and an
// untrusted key.
func TestSignedReviewRejectsTamperWrongKeyStaleRevokedAndMismatch(t *testing.T) {
	requireMappedRoot(t)
	tests := []struct {
		name          string
		mutateOverlay func(*ReviewOverlay)
		mutateReceipt func(*ReviewReceipt)
		afterSetup    func(*testing.T, *testFixture)
		want          string
	}{
		{
			name: "overlay pin mismatch",
			mutateOverlay: func(value *ReviewOverlay) {
				value.RetrievalCandidateSHA256 = "sha256:" + strings.Repeat("9", 64)
			},
			want: "exact request, compiler, retrieval pins",
		},
		{
			name: "stale receipt",
			mutateReceipt: func(value *ReviewReceipt) {
				value.ExpiresAt = "2026-07-16T11:00:00Z"
			},
			want: "expiry is not later",
		},
		{
			name: "review predates evidence selection",
			mutateReceipt: func(value *ReviewReceipt) {
				value.ReviewedAt = "2026-07-16T11:59:59Z"
			},
			want: "predates the requested evidence selection time",
		},
		{
			name: "revoked receipt",
			mutateReceipt: func(value *ReviewReceipt) {
				value.RevokedAt = "2026-07-16T11:00:00Z"
			},
			want: "revocation",
		},
		{
			name: "tampered overlay bytes",
			afterSetup: func(t *testing.T, fixture *testFixture) {
				data, err := os.ReadFile(fixture.config.ReviewOverlayPath)
				if err != nil {
					t.Fatal(err)
				}
				data[len(data)-2] ^= 1
				if err := os.WriteFile(fixture.config.ReviewOverlayPath, data, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			want: "review overlay",
		},
		{
			name: "tampered signature",
			afterSetup: func(t *testing.T, fixture *testFixture) {
				data, err := os.ReadFile(fixture.config.ReviewSignaturePath)
				if err != nil {
					t.Fatal(err)
				}
				firstBody := bytes.IndexByte(data, '\n') + 1
				if firstBody < 1 || firstBody >= len(data) {
					t.Fatal("signature body not found")
				}
				if data[firstBody] == 'A' {
					data[firstBody] = 'B'
				} else {
					data[firstBody] = 'A'
				}
				if err := os.WriteFile(fixture.config.ReviewSignaturePath, data, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			want: "signature verification failed",
		},
		{
			name: "wrong trusted key",
			afterSetup: func(t *testing.T, fixture *testFixture) {
				otherKey := generateReviewKey(t, fixture.root, "wrong-review-key")
				writeAllowedSigners(t, fixture.config.AllowedSignersPath, "tel-reviewer", otherKey+".pub")
			},
			want: "signature verification failed",
		},
	}
	for _, current := range tests {
		t.Run(current.name, func(t *testing.T) {
			fixture := newFixture(t, map[string]retrievalResponse{
				"good": response("ok", "fresh", []retrievalHit{hit("span:good", "body")}),
			})
			request := fixture.request("decision", []EvidenceSelector{selector("selector-1", "good", true)})
			fixture.writeRequest(request)
			configureAcceptedReview(t, fixture, request, current.mutateOverlay, current.mutateReceipt)
			if current.afterSetup != nil {
				current.afterSetup(t, fixture)
			}
			if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), current.want) {
				t.Fatalf("invalid review was not rejected with %q: %v", current.want, err)
			}
		})
	}
}

func TestReviewAdmissionCannotOverrideCoverageOrUsePartialConfiguration(t *testing.T) {
	t.Run("required gap", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"missing": response("empty", "fresh", nil)})
		request := fixture.request("internal", []EvidenceSelector{selector("selector-1", "missing", true)})
		fixture.writeRequest(request)
		configureAcceptedReview(t, fixture, request, nil, nil)
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "cannot override incomplete") {
			t.Fatalf("review overrode missing evidence: %v", err)
		}
	})
	t.Run("governed authority gap", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "body")})})
		governed := selector("selector-1", "good", true)
		governed.AuthorityRequirement = "reviewed_primary"
		request := fixture.request("decision", []EvidenceSelector{governed})
		fixture.writeRequest(request)
		configureAcceptedReview(t, fixture, request, nil, nil)
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "cannot override incomplete") {
			t.Fatalf("task review invented primary-source authority: %v", err)
		}
	})
	t.Run("partial review arguments", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "body")})})
		request := fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)})
		fixture.writeRequest(request)
		fixture.config.ReviewOverlayPath = filepath.Join(fixture.root, "overlay.json")
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "requires overlay, receipt, signature") {
			t.Fatalf("partial review configuration was accepted: %v", err)
		}
	})
}

func configureAcceptedReview(t *testing.T, fixture *testFixture, request TaskEvidenceRequest, mutateOverlay func(*ReviewOverlay), mutateReceipt func(*ReviewReceipt)) (TaskEvidenceManifest, ReviewOverlay, ReviewReceipt) {
	t.Helper()
	candidateResult, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	candidate := candidateResult.Manifest
	bindings := make([]SelectorReviewBinding, 0, len(candidate.SelectorCoverage))
	for _, coverage := range candidate.SelectorCoverage {
		bindings = append(bindings, SelectorReviewBinding{
			SelectorID: coverage.SelectorID, CoverageState: coverage.CoverageState,
			EvidenceIDs:   append([]string{}, coverage.EvidenceIDs...),
			SourceLinkIDs: append([]string{}, coverage.SourceLinkIDs...),
			GapIDs:        append([]string{}, coverage.GapIDs...),
		})
	}
	overlay := ReviewOverlay{ReviewOverlayCore: ReviewOverlayCore{
		SchemaVersion: schemaVersion, OverlayKind: "task_evidence_review_overlay",
		RequestID: request.RequestID, RequestPayloadSHA256: request.RequestPayloadSHA256,
		CandidateManifestID: candidate.ManifestID, CandidateManifestHash: candidate.ManifestHash,
		CompilerVersion: compilerVersion, RegistryGeneration: request.RegistryGeneration,
		EvidenceGeneration:        request.EvidenceGeneration,
		RetrievalExecutableSHA256: candidate.RetrievalExecutableSHA256,
		RetrievalCandidateSHA256:  candidate.RetrievalCandidateSHA256,
		AdmissionPolicySHA256:     candidate.AdmissionPolicySHA256, SelectorBindings: bindings,
	}}
	if mutateOverlay != nil {
		mutateOverlay(&overlay)
	}
	refreshOverlayIdentity(&overlay)
	overlayBytes, err := marshalDocument(overlay)
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(fixture.root, "review-overlay.json")
	if err := os.WriteFile(overlayPath, overlayBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	receipt := ReviewReceipt{ReviewReceiptCore: ReviewReceiptCore{
		SchemaVersion: schemaVersion, ReceiptKind: "task_evidence_overlay_review",
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), CandidateManifestID: candidate.ManifestID,
		CandidateManifestHash: candidate.ManifestHash, RequestID: request.RequestID,
		RequestPayloadSHA256: request.RequestPayloadSHA256, Reviewer: "tel-reviewer", Decision: "accepted",
		ReviewedAt: "2026-07-16T12:15:00Z", ExpiresAt: "2026-07-17T12:15:00Z",
		SignatureNamespace: reviewSignatureNamespace,
	}}
	if mutateReceipt != nil {
		mutateReceipt(&receipt)
	}
	refreshReceiptIdentity(&receipt)
	receiptBytes, err := marshalDocument(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(fixture.root, "review-receipt.json")
	if err := os.WriteFile(receiptPath, receiptBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	keyPath := generateReviewKey(t, fixture.root, "review-key")
	allowedSignersPath := filepath.Join(fixture.root, "review.allowed_signers")
	writeAllowedSigners(t, allowedSignersPath, receipt.Reviewer, keyPath+".pub")
	signaturePath := signReviewReceipt(t, keyPath, receiptPath)
	fixture.config.ReviewOverlayPath = overlayPath
	fixture.config.ReviewReceiptPath = receiptPath
	fixture.config.ReviewSignaturePath = signaturePath
	fixture.config.AllowedSignersPath = allowedSignersPath
	return candidate, overlay, receipt
}

func refreshOverlayIdentity(overlay *ReviewOverlay) {
	core, _ := json.Marshal(overlay.ReviewOverlayCore)
	overlay.OverlayPayloadSHA256 = digestBytes(core)
	overlay.OverlayID = "task-evidence-overlay:" + strings.TrimPrefix(overlay.OverlayPayloadSHA256, "sha256:")
}

func refreshReceiptIdentity(receipt *ReviewReceipt) {
	core, _ := json.Marshal(receipt.ReviewReceiptCore)
	receipt.ReceiptPayloadSHA256 = digestBytes(core)
	receipt.ReceiptID = "task-evidence-review:" + strings.TrimPrefix(receipt.ReceiptPayloadSHA256, "sha256:")
}

func generateReviewKey(t *testing.T, root, name string) string {
	t.Helper()
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is required for SSHSIG review tests")
	}
	keyPath := filepath.Join(root, name)
	if output, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("generate review key: %v: %s", err, output)
	}
	return keyPath
}

func writeAllowedSigners(t *testing.T, destination, reviewer, publicKeyPath string) {
	t.Helper()
	publicKey, err := os.ReadFile(publicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(publicKey))
	if len(fields) < 2 {
		t.Fatal("generated public key is malformed")
	}
	policy := reviewer + " " + fields[0] + " " + fields[1] + "\n"
	if err := os.WriteFile(destination, []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
}

func signReviewReceipt(t *testing.T, keyPath, receiptPath string) string {
	t.Helper()
	signaturePath := receiptPath + ".sig"
	_ = os.Remove(signaturePath)
	command := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", keyPath, "-n", reviewSignatureNamespace, receiptPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sign review receipt: %v: %s", err, output)
	}
	return signaturePath
}
