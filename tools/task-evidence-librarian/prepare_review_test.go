package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareReviewCreatesDeterministicUnsignedDrafts(t *testing.T) {
	hits := opposingEvidenceAndSourceLinkOrder(t)
	fixture := newFixture(t, map[string]retrievalResponse{
		"good": response("ok", "fresh", hits),
	})
	request := fixture.request("decision", []EvidenceSelector{selector("selector-1", "good", true)})
	fixture.writeRequest(request)
	candidateResult, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	candidateBytes, err := os.ReadFile(candidateResult.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	draftStore := filepath.Join(fixture.root, "review-drafts")
	config := PrepareReviewConfig{
		RequestPath: fixture.config.RequestPath, CandidateManifestPath: candidateResult.ManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes), OutputStoreRoot: draftStore,
		Reviewer: "tel-reviewer", ReviewedAt: "2026-07-16T13:00:00Z",
		ExpiresAt: "2026-07-17T13:00:00Z",
	}
	first, err := PrepareReview(config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := PrepareReview(config)
	if err != nil {
		t.Fatal(err)
	}
	if first.OverlayPath != second.OverlayPath || first.ReceiptPath != second.ReceiptPath ||
		first.Overlay.OverlayID != second.Overlay.OverlayID || first.Receipt.ReceiptID != second.Receipt.ReceiptID {
		t.Fatal("identical review preparation did not reuse deterministic identities")
	}
	if first.Overlay.CandidateManifestID != candidateResult.Manifest.ManifestID ||
		first.Receipt.OverlayID != first.Overlay.OverlayID || first.Receipt.Decision != "accepted" {
		t.Fatal("prepared review drafts lost exact candidate bindings")
	}
	for _, path := range []string{first.OverlayPath, first.ReceiptPath} {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != 0o444 {
			t.Fatalf("prepared review draft is not immutable: %s: %v", path, statErr)
		}
	}
	receiptBytes, err := os.ReadFile(first.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(receiptBytes), "body must stay out") {
		t.Fatal("prepared receipt contains source body material")
	}
	if first.Receipt.SignatureNamespace != reviewSignatureNamespace {
		t.Fatal("prepared receipt lost its signature namespace")
	}
}

func opposingEvidenceAndSourceLinkOrder(t *testing.T) []retrievalHit {
	t.Helper()
	first := hit("span:a-review-prep", "body must stay out")
	second := hit("span:z-review-prep", "body must stay out")
	for index := 0; index < 10_000; index++ {
		second.Evidence.OccurrenceID = "occurrence:review-prep-" + strings.Repeat("x", index%32) + string(rune('a'+index%26))
		firstLink, firstErr := newSourceLink(first.Evidence)
		secondLink, secondErr := newSourceLink(second.Evidence)
		if firstErr != nil || secondErr != nil {
			t.Fatalf("build multi-hit source links: %v %v", firstErr, secondErr)
		}
		if first.Evidence.SpanID < second.Evidence.SpanID && firstLink.SourceLinkID > secondLink.SourceLinkID {
			return []retrievalHit{first, second}
		}
	}
	t.Fatal("could not construct opposing evidence/source-link sort order")
	return nil
}

func TestPrepareReviewRejectsTemporalAndCandidateMismatch(t *testing.T) {
	fixture := newFixture(t, map[string]retrievalResponse{
		"good": response("ok", "fresh", []retrievalHit{hit("span:review-prep", "body")}),
	})
	request := fixture.request("decision", []EvidenceSelector{selector("selector-1", "good", true)})
	fixture.writeRequest(request)
	candidateResult, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	candidateBytes, err := os.ReadFile(candidateResult.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	base := PrepareReviewConfig{
		RequestPath: fixture.config.RequestPath, CandidateManifestPath: candidateResult.ManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(candidateBytes), OutputStoreRoot: filepath.Join(fixture.root, "drafts"),
		Reviewer: "tel-reviewer", ReviewedAt: "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-17T13:00:00Z",
	}
	t.Run("review before evidence selection", func(t *testing.T) {
		config := base
		config.ReviewedAt = "2026-07-16T11:59:59Z"
		if _, err := PrepareReview(config); err == nil || !strings.Contains(err.Error(), "predates") {
			t.Fatalf("predating review draft was not rejected: %v", err)
		}
	})
	t.Run("candidate whole-document mismatch", func(t *testing.T) {
		config := base
		config.CandidateManifestDocumentSHA256 = "sha256:" + strings.Repeat("0", 64)
		if _, err := PrepareReview(config); err == nil || !strings.Contains(err.Error(), "operator pin") {
			t.Fatalf("candidate pin mismatch was not rejected: %v", err)
		}
	})
}
