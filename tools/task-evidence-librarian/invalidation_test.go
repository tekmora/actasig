package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// TestImpactAssessmentIsDeterministicAndRetainsHistory checks that an effective source change
// produces one reusable impact manifest, calls for quarantine and rebuild, and retains the
// historical pack as read-only.
func TestImpactAssessmentIsDeterministicAndRetainsHistory(t *testing.T) {
	requireMappedRoot(t)
	fixture, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
	change := impactChange("source_changed", "source_id", pack.Items[0].SourceID,
		"source:argocd:corrected", "2026-07-16T12:45:00Z")
	writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
		"2026-07-16T13:00:00Z", []InvalidationChange{change}))

	first, err := AssessEvidenceImpact(config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := AssessEvidenceImpact(config)
	if err != nil {
		t.Fatal(err)
	}
	firstBytes, err := os.ReadFile(first.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(second.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.ManifestPath != second.ManifestPath || !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("identical impact inputs did not reuse one byte-identical immutable manifest")
	}
	impact := first.Manifest
	if impact.State != "impact_detected" || impact.ReferenceState != "invalidated" ||
		impact.CurrentProjectionEligible || impact.HistoricalDeletionEligible || !impact.RebuildRequired ||
		impact.ChangeAuthorityState != "caller_declared_hash_references_only" ||
		impact.ClosureState != "bounded_complete" || impact.Traversal.ScannedPackCount != 1 ||
		impact.Traversal.ImpactedPackCount != 1 {
		t.Fatalf("impact did not fail closed with bounded closure: %#v", impact)
	}
	if len(impact.ImpactedPacks) != 1 || !hasImpactReason(impact.ImpactedPacks[0].Reasons, "source_changed") ||
		impact.ImpactedPacks[0].Reasons[0].ObservedState != "effective_hash_pinned_change" ||
		impact.ImpactedPacks[0].Rebuild.HistoricalPackState != "retained_immutable" ||
		impact.ImpactedPacks[0].Rebuild.CurrentProjectionAction != "quarantine_required" ||
		impact.ImpactedPacks[0].Rebuild.SupersessionState != "pending_immutable_successor" ||
		impact.ImpactedPacks[0].Rebuild.SuccessorPackID != "" {
		t.Fatalf("immutable supersession/rebuild contract is incomplete: %#v", impact.ImpactedPacks)
	}
	packPath, err := immutableObjectPath(config.OutputStoreRoot, "evidence-packs", pack.PackPayloadSHA256, ".json")
	if err != nil {
		t.Fatal(err)
	}
	packInfo, err := os.Stat(packPath)
	if err != nil || packInfo.Mode().Perm() != 0o444 {
		t.Fatalf("historical evidence pack was removed or mutated: %v", err)
	}
	impactInfo, err := os.Stat(first.ManifestPath)
	if err != nil || impactInfo.Mode().Perm() != 0o444 {
		t.Fatalf("impact manifest is not immutable: %v", err)
	}
	_ = fixture
}

// TestImpactAssessmentTypedChanges checks that source, admission policy, and component version
// changes each flag the matching pack with the expected reason.
func TestImpactAssessmentTypedChanges(t *testing.T) {
	requireMappedRoot(t)
	tests := []struct {
		name      string
		reason    string
		target    func(EvidencePack) (string, string)
		successor string
	}{
		{name: "source", reason: "source_changed", target: func(pack EvidencePack) (string, string) {
			return "source_id", pack.Items[0].SourceID
		}, successor: "source:argocd:new"},
		{name: "policy", reason: "policy_changed", target: func(pack EvidencePack) (string, string) {
			return "admission_policy_sha256", pack.AdmissionPolicySHA256
		}, successor: "sha256:" + strings.Repeat("8", 64)},
		{name: "version", reason: "version_superseded", target: func(pack EvidencePack) (string, string) {
			return "component_version_id", pack.Items[0].ComponentVersionID
		}, successor: "version:argocd:3.4.6"},
	}
	for _, current := range tests {
		t.Run(current.name, func(t *testing.T) {
			_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
			targetKind, targetID := current.target(pack)
			change := impactChange(current.reason, targetKind, targetID, current.successor, "2026-07-16T12:45:00Z")
			writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
				"2026-07-16T13:00:00Z", []InvalidationChange{change}))
			result, err := AssessEvidenceImpact(config)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Manifest.ImpactedPacks) != 1 ||
				!hasImpactReason(result.Manifest.ImpactedPacks[0].Reasons, current.reason) {
				t.Fatalf("typed %s change did not impact its exact pack", current.reason)
			}
		})
	}
}

// TestImpactAssessmentDerivesTimeRevocationAndMissingEvidence checks that assessment derives impact
// from stale or missing evidence and from expired or revoked reviews, including reviews on other
// packs.
func TestImpactAssessmentDerivesTimeRevocationAndMissingEvidence(t *testing.T) {
	requireMappedRoot(t)
	t.Run("stale", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-17T10:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-17T10:00:00Z", nil))
		result, err := AssessEvidenceImpact(config)
		if err != nil {
			t.Fatal(err)
		}
		if !hasImpactReason(result.Manifest.ReferenceReasons, "freshness_expired") ||
			!hasImpactReason(result.Manifest.ImpactedPacks[0].Reasons, "freshness_expired") {
			t.Fatal("expired evidence horizon was not derived as stale impact")
		}
	})

	t.Run("signed revocation", func(t *testing.T) {
		options := materializationFixtureOptions{mutateReviewReceipt: func(receipt *ReviewReceipt) {
			receipt.RevokedAt = "2026-07-16T13:00:00Z"
		}}
		_, config, pack := newImpactFixture(t, options, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		result, err := AssessEvidenceImpact(config)
		if err != nil {
			t.Fatal(err)
		}
		if !hasImpactReason(result.Manifest.ReferenceReasons, "review_revoked") ||
			!hasImpactReason(result.Manifest.ImpactedPacks[0].Reasons, "review_revoked") {
			t.Fatal("effective signed review revocation was not derived")
		}
	})

	t.Run("missing payload", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		payloadPath := filepath.Join(config.EvidenceStoreRoot, filepath.FromSlash(pack.Payloads[0].PayloadObjectPath))
		if err := os.Remove(payloadPath); err != nil {
			t.Fatal(err)
		}
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		result, err := AssessEvidenceImpact(config)
		if err != nil {
			t.Fatal(err)
		}
		if !hasImpactReason(result.Manifest.ReferenceReasons, "evidence_missing") ||
			!hasImpactReason(result.Manifest.ImpactedPacks[0].Reasons, "evidence_missing") ||
			result.Manifest.CurrentProjectionEligible {
			t.Fatal("missing evidence did not fail closed")
		}
	})

	for _, current := range []struct {
		name      string
		expiresAt string
		revokedAt string
		reason    string
	}{
		{name: "another pack review expired", expiresAt: "2026-07-16T12:45:00Z", reason: "review_expired"},
		{name: "another pack review revoked", expiresAt: "2026-07-17T12:15:00Z", revokedAt: "2026-07-16T12:45:00Z", reason: "review_revoked"},
	} {
		t.Run(current.name, func(t *testing.T) {
			fixture, config, referencePack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
			impactedPack := addSecondReviewedPack(t, fixture, current.expiresAt, current.revokedAt)
			writeImpactRequest(t, config.RequestPath, impactRequestForPack(referencePack,
				config.TaskManifestDocumentSHA256, "2026-07-16T13:00:00Z", nil))
			result, err := AssessEvidenceImpact(config)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Manifest.ReferenceReasons) != 0 || len(result.Manifest.ImpactedPacks) != 1 ||
				result.Manifest.ImpactedPacks[0].PackID != impactedPack.PackID ||
				!hasImpactReason(result.Manifest.ImpactedPacks[0].Reasons, current.reason) {
				t.Fatalf("another pack's signed review state was not derived: %#v", result.Manifest)
			}
		})
	}
}

// TestImpactAssessmentFutureChangeIsNotAppliedEarly checks that a future-effective source change
// leaves the current projection eligible without requiring a rebuild.
func TestImpactAssessmentFutureChangeIsNotAppliedEarly(t *testing.T) {
	requireMappedRoot(t)
	_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T12:30:00Z", nil)
	change := impactChange("source_changed", "source_id", pack.Items[0].SourceID,
		"source:argocd:future", "2026-07-16T14:00:00Z")
	writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
		"2026-07-16T12:30:00Z", []InvalidationChange{change}))
	result, err := AssessEvidenceImpact(config)
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.State != "clear" || !result.Manifest.CurrentProjectionEligible ||
		result.Manifest.RebuildRequired || len(result.Manifest.ReferenceReasons) != 0 ||
		len(result.Manifest.ImpactedPacks) != 0 {
		t.Fatalf("future-effective change was applied early: %#v", result.Manifest)
	}
}

// TestImpactAssessmentFailsClosedOnReferenceAndTraversalErrors checks that assessment rejects
// invalid timing, unbound change targets, traversal budget or path violations, and missing,
// mismatched, or untrusted ancestry.
func TestImpactAssessmentFailsClosedOnReferenceAndTraversalErrors(t *testing.T) {
	requireMappedRoot(t)
	t.Run("assessment predates review authority", func(t *testing.T) {
		_, config, _ := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T12:00:00Z", nil)
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "predates the reviewed") {
			t.Fatalf("assessment before signed review authority was accepted: %v", err)
		}
	})

	t.Run("change target absent", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		change := impactChange("source_changed", "source_id", "source:absent",
			"source:new", "2026-07-16T12:45:00Z")
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", []InvalidationChange{change}))
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "absent from the exact reviewed") {
			t.Fatalf("unbound change target was accepted: %v", err)
		}
	})

	t.Run("bounded traversal", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		request := impactRequestForPack(pack, config.TaskManifestDocumentSHA256, "2026-07-16T13:00:00Z", nil)
		request.Budgets.MaximumTraversalEntries = 4
		refreshImpactRequestIdentity(&request)
		writeImpactRequest(t, config.RequestPath, request)
		packPrefix := strings.TrimPrefix(pack.PackPayloadSHA256, "sha256:")[:2]
		extraPrefix := "ff"
		if packPrefix == extraPrefix {
			extraPrefix = "00"
		}
		extra := filepath.Join(config.OutputStoreRoot, "evidence-packs", "sha256", extraPrefix)
		if err := os.MkdirAll(extra, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "entry budget") {
			t.Fatalf("pack traversal escaped its entry budget: %v", err)
		}
	})

	t.Run("symlink traversal cycle", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		shaRoot := filepath.Join(config.OutputStoreRoot, "evidence-packs", "sha256")
		prefix := "ff"
		if strings.HasPrefix(strings.TrimPrefix(pack.PackPayloadSHA256, "sha256:"), prefix) {
			prefix = "00"
		}
		if err := os.Symlink("..", filepath.Join(shaRoot, prefix)); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "non-canonical prefix") {
			t.Fatalf("symlink cycle entered evidence-pack traversal: %v", err)
		}
	})

	t.Run("mutable pack", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		packPath, err := immutableObjectPath(config.OutputStoreRoot, "evidence-packs", pack.PackPayloadSHA256, ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(packPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "invalid object identity, mode or size") {
			t.Fatalf("mutable pack was traversed as immutable history: %v", err)
		}
	})

	t.Run("conflicting reviewed-manifest binding", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		conflicting := pack
		conflicting.TaskEvidenceManifestHash = "sha256:" + strings.Repeat("7", 64)
		core, err := json.Marshal(conflicting.EvidencePackCore)
		if err != nil {
			t.Fatal(err)
		}
		conflicting.PackPayloadSHA256 = digestBytes(core)
		conflicting.PackID = "evidence-pack:" + strings.TrimPrefix(conflicting.PackPayloadSHA256, "sha256:")
		document, err := marshalDocument(conflicting)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableEvidencePack(config.OutputStoreRoot, conflicting.PackPayloadSHA256, document); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "conflicting binding") {
			t.Fatalf("conflicting pack ancestry was not rejected: %v", err)
		}
	})

	t.Run("external trust mismatch", func(t *testing.T) {
		fixture, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		otherKey := generateReviewKey(t, fixture.root, "impact-wrong-key")
		writeAllowedSigners(t, config.ExternalAllowedSignersPath, "tel-reviewer", otherKey+".pub")
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "trust binding") {
			t.Fatalf("wrong external trust root authorized impact traversal: %v", err)
		}
	})

	t.Run("missing pack ancestry", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		forged := pack
		forged.TaskEvidenceManifestID = "task-evidence-manifest:" + strings.Repeat("4", 64)
		forged.TaskEvidenceManifestHash = "sha256:" + strings.Repeat("4", 64)
		forged.TaskEvidenceManifestDocumentSHA256 = "sha256:" + strings.Repeat("3", 64)
		refreshEvidencePackIdentity(&forged)
		document, err := marshalDocument(forged)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableEvidencePack(config.OutputStoreRoot, forged.PackPayloadSHA256, document); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "reviewed ancestry") {
			t.Fatalf("pack with missing signed ancestry entered the closure: %v", err)
		}
	})

	t.Run("pack content differs from reviewed ancestry", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		packBytes, err := marshalDocument(pack)
		if err != nil {
			t.Fatal(err)
		}
		var forged EvidencePack
		if err := decodeStrictCanonical(packBytes, &forged); err != nil {
			t.Fatal(err)
		}
		forged.Items[0].SourceID = "source:injected"
		forged.Items[0].SourceLinkID = evidencePackItemSourceLinkID(forged.Items[0])
		forged.SourceLinkIDs[0] = forged.Items[0].SourceLinkID
		forged.SelectorCoverage[0].MaterializedSourceLinkIDs[0] = forged.Items[0].SourceLinkID
		refreshEvidencePackIdentity(&forged)
		if err := validateEvidencePack(forged); err != nil {
			t.Fatalf("adversarial pack should remain internally self-consistent: %v", err)
		}
		document, err := marshalDocument(forged)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableEvidencePack(config.OutputStoreRoot, forged.PackPayloadSHA256, document); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "reviewed ancestry") {
			t.Fatalf("internally consistent pack escaped its reviewed source links: %v", err)
		}
	})

	t.Run("assessment predates a scanned pack", func(t *testing.T) {
		_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
		writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
			"2026-07-16T13:00:00Z", nil))
		packBytes, err := marshalDocument(pack)
		if err != nil {
			t.Fatal(err)
		}
		var future EvidencePack
		if err := decodeStrictCanonical(packBytes, &future); err != nil {
			t.Fatal(err)
		}
		future.MaterializedAt = "2026-07-16T13:30:00Z"
		refreshEvidencePackIdentity(&future)
		if err := validateEvidencePack(future); err != nil {
			t.Fatalf("future pack should remain internally self-consistent: %v", err)
		}
		document, err := marshalDocument(future)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeImmutableEvidencePack(config.OutputStoreRoot, future.PackPayloadSHA256, document); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "predates the evidence pack") {
			t.Fatalf("future pack leaked into an earlier impact assessment: %v", err)
		}
	})
}

// TestImpactAssessmentRejectsDuplicateJSONKeys checks that an impact request with a duplicate
// identity key fails canonical JSON validation.
func TestImpactAssessmentRejectsDuplicateJSONKeys(t *testing.T) {
	requireMappedRoot(t)
	_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
	request := impactRequestForPack(pack, config.TaskManifestDocumentSHA256, "2026-07-16T13:00:00Z", nil)
	document, err := marshalDocument(request)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := []byte("{\n  \"impact_request_id\": \"" + request.ImpactRequestID + "\",\n")
	document = bytes.Replace(document, []byte("{\n"), duplicate, 1)
	if err := os.WriteFile(config.RequestPath, document, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := AssessEvidenceImpact(config); err == nil || !strings.Contains(err.Error(), "not canonical JSON") {
		t.Fatalf("duplicate impact request key was accepted: %v", err)
	}
}

// TestImpactAssessmentConcurrentCASReuse checks that concurrent assessments of the same source
// withdrawal return one manifest ID and path.
func TestImpactAssessmentConcurrentCASReuse(t *testing.T) {
	requireMappedRoot(t)
	_, config, pack := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:00:00Z", nil)
	change := impactChange("source_withdrawn", "source_id", pack.Items[0].SourceID,
		"", "2026-07-16T12:45:00Z")
	writeImpactRequest(t, config.RequestPath, impactRequestForPack(pack, config.TaskManifestDocumentSHA256,
		"2026-07-16T13:00:00Z", []InvalidationChange{change}))
	const workers = 8
	results := make([]ImpactResult, workers)
	errorsByWorker := make([]error, workers)
	var group sync.WaitGroup
	for index := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			results[index], errorsByWorker[index] = AssessEvidenceImpact(config)
		}()
	}
	group.Wait()
	for index, err := range errorsByWorker {
		if err != nil {
			t.Fatalf("concurrent impact assessor %d failed: %v", index, err)
		}
		if results[index].ManifestPath != results[0].ManifestPath ||
			results[index].Manifest.ImpactManifestID != results[0].Manifest.ImpactManifestID {
			t.Fatalf("concurrent impact assessor %d did not reuse one CAS object", index)
		}
	}
}

func newImpactFixture(
	t *testing.T,
	options materializationFixtureOptions,
	assessedAt string,
	changes []InvalidationChange,
) (*testFixture, ImpactConfig, EvidencePack) {
	t.Helper()
	fixture, materializeConfig, _ := newMaterializationFixtureWith(t, options)
	materialized, err := MaterializeEvidencePack(materializeConfig)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(materializeConfig.TaskManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	requestPath := filepath.Join(fixture.root, "impact-request.json")
	config := ImpactConfig{
		RequestPath: requestPath, TaskManifestPath: materializeConfig.TaskManifestPath,
		TaskManifestDocumentSHA256:           digestBytes(manifestBytes),
		TaskManifestStoreRoot:                materializeConfig.TaskManifestStoreRoot,
		EvidenceStoreRoot:                    materializeConfig.EvidenceStoreRoot,
		OutputStoreRoot:                      materializeConfig.OutputStoreRoot,
		ExternalAllowedSignersPath:           materializeConfig.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: materializeConfig.ExternalAllowedSignersPath,
	}
	writeImpactRequest(t, requestPath, impactRequestForPack(materialized.Pack,
		config.TaskManifestDocumentSHA256, assessedAt, changes))
	return fixture, config, materialized.Pack
}

func impactRequestForPack(pack EvidencePack, manifestDocumentSHA256, assessedAt string, changes []InvalidationChange) ImpactAssessmentRequest {
	ordered := append([]InvalidationChange(nil), changes...)
	sort.Slice(ordered, func(first, second int) bool { return ordered[first].ChangeID < ordered[second].ChangeID })
	request := ImpactAssessmentRequest{ImpactAssessmentRequestCore: ImpactAssessmentRequestCore{
		SchemaVersion: schemaVersion, RequestKind: "task_evidence_impact_request", AssessedAt: assessedAt,
		TaskEvidenceManifestID: pack.TaskEvidenceManifestID, TaskEvidenceManifestHash: pack.TaskEvidenceManifestHash,
		TaskEvidenceManifestDocumentSHA256: manifestDocumentSHA256, Changes: ordered,
		Budgets: ImpactTraversalBudget{
			MaximumTraversalEntries: 64, MaximumTraversalDepth: maxImpactTraversalDepth,
			MaximumPackCount: 16, MaximumPackBytes: 4 << 20,
			MaximumImpactReasons: 256, MaximumManifestBytes: 1 << 20,
		},
	}}
	refreshImpactRequestIdentity(&request)
	return request
}

func impactChange(reason, targetKind, targetID, successor, effectiveAt string) InvalidationChange {
	change := InvalidationChange{InvalidationChangeCore: InvalidationChangeCore{
		ReasonCode: reason, TargetKind: targetKind, TargetID: targetID,
		SuccessorReference: successor, EffectiveAt: effectiveAt,
		ChangeEvidenceSHA256: "sha256:" + strings.Repeat("9", 64),
	}}
	core, _ := json.Marshal(change.InvalidationChangeCore)
	change.ChangeID = "impact-change:" + digestBytes(core)
	return change
}

func refreshImpactRequestIdentity(request *ImpactAssessmentRequest) {
	core, _ := json.Marshal(request.ImpactAssessmentRequestCore)
	request.ImpactRequestPayloadSHA256 = digestBytes(core)
	request.ImpactRequestID = "impact-request:" + strings.TrimPrefix(request.ImpactRequestPayloadSHA256, "sha256:")
}

func writeImpactRequest(t *testing.T, destination string, request ImpactAssessmentRequest) {
	t.Helper()
	data, err := marshalDocument(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func addSecondReviewedPack(t *testing.T, fixture *testFixture, expiresAt, revokedAt string) EvidencePack {
	t.Helper()
	receiptBytes, err := os.ReadFile(fixture.config.ReviewReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt ReviewReceipt
	if err := decodeStrictCanonical(receiptBytes, &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.ExpiresAt = expiresAt
	receipt.RevokedAt = revokedAt
	refreshReceiptIdentity(&receipt)
	receiptBytes, err = marshalDocument(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(fixture.root, "second-review-receipt.json")
	if err := os.WriteFile(receiptPath, receiptBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	fixture.config.ReviewReceiptPath = receiptPath
	fixture.config.ReviewSignaturePath = signReviewReceipt(t, filepath.Join(fixture.root, "review-key"), receiptPath)
	compiled, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(compiled.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	requestPath := filepath.Join(fixture.root, "second-evidence-pack-request.json")
	writeMaterializationRequest(t, requestPath, materializationRequest(compiled.Manifest,
		digestBytes(manifestBytes), "2026-07-16T12:30:00Z", testGenerationStatus()))
	result, err := MaterializeEvidencePack(MaterializeConfig{
		RequestPath: requestPath, TaskManifestPath: compiled.ManifestPath,
		TaskManifestDocumentSHA256: digestBytes(manifestBytes),
		TaskManifestStoreRoot:      fixture.config.OutputStoreRoot,
		RetrievalExecutablePath:    fixture.config.RetrievalExecutablePath,
		RetrievalExecutableSHA256:  fixture.config.RetrievalExecutableSHA256,
		RetrievalStoreRoot:         fixture.config.RetrievalStoreRoot,
		RetrievalStateRoot:         filepath.Join(fixture.root, "retrieval-state"),
		EvidenceStoreRoot:          fixture.config.EvidenceStoreRoot,
		AdmissionPolicyPath:        fixture.config.AdmissionPolicyPath,
		AdmissionPolicySHA256:      fixture.config.AdmissionPolicySHA256,
		OutputStoreRoot:            fixture.config.OutputStoreRoot,
		ExternalAllowedSignersPath: fixture.config.AllowedSignersPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.Pack
}

func refreshEvidencePackIdentity(pack *EvidencePack) {
	core, _ := json.Marshal(pack.EvidencePackCore)
	pack.PackPayloadSHA256 = digestBytes(core)
	pack.PackID = "evidence-pack:" + strings.TrimPrefix(pack.PackPayloadSHA256, "sha256:")
}

func hasImpactReason(reasons []ImpactReason, reasonCode string) bool {
	for _, reason := range reasons {
		if reason.ReasonCode == reasonCode {
			return true
		}
	}
	return false
}
