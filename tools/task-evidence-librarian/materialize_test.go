package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEvidencePackMaterializationIsDeterministicSparseAndReviewed checks that repeated
// materialization yields one read-only, byte-identical pack with task-scoped review authority and a
// reference to the exact normalized payload.
func TestEvidencePackMaterializationIsDeterministicSparseAndReviewed(t *testing.T) {
	requireMappedRoot(t)
	fixture, config, payload := newMaterializationFixture(t)
	first, err := MaterializeEvidencePack(config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := MaterializeEvidencePack(config)
	if err != nil {
		t.Fatal(err)
	}
	firstBytes, err := os.ReadFile(first.PackPath)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(second.PackPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.PackPath != second.PackPath || first.Pack.PackID != second.Pack.PackID || !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("identical immutable materialization inputs did not produce one byte-identical pack")
	}
	pack := first.Pack
	if pack.State != "complete" || pack.AuthorityState != "reviewed_task_scoped" ||
		pack.SourceManifestSignatureState != "verified_detached_review" || pack.PackSignatureState != "unsigned_deterministic_derivation" ||
		pack.MaterializationState != "exact_normalized_payload_references" || !pack.RequiredCoverageComplete || pack.PublishableEligible {
		t.Fatalf("evidence pack authority or state is wrong: %#v", pack)
	}
	if pack.ItemCount != 1 || pack.UniquePayloadCount != 1 || pack.UniquePayloadByteSize != int64(len(payload)) ||
		len(pack.Items) != 1 || len(pack.Payloads) != 1 || pack.Items[0].PayloadSHA256 != pack.Payloads[0].PayloadSHA256 {
		t.Fatalf("evidence pack did not materialize one exact normalized span: %#v", pack)
	}
	if bytes.Contains(firstBytes, payload) {
		t.Fatal("evidence pack duplicated source text instead of referencing the normalized CAS object")
	}
	for _, required := range []string{"payload_object_path", "content_class", "instruction_policy", "source_link_id", "raw_byte_start"} {
		if !bytes.Contains(firstBytes, []byte(required)) {
			t.Fatalf("evidence pack omitted required binding %q", required)
		}
	}
	payloadPath := filepath.Join(fixture.config.EvidenceStoreRoot, filepath.FromSlash(pack.Payloads[0].PayloadObjectPath))
	actualPayload, err := os.ReadFile(payloadPath)
	if err != nil || !bytes.Equal(actualPayload, payload) {
		t.Fatalf("pack does not resolve to the exact normalized payload: %v", err)
	}
	info, err := os.Stat(first.PackPath)
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("evidence pack is not immutable: %v", err)
	}
}

// TestAutomaticReviewRematerializesExactSparsePack checks that automatic review materializes the
// exact sparse pack and rejects missing external policy-reviewer trust or an effective global
// revocation.
func TestAutomaticReviewRematerializesExactSparsePack(t *testing.T) {
	requireMappedRoot(t)
	fixture, config, payload := newMaterializationFixtureWith(t, materializationFixtureOptions{
		automaticReview: true,
		materializedAt:  "2026-07-16T12:30:00Z",
	})
	result, err := MaterializeEvidencePack(config)
	if err != nil {
		t.Fatal(err)
	}
	if result.Pack.State != "complete" || result.Pack.ItemCount != 1 ||
		result.Pack.UniquePayloadByteSize != int64(len(payload)) || result.Pack.SourceManifestSignatureState != "verified_detached_review" {
		t.Fatalf("automatic review did not rematerialize the exact sparse pack: %#v", result.Pack)
	}

	config.ExternalReviewPolicyAllowedSignersPath = ""
	if _, err := MaterializeEvidencePack(config); err == nil ||
		!strings.Contains(err.Error(), "external policy-reviewer trust root") {
		t.Fatalf("automatic review self-rooted retained policy trust: %v", err)
	}
	config.ExternalReviewPolicyAllowedSignersPath = fixture.config.ReviewPolicyAllowedSignersPath
	revokeAutomaticMaterializationFixture(t, fixture, config, "2026-07-16T12:22:00Z",
		"2026-07-16T12:23:00Z", "2026-07-16T12:24:00Z", "2026-07-16T12:25:00Z")
	if _, err := MaterializeEvidencePack(config); err == nil ||
		!strings.Contains(err.Error(), "globally revoked") {
		t.Fatalf("automatic review materialized after signed global revocation: %v", err)
	}
}

// TestAutomaticallyIssuedReviewRematerializesWithExactIssuerAncestry checks that an automatically
// issued review produces the exact sparse pack and requires the external issuer ledger.
func TestAutomaticallyIssuedReviewRematerializesWithExactIssuerAncestry(t *testing.T) {
	requireMappedRoot(t)
	_, config, payload := newMaterializationFixtureWith(t, materializationFixtureOptions{
		automaticReview: true, automaticIssuer: true,
		materializedAt: "2026-07-16T12:30:00Z",
	})
	result, err := MaterializeEvidencePack(config)
	if err != nil {
		t.Fatal(err)
	}
	if result.Pack.State != "complete" || result.Pack.ItemCount != 1 ||
		result.Pack.UniquePayloadByteSize != int64(len(payload)) {
		t.Fatalf("automatically issued review did not materialize its exact sparse pack: %#v", result.Pack)
	}
	config.ExternalAutomaticReviewIssuerLedgerStoreRoot = ""
	if _, err := MaterializeEvidencePack(config); err == nil ||
		!strings.Contains(err.Error(), "external issuer ledger store") {
		t.Fatalf("issued review materialized without live issuer authority: %v", err)
	}
}

// TestEvidencePackMaterializationFailsClosed checks rejection of invalid review or trust, stale or
// altered evidence, exceeded payload budgets, invalid requests, and unavailable or changed
// retrieval state.
func TestEvidencePackMaterializationFailsClosed(t *testing.T) {
	requireMappedRoot(t)
	t.Run("unsigned candidate", func(t *testing.T) {
		fixture, config, _ := newMaterializationFixture(t)
		admittedBytes, err := os.ReadFile(config.TaskManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		var admitted TaskEvidenceManifest
		if err := decodeStrictCanonical(admittedBytes, &admitted); err != nil {
			t.Fatal(err)
		}
		candidatePath, err := immutableObjectPath(config.TaskManifestStoreRoot, "task-evidence-manifests", admitted.ReviewAdmission.CandidateManifestHash, ".json")
		if err != nil {
			t.Fatal(err)
		}
		candidateBytes, err := os.ReadFile(candidatePath)
		if err != nil {
			t.Fatal(err)
		}
		var candidate TaskEvidenceManifest
		if err := decodeStrictCanonical(candidateBytes, &candidate); err != nil {
			t.Fatal(err)
		}
		config.TaskManifestPath = candidatePath
		config.TaskManifestDocumentSHA256 = digestBytes(candidateBytes)
		request := materializationRequest(candidate, config.TaskManifestDocumentSHA256, "2026-07-16T12:30:00Z", testGenerationStatus())
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "accepted task-scoped reviewed") {
			t.Fatalf("unsigned candidate was materialized: %v", err)
		}
		_ = fixture
	})

	t.Run("payload tamper", func(t *testing.T) {
		fixture, config, _ := newMaterializationFixture(t)
		requestBytes, _ := os.ReadFile(config.RequestPath)
		var request EvidencePackMaterializationRequest
		if err := decodeStrictCanonical(requestBytes, &request); err != nil {
			t.Fatal(err)
		}
		manifestBytes, _ := os.ReadFile(config.TaskManifestPath)
		var manifest TaskEvidenceManifest
		if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
			t.Fatal(err)
		}
		link := manifest.SourceLinks[0]
		payloadPath := filepath.Join(fixture.config.EvidenceStoreRoot, filepath.FromSlash(normalizedPayloadPath(link.PayloadSHA256)))
		if err := os.Chmod(payloadPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(payloadPath, []byte("tampered\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "operator pin") {
			t.Fatalf("tampered payload was materialized: %v", err)
		}
		_ = request
	})

	t.Run("expired review", func(t *testing.T) {
		_, config, _ := newMaterializationFixture(t)
		manifestBytes, _ := os.ReadFile(config.TaskManifestPath)
		var manifest TaskEvidenceManifest
		if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
			t.Fatal(err)
		}
		request := materializationRequest(manifest, config.TaskManifestDocumentSHA256, "2026-07-17T12:30:00Z", testGenerationStatus())
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "expired at materialization") {
			t.Fatalf("expired task review was accepted: %v", err)
		}
	})

	t.Run("stale current evidence", func(t *testing.T) {
		_, config, _ := newMaterializationFixture(t)
		manifestBytes, _ := os.ReadFile(config.TaskManifestPath)
		var manifest TaskEvidenceManifest
		if err := decodeStrictCanonical(manifestBytes, &manifest); err != nil {
			t.Fatal(err)
		}
		request := materializationRequest(manifest, config.TaskManifestDocumentSHA256, "2026-07-17T09:30:00Z", testGenerationStatus())
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "stale at materialization") {
			t.Fatalf("stale current evidence was accepted: %v", err)
		}
	})

	t.Run("payload budget", func(t *testing.T) {
		_, config, payload := newMaterializationFixture(t)
		requestBytes, _ := os.ReadFile(config.RequestPath)
		var request EvidencePackMaterializationRequest
		if err := decodeStrictCanonical(requestBytes, &request); err != nil {
			t.Fatal(err)
		}
		request.Budgets.MaximumUniquePayloadBytes = int64(len(payload) - 1)
		refreshMaterializationRequestIdentity(&request)
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "payload byte budget") {
			t.Fatalf("payload byte budget was bypassed: %v", err)
		}
	})

	t.Run("trust root mismatch", func(t *testing.T) {
		fixture, config, _ := newMaterializationFixture(t)
		otherKey := generateReviewKey(t, fixture.root, "materialize-wrong-key")
		writeAllowedSigners(t, config.ExternalAllowedSignersPath, "tel-reviewer", otherKey+".pub")
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "trust binding") {
			t.Fatalf("wrong external trust root was accepted: %v", err)
		}
	})

	t.Run("request identity", func(t *testing.T) {
		_, config, _ := newMaterializationFixture(t)
		requestBytes, _ := os.ReadFile(config.RequestPath)
		var request EvidencePackMaterializationRequest
		if err := decodeStrictCanonical(requestBytes, &request); err != nil {
			t.Fatal(err)
		}
		request.MaterializedAt = "2026-07-16T12:31:00Z"
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "immutable identity") {
			t.Fatalf("mutated materialization request was accepted: %v", err)
		}
	})

	t.Run("selector query preimage", func(t *testing.T) {
		_, config, _ := newMaterializationFixture(t)
		requestBytes, _ := os.ReadFile(config.RequestPath)
		var request EvidencePackMaterializationRequest
		if err := decodeStrictCanonical(requestBytes, &request); err != nil {
			t.Fatal(err)
		}
		request.SelectorQueries[0].Query = "different query"
		request.SelectorQueries[0].QuerySHA256 = digestBytes([]byte(request.SelectorQueries[0].Query))
		refreshMaterializationRequestIdentity(&request)
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "query does not match") {
			t.Fatalf("unreviewed selector query was accepted: %v", err)
		}
	})

	t.Run("requested status CAS", func(t *testing.T) {
		_, config, _ := newMaterializationFixture(t)
		requestBytes, _ := os.ReadFile(config.RequestPath)
		var request EvidencePackMaterializationRequest
		if err := decodeStrictCanonical(requestBytes, &request); err != nil {
			t.Fatal(err)
		}
		pointer := "retrieval-pointer:sha256:" + strings.Repeat("8", 64)
		request.ExpectedRetrievalStatus.PointerID = &pointer
		refreshMaterializationRequestIdentity(&request)
		writeMaterializationRequest(t, config.RequestPath, request)
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "does not match the materialization request") {
			t.Fatalf("unexpected retrieval status was accepted: %v", err)
		}
	})

	t.Run("current query pointer mismatch", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			mutateCurrent: func(response *currentRetrievalResponse) {
				response.PointerID = "retrieval-pointer:sha256:" + strings.Repeat("7", 64)
			},
		})
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "does not match the requested generation-status") {
			t.Fatalf("current query from another pointer was accepted: %v", err)
		}
	})

	t.Run("current result differs", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			mutateCurrent: func(response *currentRetrievalResponse) {
				response.Results[0].Evidence.SpanID = "evidence-span:sha256:" + strings.Repeat("6", 64)
			},
		})
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "is not an exact result") {
			t.Fatalf("source link absent from current retrieval was accepted: %v", err)
		}
	})

	t.Run("status unavailable", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			mutateInitialStatus: func(status *EvidencePackGenerationStatus) {
				*status = EvidencePackGenerationStatus{State: "backend_unavailable", ErrorCode: "pointer-invalid"}
			},
		})
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "generation-status response contract violation") {
			t.Fatalf("unavailable generation status was accepted: %v", err)
		}
	})

	t.Run("status changes before commit", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			mutateFinalStatus: func(status *EvidencePackGenerationStatus) {
				pointer := "retrieval-pointer:sha256:" + strings.Repeat("5", 64)
				status.PointerID = &pointer
				status.Revision++
			},
		})
		if _, err := MaterializeEvidencePack(config); err == nil || !strings.Contains(err.Error(), "changed during materialization") {
			t.Fatalf("generation change during materialization was accepted: %v", err)
		}
	})
}

// TestEvidencePackConcurrentCASReuse checks that concurrent materializations of the same request
// return one pack ID and path.
func TestEvidencePackConcurrentCASReuse(t *testing.T) {
	requireMappedRoot(t)
	_, config, _ := newMaterializationFixture(t)
	const workers = 8
	results := make([]MaterializeResult, workers)
	errorsByWorker := make([]error, workers)
	var group sync.WaitGroup
	for index := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			results[index], errorsByWorker[index] = MaterializeEvidencePack(config)
		}()
	}
	group.Wait()
	for index, err := range errorsByWorker {
		if err != nil {
			t.Fatalf("concurrent materializer %d failed: %v", index, err)
		}
		if results[index].PackPath != results[0].PackPath || results[index].Pack.PackID != results[0].Pack.PackID {
			t.Fatalf("concurrent materializer %d did not reuse one CAS object", index)
		}
	}
}

// TestNormalizedEvidenceManifestRejectsNonPartition checks that recomputing a manifest's identity
// cannot make a gap at the start of its byte spans valid.
func TestNormalizedEvidenceManifestRejectsNonPartition(t *testing.T) {
	requireMappedRoot(t)
	_, config, _ := newMaterializationFixture(t)
	manifestBytes, err := os.ReadFile(config.TaskManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var taskManifest TaskEvidenceManifest
	if err := decodeStrictCanonical(manifestBytes, &taskManifest); err != nil {
		t.Fatal(err)
	}
	evidenceHash := strings.TrimPrefix(taskManifest.EvidenceGeneration, "evidence-manifest:")
	evidencePath, err := immutableObjectPath(config.EvidenceStoreRoot, "evidence-manifests", evidenceHash, ".json")
	if err != nil {
		t.Fatal(err)
	}
	evidenceBytes, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	var evidence normalizedEvidenceManifest
	if err := decodeStrictCanonical(evidenceBytes, &evidence); err != nil {
		t.Fatal(err)
	}
	evidence.Files[0].Spans[0].RawByteStart = 1
	coreBytes, err := json.Marshal(evidence.normalizedEvidenceManifestCore)
	if err != nil {
		t.Fatal(err)
	}
	evidence.ManifestPayloadSHA256 = digestBytes(coreBytes)
	evidence.ManifestID = "evidence-manifest:" + evidence.ManifestPayloadSHA256
	if _, err := validateNormalizedEvidenceManifest(evidence); err == nil || !strings.Contains(err.Error(), "span contract") {
		t.Fatalf("non-partitioned normalized evidence was accepted: %v", err)
	}
}

type materializationFixtureOptions struct {
	mutateCurrent       func(*currentRetrievalResponse)
	mutateInitialStatus func(*EvidencePackGenerationStatus)
	mutateFinalStatus   func(*EvidencePackGenerationStatus)
	mutateReviewReceipt func(*ReviewReceipt)
	materializedAt      string
	automaticReview     bool
	automaticIssuer     bool
}

func newMaterializationFixture(t *testing.T) (*testFixture, MaterializeConfig, []byte) {
	return newMaterializationFixtureWith(t, materializationFixtureOptions{})
}

func newMaterializationFixtureWith(t *testing.T, options materializationFixtureOptions) (*testFixture, MaterializeConfig, []byte) {
	t.Helper()
	fixture := newFixture(t, nil)
	payload := []byte("Argo CD reconciles the requested application state.\n")
	hit, evidenceID := writeNormalizedEvidenceFixture(t, fixture.config.EvidenceStoreRoot, payload)
	candidateID := "retrieval-candidate:sha256:" + strings.Repeat("a", 64)
	candidateResponse := response("ok", "fresh", []retrievalHit{hit})
	candidateResponse.CandidateManifestID = candidateID
	status := testGenerationStatus()
	currentResponse := testCurrentResponse(status, candidateID, hit)
	if options.mutateCurrent != nil {
		options.mutateCurrent(&currentResponse)
	}
	initialStatus := status
	if options.mutateInitialStatus != nil {
		options.mutateInitialStatus(&initialStatus)
	}
	var finalStatus *EvidencePackGenerationStatus
	statusCounterPath := ""
	if options.mutateFinalStatus != nil {
		final := status
		options.mutateFinalStatus(&final)
		finalStatus = &final
		statusCounterPath = filepath.Join(fixture.root, "generation-status-counter")
	}
	fixture.writeExecutable(materializationRouterScript(t, candidateResponse, currentResponse, initialStatus, finalStatus, statusCounterPath))
	request := fixture.request("decision", []EvidenceSelector{selector("selector-1", "argo sync", true)})
	request.EvidenceGeneration = evidenceID
	refreshRequestIdentity(&request)
	fixture.writeRequest(request)
	var automaticPolicyTrust string
	var automaticIssuerLedger string
	if options.automaticReview {
		candidate, err := Compile(fixture.config)
		if err != nil {
			t.Fatal(err)
		}
		if options.automaticIssuer {
			automaticPolicyTrust, automaticIssuerLedger = configureAutomaticIssuedReview(t, fixture, request, candidate)
		} else {
			automaticPolicyTrust = configureAutomaticAcceptedReview(t, fixture, request, candidate)
		}
	} else {
		configureAcceptedReview(t, fixture, request, nil, options.mutateReviewReceipt)
	}
	compiled, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(compiled.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	materializedAt := options.materializedAt
	if materializedAt == "" {
		materializedAt = "2026-07-16T12:30:00Z"
	}
	materialization := materializationRequest(compiled.Manifest, digestBytes(manifestBytes), materializedAt, status)
	materializationPath := filepath.Join(fixture.root, "evidence-pack-request.json")
	writeMaterializationRequest(t, materializationPath, materialization)
	retrievalState := filepath.Join(fixture.root, "retrieval-state")
	if err := os.Mkdir(retrievalState, 0o755); err != nil {
		t.Fatal(err)
	}
	config := MaterializeConfig{
		RequestPath: materializationPath, TaskManifestPath: compiled.ManifestPath,
		TaskManifestDocumentSHA256:                   digestBytes(manifestBytes),
		TaskManifestStoreRoot:                        fixture.config.OutputStoreRoot,
		RetrievalExecutablePath:                      fixture.config.RetrievalExecutablePath,
		RetrievalExecutableSHA256:                    fixture.config.RetrievalExecutableSHA256,
		RetrievalStoreRoot:                           fixture.config.RetrievalStoreRoot,
		RetrievalStateRoot:                           retrievalState,
		EvidenceStoreRoot:                            fixture.config.EvidenceStoreRoot,
		AdmissionPolicyPath:                          fixture.config.AdmissionPolicyPath,
		AdmissionPolicySHA256:                        fixture.config.AdmissionPolicySHA256,
		OutputStoreRoot:                              fixture.config.OutputStoreRoot,
		ExternalAllowedSignersPath:                   fixture.config.AllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath:       automaticPolicyTrust,
		ExternalAutomaticReviewLedgerStoreRoot:       fixture.config.AutomaticReviewLedgerStoreRoot,
		ExternalAutomaticReviewIssuerLedgerStoreRoot: automaticIssuerLedger,
	}
	if options.automaticReview {
		configureEmptyAutomaticRevocationProjection(t, fixture, &config, materializedAt)
	}
	return fixture, config, payload
}

func configureEmptyAutomaticRevocationProjection(t *testing.T, fixture *testFixture,
	config *MaterializeConfig, materializedAt string) {
	t.Helper()
	at, err := parseCanonicalUTC(materializedAt)
	if err != nil {
		t.Fatal(err)
	}
	revocationKey := generateReviewKey(t, fixture.root, "materialize-revocation-key")
	revocationPolicy := filepath.Join(fixture.root, "materialize-revocation.allowed_signers")
	writeAllowedSigners(t, revocationPolicy, "tel-revocation", revocationKey+".pub")
	generationKey := generateReviewKey(t, fixture.root, "materialize-generation-key")
	generationPolicy := filepath.Join(fixture.root, "materialize-generation.allowed_signers")
	writeAllowedSigners(t, generationPolicy, "tel-generation", generationKey+".pub")
	pointerKey := generateReviewKey(t, fixture.root, "materialize-pointer-key")
	pointerPolicy := filepath.Join(fixture.root, "materialize-pointer.allowed_signers")
	writeAllowedSigners(t, pointerPolicy, "tel-pointer", pointerKey+".pub")
	stateRoot := filepath.Join(fixture.root, "materialize-revocation-state")

	generatedAt := at.Add(-10 * time.Minute).Format("2006-01-02T15:04:05Z")
	expiresAt := at.Add(6 * time.Hour).Format("2006-01-02T15:04:05Z")
	generation, err := PrepareGlobalRevocationGeneration(PrepareGlobalRevocationGenerationConfig{
		TaskManifestStoreRoot: fixture.config.OutputStoreRoot, OutputStoreRoot: fixture.config.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:       fixture.config.AllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   revocationPolicy,
		ExternalGenerationAllowedSignersPath:   generationPolicy,
		Issuer:                                 "tel-generation", GeneratedAt: generatedAt, ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	generationSignature := signFixtureDocument(t, fixture.root, generationKey, generation.GenerationPath,
		revocationGenerationSignatureNamespace, "materialize-generation-signature")
	registration, err := RegisterGlobalRevocationGeneration(RegisterGlobalRevocationGenerationConfig{
		GenerationPath: generation.GenerationPath, GenerationDocumentSHA256: generation.GenerationDocumentSHA256,
		SignaturePath: generationSignature, TaskManifestStoreRoot: fixture.config.OutputStoreRoot,
		OutputStoreRoot:                        fixture.config.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:       fixture.config.AllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   revocationPolicy,
		ExternalGenerationAllowedSignersPath:   generationPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	pointer, err := PrepareGlobalRevocationPointer(PrepareGlobalRevocationPointerConfig{
		RegistrationPath:           registration.RegistrationPath,
		RegistrationDocumentSHA256: registration.RegistrationDocumentSHA256,
		TaskManifestStoreRoot:      fixture.config.OutputStoreRoot, OutputStoreRoot: fixture.config.OutputStoreRoot,
		StateRoot: stateRoot, ExternalReviewAllowedSignersPath: fixture.config.AllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   revocationPolicy,
		ExternalGenerationAllowedSignersPath:   generationPolicy,
		ExternalPointerAllowedSignersPath:      pointerPolicy, Actor: "tel-pointer", Decision: "bootstrap",
		UpdatedAt: at.Add(-9 * time.Minute).Format("2006-01-02T15:04:05Z"), ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	pointerSignature := signFixtureDocument(t, fixture.root, pointerKey, pointer.PointerPath,
		revocationPointerSignatureNamespace, "materialize-pointer-signature")
	if _, err := ApplyGlobalRevocationPointer(ApplyGlobalRevocationPointerConfig{
		PointerPath: pointer.PointerPath, PointerDocumentSHA256: pointer.PointerDocumentSHA256,
		SignaturePath: pointerSignature, TaskManifestStoreRoot: fixture.config.OutputStoreRoot,
		OutputStoreRoot: fixture.config.OutputStoreRoot, StateRoot: stateRoot,
		ExternalReviewAllowedSignersPath:       fixture.config.AllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   revocationPolicy,
		ExternalGenerationAllowedSignersPath:   generationPolicy,
		ExternalPointerAllowedSignersPath:      pointerPolicy,
	}); err != nil {
		t.Fatal(err)
	}
	config.RevocationOutputStoreRoot = fixture.config.OutputStoreRoot
	config.RevocationStateRoot = stateRoot
	config.ExternalRevocationAllowedSignersPath = revocationPolicy
	config.ExternalGenerationAllowedSignersPath = generationPolicy
	config.ExternalPointerAllowedSignersPath = pointerPolicy
}

func revokeAutomaticMaterializationFixture(t *testing.T, fixture *testFixture, config MaterializeConfig,
	effectiveAt, issuedAt, generatedAt, pointerAt string) {
	t.Helper()
	statement, err := PreparePostReviewRevocation(PrepareRevocationConfig{
		TaskManifestPath: config.TaskManifestPath, TaskManifestDocumentSHA256: config.TaskManifestDocumentSHA256,
		TaskManifestStoreRoot: config.TaskManifestStoreRoot, OutputStoreRoot: config.RevocationOutputStoreRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		Issuer:                                 "tel-revocation", ReasonCode: "operator_revoked", EffectiveAt: effectiveAt,
		IssuedAt: issuedAt, AuthorizationExpiresAt: "2026-07-16T18:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := signFixtureDocument(t, fixture.root, filepath.Join(fixture.root, "materialize-revocation-key"),
		statement.StatementPath, revocationSignatureNamespace, "materialize-revocation-signature")
	if _, err := RegisterPostReviewRevocation(RegisterRevocationConfig{
		StatementPath: statement.StatementPath, StatementDocumentSHA256: statement.StatementDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: config.TaskManifestStoreRoot,
		OutputStoreRoot:                        config.RevocationOutputStoreRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
	}); err != nil {
		t.Fatal(err)
	}
	status, err := ReadGlobalRevocationStatus(GlobalRevocationStatusConfig{
		TaskManifestStoreRoot: config.TaskManifestStoreRoot, OutputStoreRoot: config.RevocationOutputStoreRoot,
		StateRoot: config.RevocationStateRoot, ExternalReviewAllowedSignersPath: config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath, AsOf: configMaterializedAt(t, config),
	})
	if err != nil {
		t.Fatal(err)
	}
	baseHash := "sha256:" + strings.TrimPrefix(status.CurrentGenerationID, "task-evidence-revocation-generation:")
	basePath, err := immutableObjectPath(config.RevocationOutputStoreRoot,
		globalRevocationGenerationCollection, baseHash, ".json")
	if err != nil {
		t.Fatal(err)
	}
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	generation, err := PrepareGlobalRevocationGeneration(PrepareGlobalRevocationGenerationConfig{
		TaskManifestStoreRoot: config.TaskManifestStoreRoot, OutputStoreRoot: config.RevocationOutputStoreRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		Issuer:                                 "tel-generation", GeneratedAt: generatedAt, ExpiresAt: "2026-07-16T18:00:00Z",
		BaseGenerationPath: basePath, BaseGenerationDocumentSHA256: digestBytes(baseBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	generationSignature := signFixtureDocument(t, fixture.root, filepath.Join(fixture.root, "materialize-generation-key"),
		generation.GenerationPath, revocationGenerationSignatureNamespace, "materialize-revoked-generation-signature")
	registration, err := RegisterGlobalRevocationGeneration(RegisterGlobalRevocationGenerationConfig{
		GenerationPath: generation.GenerationPath, GenerationDocumentSHA256: generation.GenerationDocumentSHA256,
		SignaturePath: generationSignature, TaskManifestStoreRoot: config.TaskManifestStoreRoot,
		OutputStoreRoot:                        config.RevocationOutputStoreRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	pointer, err := PrepareGlobalRevocationPointer(PrepareGlobalRevocationPointerConfig{
		RegistrationPath:           registration.RegistrationPath,
		RegistrationDocumentSHA256: registration.RegistrationDocumentSHA256,
		TaskManifestStoreRoot:      config.TaskManifestStoreRoot, OutputStoreRoot: config.RevocationOutputStoreRoot,
		StateRoot: config.RevocationStateRoot, ExternalReviewAllowedSignersPath: config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath,
		Actor:                                  "tel-pointer", Decision: "promote", UpdatedAt: pointerAt, ExpiresAt: "2026-07-16T17:30:00Z",
		ExpectPointerID: status.PointerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	pointerSignature := signFixtureDocument(t, fixture.root, filepath.Join(fixture.root, "materialize-pointer-key"),
		pointer.PointerPath, revocationPointerSignatureNamespace, "materialize-revoked-pointer-signature")
	if _, err := ApplyGlobalRevocationPointer(ApplyGlobalRevocationPointerConfig{
		PointerPath: pointer.PointerPath, PointerDocumentSHA256: pointer.PointerDocumentSHA256,
		SignaturePath: pointerSignature, TaskManifestStoreRoot: config.TaskManifestStoreRoot,
		OutputStoreRoot: config.RevocationOutputStoreRoot, StateRoot: config.RevocationStateRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath,
	}); err != nil {
		t.Fatal(err)
	}
}

func configMaterializedAt(t *testing.T, config MaterializeConfig) string {
	t.Helper()
	data, err := os.ReadFile(config.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	var request EvidencePackMaterializationRequest
	if err := decodeStrictCanonical(data, &request); err != nil {
		t.Fatal(err)
	}
	return request.MaterializedAt
}

func materializationRequest(manifest TaskEvidenceManifest, documentHash, materializedAt string, status EvidencePackGenerationStatus) EvidencePackMaterializationRequest {
	query := "argo sync"
	request := EvidencePackMaterializationRequest{EvidencePackMaterializationRequestCore: EvidencePackMaterializationRequestCore{
		SchemaVersion: schemaVersion, RequestKind: "evidence_pack_materialization_request",
		TaskEvidenceManifestID: manifest.ManifestID, TaskEvidenceManifestHash: manifest.ManifestHash,
		TaskEvidenceManifestDocumentSHA256: documentHash, MaterializedAt: materializedAt,
		MaterializationProfile: evidencePackProfile, SelectorIDs: []string{"selector-1"},
		SelectorQueries:         []EvidencePackSelectorQuery{{SelectorID: "selector-1", Query: query, QuerySHA256: digestBytes([]byte(query))}},
		SourceLinkIDs:           append([]string(nil), manifest.SourceLinkIDs...),
		ExpectedRetrievalStatus: status,
		Budgets: EvidencePackBudget{LatencyMilliseconds: 15_000, MaximumEvidenceItems: 8,
			MaximumUniquePayloadBytes: 1 << 20, MaximumPackManifestBytes: 1 << 20},
	}}
	refreshMaterializationRequestIdentity(&request)
	return request
}

func testGenerationStatus() EvidencePackGenerationStatus {
	currentID := "retrieval-generation:sha256:" + strings.Repeat("b", 64)
	currentHash := "sha256:" + strings.Repeat("c", 64)
	pointerID := "retrieval-pointer:sha256:" + strings.Repeat("d", 64)
	receiptID := "retrieval-receipt:sha256:" + strings.Repeat("e", 64)
	updatedAt := "2026-07-16T12:15:00Z"
	return EvidencePackGenerationStatus{
		State: "ok", CurrentGenerationID: &currentID, CurrentGenerationSHA256: &currentHash,
		PointerID: &pointerID, Revision: 1, TransitionReceiptID: &receiptID, UpdatedAt: &updatedAt,
	}
}

func testCurrentResponse(status EvidencePackGenerationStatus, candidateID string, hit retrievalHit) currentRetrievalResponse {
	hit.Excerpt = "A"
	hit.ExcerptTruncated = true
	return currentRetrievalResponse{
		State: "current", ResultState: "ok", AuthorityState: "evaluated_current", Profile: "lexical",
		ServingEligible: true, CurrentEligible: true, PointerID: *status.PointerID,
		PointerRevision: status.Revision, TransitionReceiptID: *status.TransitionReceiptID,
		CurrentGenerationID: *status.CurrentGenerationID, CurrentGenerationSHA256: *status.CurrentGenerationSHA256,
		GenerationCreatedAt: "2026-07-16T12:10:00Z",
		QualityReportID:     "retrieval-quality-report:sha256:" + strings.Repeat("f", 64),
		EvaluationDatasetID: "retrieval-evaluation-suite:sha256:" + strings.Repeat("1", 64),
		EvaluationMetricsID: "retrieval-evaluation-metrics:sha256:" + strings.Repeat("2", 64),
		CandidateManifestID: candidateID, FreshnessState: "fresh", QueryTerms: []string{"argo", "sync"},
		Results: []retrievalHit{hit},
	}
}

func materializationRouterScript(
	t *testing.T,
	candidate retrievalResponse,
	current currentRetrievalResponse,
	status EvidencePackGenerationStatus,
	finalStatus *EvidencePackGenerationStatus,
	statusCounterPath string,
) string {
	t.Helper()
	candidateBytes, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	currentBytes, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	statusBytes, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var builder strings.Builder
	builder.WriteString("#!/bin/sh\noperation=$1\ncase \"$operation\" in\n")
	builder.WriteString("  query) printf '%s\\n' '")
	builder.WriteString(shellSingleQuote(string(candidateBytes)))
	builder.WriteString("' ;;\n  current-query) [ \"$PATH\" = '/usr/bin:/bin' ] || exit 65; printf '%s\\n' '")
	builder.WriteString(shellSingleQuote(string(currentBytes)))
	builder.WriteString("' ;;\n  generation-status) [ \"$PATH\" = '/usr/bin:/bin' ] || exit 65; ")
	if finalStatus == nil {
		builder.WriteString("printf '%s\\n' '")
		builder.WriteString(shellSingleQuote(string(statusBytes)))
		builder.WriteString("' ;;\n")
	} else {
		finalBytes, marshalErr := json.Marshal(*finalStatus)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		builder.WriteString("if [ -f '")
		builder.WriteString(shellSingleQuote(statusCounterPath))
		builder.WriteString("' ]; then printf '%s\\n' '")
		builder.WriteString(shellSingleQuote(string(finalBytes)))
		builder.WriteString("'; else : > '")
		builder.WriteString(shellSingleQuote(statusCounterPath))
		builder.WriteString("'; printf '%s\\n' '")
		builder.WriteString(shellSingleQuote(string(statusBytes)))
		builder.WriteString("'; fi ;;\n")
	}
	builder.WriteString("  *) exit 64 ;;\nesac\n")
	return builder.String()
}

func refreshMaterializationRequestIdentity(request *EvidencePackMaterializationRequest) {
	core, _ := json.Marshal(request.EvidencePackMaterializationRequestCore)
	request.MaterializationRequestPayloadSHA256 = digestBytes(core)
	request.MaterializationRequestID = "evidence-pack-request:" + strings.TrimPrefix(request.MaterializationRequestPayloadSHA256, "sha256:")
}

func writeMaterializationRequest(t *testing.T, destination string, request EvidencePackMaterializationRequest) {
	t.Helper()
	data, err := marshalDocument(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeNormalizedEvidenceFixture(t *testing.T, storeRoot string, payload []byte) (retrievalHit, string) {
	t.Helper()
	trustCore := normalizedTrustEnvelopeCore{
		SchemaVersion: schemaVersion, EnvelopeKind: "untrusted_evidence_content",
		ProfileVersion: "untrusted-evidence-envelope@1.0.0", ContentClass: "untrusted_source_data",
		InstructionPolicy: "forbidden", ExecutionPolicy: "never", ToolPolicy: "never", InterpretationPolicy: "evidence_only",
	}
	trustCoreBytes, _ := json.Marshal(trustCore)
	trustHash := digestBytes(trustCoreBytes)
	trust := normalizedTrustEnvelope{EnvelopeID: "trust-envelope:" + trustHash, EnvelopePayloadSHA256: trustHash, normalizedTrustEnvelopeCore: trustCore}
	payloadHash := digestBytes(payload)
	rawHash := payloadHash
	inputManifestID := "snapshot-manifest:sha256:" + strings.Repeat("5", 64)
	file := normalizedEvidenceFile{
		RelativePath: "docs/operator-manual.md", MediaType: "text/markdown", RawSHA256: rawHash,
		RawBlobID: "raw:" + rawHash, RawObjectPath: rawPayloadPath(rawHash), RawByteSize: int64(len(payload)),
		SnapshotID: "snapshot:test", SourceID: "source:argocd", ComponentID: "component:argocd",
		ComponentVersionID: "version:argocd:3.4.5", ChannelID: "channel:official-docs",
		ParserVersion: "markdown-atx-fence-scanner@1.0.0", ProfileVersion: "faithful-utf8-markdown-sections@1.0.0",
		TrustEnvelopeID: trust.EnvelopeID,
	}
	file.OccurrenceID = normalizedOccurrenceIdentity(inputManifestID, file)
	span := normalizedEvidenceSpan{
		Ordinal: 0, Kind: "markdown_section", HeadingBreadcrumb: []string{"Sync"}, RawByteStart: 0, RawByteEnd: int64(len(payload)),
		RawLineStart: 1, RawLineEnd: 1, PayloadSHA256: payloadHash, PayloadID: "normalized:" + payloadHash,
		ObjectPath: normalizedPayloadPath(payloadHash), ByteSize: int64(len(payload)), TrustEnvelopeID: trust.EnvelopeID,
	}
	span.SpanID = normalizedSpanIdentity(file, span)
	file.Spans = []normalizedEvidenceSpan{span}
	core := normalizedEvidenceManifestCore{
		SchemaVersion: schemaVersion, ManifestKind: "knowledge_evidence", State: "complete",
		InputManifestID:            inputManifestID,
		InputManifestPayloadSHA256: "sha256:" + strings.Repeat("5", 64), InputSnapshotID: file.SnapshotID,
		CompilerVersion: "knowledge-evidence@1.1.0", SourceProfileVersion: "source-profile@1.0.0",
		TrustEnvelope: trust, ObjectLayout: "normalized/sha256/<first-two>/<hex>", FileCount: 1,
		RawByteSize: file.RawByteSize, SpanCount: 1, LogicalOutputByteSize: int64(len(payload)),
		UniquePayloadCount: 1, UniquePayloadByteSize: int64(len(payload)), Files: []normalizedEvidenceFile{file},
	}
	coreBytes, _ := json.Marshal(core)
	manifestHash := digestBytes(coreBytes)
	manifest := normalizedEvidenceManifest{ManifestID: "evidence-manifest:" + manifestHash,
		ManifestPayloadSHA256: manifestHash, normalizedEvidenceManifestCore: core}
	manifestBytes, err := marshalDocument(manifest)
	if err != nil {
		t.Fatal(err)
	}
	payloadPath := filepath.Join(storeRoot, filepath.FromSlash(span.ObjectPath))
	if err := os.MkdirAll(filepath.Dir(payloadPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, payload, 0o444); err != nil {
		t.Fatal(err)
	}
	manifestPath, err := immutableObjectPath(storeRoot, "evidence-manifests", manifestHash, ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0o444); err != nil {
		t.Fatal(err)
	}
	retrieval := hit(span.SpanID, string(payload))
	retrieval.Evidence.OccurrenceID = file.OccurrenceID
	retrieval.Evidence.SnapshotManifestID = core.InputManifestID
	retrieval.Evidence.CanonicalSnapshotURI = normalizedCanonicalSnapshotURI(core.InputManifestID)
	retrieval.Evidence.EvidenceManifestID = manifest.ManifestID
	retrieval.Evidence.SnapshotID = file.SnapshotID
	retrieval.Evidence.RawSHA256 = file.RawSHA256
	retrieval.Evidence.PayloadSHA256 = span.PayloadSHA256
	retrieval.Evidence.PayloadObjectPath = span.ObjectPath
	retrieval.Evidence.PayloadByteSize = span.ByteSize
	retrieval.Evidence.TrustEnvelopeID = span.TrustEnvelopeID
	retrieval.Evidence.RawByteStart = span.RawByteStart
	retrieval.Evidence.RawByteEnd = span.RawByteEnd
	retrieval.Evidence.RawLineStart = span.RawLineStart
	retrieval.Evidence.RawLineEnd = span.RawLineEnd
	retrieval.Evidence.HeadingBreadcrumb = append([]string(nil), span.HeadingBreadcrumb...)
	retrieval.Evidence.FreshUntil = "2026-07-17T09:00:00Z"
	return retrieval, manifest.ManifestID
}
