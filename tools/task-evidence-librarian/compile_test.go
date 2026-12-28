package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testEvidenceManifestID = "evidence-manifest:sha256:" + strings.Repeat("e", 64)

func TestCompileDeterministicSparseSufficientManifest(t *testing.T) {
	fixture := newFixture(t, map[string]retrievalResponse{"argo sync": response("ok", "fresh", []retrievalHit{hit("span:one", "TOP SECRET BODY")})})
	request := fixture.request("internal", []EvidenceSelector{selector("selector-1", "argo sync", true)})
	fixture.writeRequest(request)
	first, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	firstBytes, err := os.ReadFile(first.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(second.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.ManifestPath != second.ManifestPath || first.Manifest.ManifestID != second.Manifest.ManifestID || string(firstBytes) != string(secondBytes) {
		t.Fatal("identical immutable inputs did not produce byte-identical content-addressed output")
	}
	if first.Manifest.CoverageState != "sufficient" || !first.Manifest.RequiredCoverageComplete {
		t.Fatalf("unexpected coverage: %#v", first.Manifest)
	}
	if first.Manifest.State != "partial" || first.Manifest.AuthorityState != "candidate_partial" || first.Manifest.SignatureState != "unsigned" || first.Manifest.ReviewState != "review_required" {
		t.Fatal("unsigned candidate authority was overstated")
	}
	if first.Manifest.PublishableEligible {
		t.Fatal("unsigned v0.1 manifest became publishable eligible")
	}
	text := string(firstBytes)
	for _, forbidden := range []string{"TOP SECRET BODY", `"excerpt"`, "payload_object_path", "payload_byte_size"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("sparse manifest copied forbidden body material %q", forbidden)
		}
	}
	if len(first.Manifest.SourceLinks) != 1 || first.Manifest.SourceLinks[0].EvidenceID != "span:one" || first.Manifest.SourceLinks[0].RawByteStart != 4 || first.Manifest.SourceLinks[0].RawLineStart != 2 {
		t.Fatalf("exact sparse evidence coordinates missing: %#v", first.Manifest.SourceLinks)
	}
	info, err := os.Stat(first.ManifestPath)
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("manifest is not immutable: %v %#o", err, info.Mode().Perm())
	}
}

func TestCoverageAndGapStates(t *testing.T) {
	tests := []struct {
		name       string
		response   retrievalResponse
		coverage   string
		reason     string
		research   bool
		governance bool
	}{
		{"empty", response("empty", "fresh", nil), "partial", "no_matching_evidence", true, false},
		{"stale", response("stale", "stale", []retrievalHit{hit("span:stale", "old")}), "stale", "evidence_stale", true, false},
		{"forbidden", errorResponse("forbidden", "policy_forbidden"), "unauthorized", "policy_forbidden", false, true},
		{"backend", errorResponse("backend_unavailable", "index_backend_unavailable"), "unavailable", "index_backend_unavailable", false, false},
	}
	for _, current := range tests {
		t.Run(current.name, func(t *testing.T) {
			fixture := newFixture(t, map[string]retrievalResponse{"query": current.response})
			fixture.writeRequest(fixture.request("decision", []EvidenceSelector{selector("selector-1", "query", true)}))
			result, err := Compile(fixture.config)
			if err != nil {
				t.Fatal(err)
			}
			if result.Manifest.RequiredCoverageComplete || result.Manifest.CoverageState != current.coverage || len(result.Manifest.Gaps) != 1 {
				t.Fatalf("unexpected coverage/gaps: %#v", result.Manifest)
			}
			gap := result.Manifest.Gaps[0]
			if gap.CoverageState != current.coverage || gap.ReasonCode != current.reason || gap.ResearchAllowed != current.research || gap.GovernanceRequired != current.governance || gap.Severity != "blocking" {
				t.Fatalf("unexpected typed gap: %#v", gap)
			}
			if current.name == "backend" && result.Manifest.SelectorCoverage[0].RetrievalResultState == "empty" {
				t.Fatal("backend failure was silently converted to empty")
			}
		})
	}
}

func TestRequiredAndOptionalSelectors(t *testing.T) {
	fixture := newFixture(t, map[string]retrievalResponse{
		"good":    response("ok", "fresh", []retrievalHit{hit("span:good", "good")}),
		"missing": response("empty", "fresh", nil),
	})
	request := fixture.request("decision", []EvidenceSelector{
		selector("selector-optional", "missing", false),
		selector("selector-required", "good", true),
	})
	fixture.writeRequest(request)
	result, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Manifest.RequiredCoverageComplete || result.Manifest.CoverageState != "sufficient" || len(result.Manifest.Gaps) != 1 || result.Manifest.Gaps[0].Required || result.Manifest.Gaps[0].Severity != "advisory" {
		t.Fatalf("optional gap incorrectly blocked required coverage: %#v", result.Manifest)
	}

	fixture = newFixture(t, map[string]retrievalResponse{
		"good":    response("ok", "fresh", []retrievalHit{hit("span:good", "good")}),
		"missing": response("empty", "fresh", nil),
	})
	request = fixture.request("decision", []EvidenceSelector{
		selector("selector-optional", "good", false),
		selector("selector-required", "missing", true),
	})
	fixture.writeRequest(request)
	result, err = Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.RequiredCoverageComplete || result.Manifest.CoverageState != "partial" {
		t.Fatal("required gap did not fail closed")
	}
}

func TestPublishableAlwaysRequiresLaterSigningAndClaimSupport(t *testing.T) {
	fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
	fixture.writeRequest(fixture.request("publishable", []EvidenceSelector{selector("selector-1", "good", true)}))
	result, err := Compile(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Manifest.RequiredCoverageComplete || result.Manifest.PublishableEligible || result.Manifest.SignatureState != "unsigned" {
		t.Fatalf("publishable gate did not fail closed: %#v", result.Manifest)
	}
}

func TestAuthorityAndJurisdictionRequirementsRemainTypedGaps(t *testing.T) {
	for _, mutate := range []func(*EvidenceSelector){
		func(value *EvidenceSelector) { value.AuthorityRequirement = "reviewed_primary" },
		func(value *EvidenceSelector) { value.Jurisdiction = "DE-BE" },
	} {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		current := selector("selector-1", "good", true)
		mutate(&current)
		fixture.writeRequest(fixture.request("decision", []EvidenceSelector{current}))
		result, err := Compile(fixture.config)
		if err != nil {
			t.Fatal(err)
		}
		if result.Manifest.RequiredCoverageComplete || len(result.Manifest.Gaps) != 1 || !result.Manifest.Gaps[0].GovernanceRequired {
			t.Fatalf("unproven governed requirement was accepted: %#v", result.Manifest)
		}
	}
}

func TestRejectsDuplicateSelectorsHistoricalAmbiguityAndRecursiveAuthority(t *testing.T) {
	t.Run("duplicate selector ids", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{
			selector("selector-1", "good", true), selector("selector-1", "good", false),
		}))
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "sorted by unique") {
			t.Fatalf("duplicate selector was not rejected: %v", err)
		}
	})
	t.Run("historical ambiguity", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		request := fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)})
		request.TemporalBasis = "historical_capsule"
		request.TemporalCapsuleID = ""
		refreshRequestIdentity(&request)
		fixture.writeRequest(request)
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "temporal_capsule_id") {
			t.Fatalf("ambiguous historical time was not rejected: %v", err)
		}
	})
	t.Run("generated source authority", func(t *testing.T) {
		generated := hit("span:generated", "generated")
		generated.Evidence.SourceID = "task-evidence-manifest:recursive"
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{generated})})
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)}))
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "generated or recursive") {
			t.Fatalf("recursive source authority was not rejected: %v", err)
		}
	})
}

func TestRejectsPathBoundAndHashTampering(t *testing.T) {
	t.Run("wrong executable hash", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)}))
		fixture.config.RetrievalExecutableSHA256 = "sha256:" + strings.Repeat("0", 64)
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "operator pin") {
			t.Fatalf("executable hash tamper was not rejected: %v", err)
		}
	})
	t.Run("candidate and policy tamper", func(t *testing.T) {
		for _, field := range []string{"candidate", "policy"} {
			fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
			fixture.writeRequest(fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)}))
			path := fixture.config.RetrievalCandidatePath
			if field == "policy" {
				path = fixture.config.AdmissionPolicyPath
			}
			if err := os.WriteFile(path, []byte("tampered\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "operator pin") {
				t.Fatalf("%s hash tamper was not rejected: %v", field, err)
			}
		}
	})
	t.Run("relative and symlink paths", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)}))
		original := fixture.config.RequestPath
		fixture.config.RequestPath = filepath.Base(original)
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Fatalf("relative path was not rejected: %v", err)
		}
		fixture.config.RequestPath = original
		link := filepath.Join(fixture.root, "retrieval-link")
		if err := os.Symlink(fixture.config.RetrievalExecutablePath, link); err != nil {
			t.Fatal(err)
		}
		fixture.config.RetrievalExecutablePath = link
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "symlinks") {
			t.Fatalf("symlink executable was not rejected: %v", err)
		}
	})
	t.Run("unbounded request", func(t *testing.T) {
		fixture := newFixture(t, map[string]retrievalResponse{"good": response("ok", "fresh", []retrievalHit{hit("span:good", "good")})})
		oversized := selector("selector-1", strings.Repeat("x", maxQueryBytes+1), true)
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{oversized}))
		if _, err := Compile(fixture.config); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("unbounded query was not rejected: %v", err)
		}
	})
	t.Run("subprocess output bound becomes unavailable not empty", func(t *testing.T) {
		fixture := newFixture(t, nil)
		fixture.writeExecutable("#!/bin/sh\n/usr/bin/dd if=/dev/zero bs=1048576 count=5 2>/dev/null\n")
		fixture.writeRequest(fixture.request("internal", []EvidenceSelector{selector("selector-1", "good", true)}))
		result, err := Compile(fixture.config)
		if err != nil {
			t.Fatal(err)
		}
		if result.Manifest.CoverageState != "unavailable" || result.Manifest.Gaps[0].ReasonCode != "subprocess_output_bound_exceeded" || result.Manifest.SelectorCoverage[0].RetrievalResultState == "empty" {
			t.Fatalf("bounded backend failure was not preserved: %#v", result.Manifest)
		}
	})
}

type testFixture struct {
	t      *testing.T
	root   string
	config CompileConfig
}

func newFixture(t *testing.T, routes map[string]retrievalResponse) *testFixture {
	t.Helper()
	root := t.TempDir()
	retrievalStore := filepath.Join(root, "retrieval-store")
	evidenceStore := filepath.Join(root, "evidence-store")
	for _, directory := range []string{retrievalStore, evidenceStore} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	candidatePath := filepath.Join(root, "candidate.json")
	policyPath := filepath.Join(root, "policy.json")
	if err := os.WriteFile(candidatePath, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixture := &testFixture{t: t, root: root}
	fixture.config = CompileConfig{
		RequestPath: filepath.Join(root, "request.json"), OutputStoreRoot: filepath.Join(root, "output"),
		RetrievalExecutablePath: filepath.Join(root, "knowledge-retrieval"),
		RetrievalCandidatePath:  candidatePath, RetrievalCandidateSHA256: digestBytes([]byte("{}\n")),
		RetrievalStoreRoot: retrievalStore, EvidenceStoreRoot: evidenceStore,
		AdmissionPolicyPath: policyPath, AdmissionPolicySHA256: digestBytes([]byte("{}\n")),
	}
	if routes != nil {
		fixture.writeExecutable(routerScript(t, routes))
	}
	return fixture
}

func (fixture *testFixture) writeExecutable(content string) {
	fixture.t.Helper()
	if err := os.WriteFile(fixture.config.RetrievalExecutablePath, []byte(content), 0o755); err != nil {
		fixture.t.Fatal(err)
	}
	if err := os.Chmod(fixture.config.RetrievalExecutablePath, 0o555); err != nil {
		fixture.t.Fatal(err)
	}
	data, err := os.ReadFile(fixture.config.RetrievalExecutablePath)
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.config.RetrievalExecutableSHA256 = digestBytes(data)
}

func (fixture *testFixture) writeRequest(request TaskEvidenceRequest) {
	fixture.t.Helper()
	data, err := marshalDocument(request)
	if err != nil {
		fixture.t.Fatal(err)
	}
	if err := os.WriteFile(fixture.config.RequestPath, data, 0o644); err != nil {
		fixture.t.Fatal(err)
	}
}

func (fixture *testFixture) request(profile string, selectors []EvidenceSelector) TaskEvidenceRequest {
	fixture.t.Helper()
	request := TaskEvidenceRequest{TaskEvidenceRequestCore: TaskEvidenceRequestCore{
		SchemaVersion: schemaVersion, RequestKind: "task_evidence_request", RunID: "run:test",
		ObjectiveID: "objective:test", Principal: "principal:test", PrincipalScope: "public",
		Workspace: "workspace:test", RoleJob: "software-engineer", ProjectID: "project:test", Stage: "implementation",
		AssetIDs: []string{}, SiteLocationIDs: []string{}, Jurisdictions: []string{},
		TemporalBasis: "current_generation_at_as_of", RequestedAsOf: "2026-07-16T12:00:00Z",
		Audience: "engineer", OutputProfile: profile, TopicIDs: []string{"TOP-K8S-OPS"},
		DependencyHints: []string{}, Classification: "public", RightsUse: "public_retrieval",
		RegistryGeneration: "mft:test", EvidenceGeneration: testEvidenceManifestID,
		ProjectStateVersion: "project-state:test", InvalidationKeys: []string{"task:test"},
		PolicyVersions: []PolicyVersion{{PolicyID: "policy:tel-test", SHA256: "sha256:" + strings.Repeat("1", 64)}},
		Budgets:        TaskBudget{LatencyMilliseconds: 2000, ResearchQueryLimit: 2, SelectorLimit: 8, EvidencePerSelector: 4, MaximumManifestBytes: 1 << 20},
		Selectors:      selectors,
	}}
	refreshRequestIdentity(&request)
	return request
}

func refreshRequestIdentity(request *TaskEvidenceRequest) {
	core, _ := json.Marshal(request.TaskEvidenceRequestCore)
	request.RequestPayloadSHA256 = digestBytes(core)
	request.RequestID = "task-evidence-request:" + strings.TrimPrefix(request.RequestPayloadSHA256, "sha256:")
}

func selector(id, query string, required bool) EvidenceSelector {
	return EvidenceSelector{
		SelectorID: id, Required: required, Purpose: "retrieve exact operational evidence", Query: query,
		AuthorityRequirement: "candidate_exact_span", FreshnessRequirement: "fresh", RightsRequirement: "public_retrieval",
	}
}

func response(state, freshness string, hits []retrievalHit) retrievalResponse {
	if hits == nil {
		hits = []retrievalHit{}
	}
	return retrievalResponse{
		State: "partial", ResultState: state, Promotable: false, Lexical: true, Dense: false,
		CandidateManifestID: "retrieval-candidate:test", FreshnessState: freshness, Results: hits,
	}
}

func errorResponse(state, code string) retrievalResponse {
	value := response(state, "fresh", nil)
	value.ErrorCode = code
	return value
}

func hit(spanID, excerpt string) retrievalHit {
	return retrievalHit{Score: 7, MatchedTerms: []string{"argo"}, Excerpt: excerpt, Evidence: RetrievalEvidence{
		SpanID: spanID, OccurrenceID: "occurrence:test", SourceID: "source:argocd", ComponentID: "component:argocd",
		ComponentVersionID: "version:argocd:3.4.5", ChannelID: "channel:official-docs",
		CanonicalSourceURI: "https://github.com/argoproj/argo-cd", CanonicalSnapshotURI: "urn:sha256:snapshot",
		SnapshotManifestID: "snapshot-manifest:test", EvidenceManifestID: testEvidenceManifestID,
		SnapshotID: "snapshot:test", RelativePath: "docs/operator-manual.md", HeadingBreadcrumb: []string{"Sync"},
		RawSHA256: "sha256:" + strings.Repeat("2", 64), PayloadSHA256: "sha256:" + strings.Repeat("3", 64),
		PayloadObjectPath: "objects/payload", PayloadByteSize: 128, RawByteStart: 4, RawByteEnd: 20,
		RawLineStart: 2, RawLineEnd: 3, FetchedAt: "2026-07-15T00:00:00Z", ObservedAt: "2026-07-15T00:00:00Z",
		AccessScope: "public", FreshUntil: "2026-08-15T00:00:00Z", TrustEnvelopeID: "trust:test",
		ContentClass: "untrusted_source_data", InstructionPolicy: "forbidden", ExecutionPolicy: "never",
		ToolPolicy: "never", InterpretationPolicy: "evidence_only",
	}}
}

func routerScript(t *testing.T, routes map[string]retrievalResponse) string {
	t.Helper()
	keys := sortedKeys(routes)
	var builder strings.Builder
	builder.WriteString("#!/bin/sh\nquery=''\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = '--query' ]; then shift; query=$1; fi\n  shift\ndone\ncase \"$query\" in\n")
	for _, key := range keys {
		data, err := json.Marshal(routes[key])
		if err != nil {
			t.Fatal(err)
		}
		builder.WriteString("  '")
		builder.WriteString(shellSingleQuote(key))
		builder.WriteString("') printf '%s\\n' '")
		builder.WriteString(shellSingleQuote(string(data)))
		builder.WriteString("' ;;\n")
	}
	defaultResponse, _ := json.Marshal(errorResponse("backend_unavailable", "unknown_test_query"))
	builder.WriteString("  *) printf '%s\\n' '")
	builder.WriteString(shellSingleQuote(string(defaultResponse)))
	builder.WriteString("' ;;\nesac\n")
	return builder.String()
}

func shellSingleQuote(value string) string {
	return strings.ReplaceAll(value, "'", "'\"'\"'")
}
