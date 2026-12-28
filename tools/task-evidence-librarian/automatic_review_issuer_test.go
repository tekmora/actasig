package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type automaticReviewIssuerFixture struct {
	base            *automaticReviewFixture
	issuerKey       string
	issuerTrust     string
	standing        AutomaticReviewIssuerPolicy
	standingPath    string
	standingHash    string
	intent          PrepareAutomaticReviewIntentResult
	config          AutomaticReviewPolicyIssuerConfig
	transactionTime time.Time
}

func newAutomaticReviewIssuerFixture(t *testing.T) *automaticReviewIssuerFixture {
	t.Helper()
	base := newAutomaticReviewFixture(t)
	issuerKey := generateReviewKey(t, base.fixture.root, "unattended-policy-issuer-key")
	issuerTrust := filepath.Join(base.fixture.root, "unattended-policy-issuer.allowed_signers")
	writeAllowedSigners(t, issuerTrust, automaticReviewPolicyIssuerPrincipal, issuerKey+".pub")
	issuerTrustBytes, _ := os.ReadFile(issuerTrust)
	issuerDigest, err := principalKeyDigest(issuerTrustBytes, automaticReviewPolicyIssuerPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	signerTrustBytes, _ := os.ReadFile(base.signerTrustPath)
	signerDigest, err := principalKeyDigest(signerTrustBytes, automaticReviewPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	standingCore := AutomaticReviewIssuerPolicyCore{
		SchemaVersion: schemaVersion, PolicyKind: automaticReviewIssuerPolicyKind, State: "accepted",
		ValidationProfile: automaticReviewIssuerValidationProfile,
		IssuerPrincipal:   automaticReviewPolicyIssuerPrincipal, IssuerKeySHA256: issuerDigest,
		ReceiptSignerPrincipal: automaticReviewPrincipal, ReceiptSignerKeySHA256: signerDigest,
		PolicySignatureNamespace:  automaticReviewPolicySignatureNamespace,
		ReceiptSignatureNamespace: reviewSignatureNamespace,
		EffectiveFrom:             "2026-07-16T12:00:00Z", EffectiveTo: "2026-07-16T15:00:00Z",
		MaximumReceiptValiditySeconds: 3600, MaximumDecisionLagSeconds: 600,
		MaximumIntentAgeSeconds: 600, MaximumFutureSkewSeconds: 5,
		CandidateManifestStoreRoot:       base.fixture.config.OutputStoreRoot,
		AllowedAdmissionPolicySHA256:     []string{base.candidate.AdmissionPolicySHA256},
		AllowedCompilerVersions:          []string{base.candidate.CompilerVersion},
		AllowedRetrievalExecutableSHA256: []string{base.candidate.RetrievalExecutableSHA256},
		AllowedRetrievalCandidateSHA256:  []string{base.candidate.RetrievalCandidateSHA256},
		AllowedRegistryGenerations:       []string{base.candidate.RegistryGeneration},
		AllowedEvidenceGenerations:       []string{base.candidate.EvidenceGeneration},
		AllowedPrincipalScopes:           []string{base.request.PrincipalScope}, AllowedStages: []string{base.request.Stage},
		AllowedClassifications: []string{base.request.Classification}, AllowedRightsUses: []string{base.request.RightsUse},
		AllowedOutputProfiles: []string{base.request.OutputProfile},
	}
	coreBytes, _ := marshalDocument(standingCore)
	corePath := filepath.Join(base.fixture.root, "standing-issuer-policy-core.json")
	if err := os.WriteFile(corePath, coreBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	standingResult, err := MaterializeAutomaticReviewIssuerPolicy(MaterializeAutomaticReviewIssuerPolicyConfig{
		PolicyCorePath: corePath, OutputStoreRoot: filepath.Join(base.fixture.root, "standing-issuer-policy-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := PrepareAutomaticReviewIntent(PrepareAutomaticReviewIntentConfig{
		RequestPath: base.fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(base.requestBytes),
		CandidateManifestPath:           base.signerConfig.CandidateManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(base.candidateBytes),
		OutputStoreRoot:                 filepath.Join(base.fixture.root, "automatic-review-intent-store"),
		ReviewedAt:                      "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &automaticReviewIssuerFixture{base: base, issuerKey: issuerKey, issuerTrust: issuerTrust,
		standing: standingResult.Policy, standingPath: standingResult.PolicyPath,
		standingHash: standingResult.PolicyDocumentSHA256, intent: intent,
		transactionTime: time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC),
		config: AutomaticReviewPolicyIssuerConfig{
			RequestPath: base.fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(base.requestBytes),
			CandidateManifestPath:           base.signerConfig.CandidateManifestPath,
			CandidateManifestDocumentSHA256: digestBytes(base.candidateBytes),
			ReviewOverlayPath:               intent.OverlayPath, ReviewOverlayDocumentSHA256: intent.OverlayDocumentSHA256,
			ReviewIntentPath: intent.IntentPath, ReviewIntentDocumentSHA256: intent.IntentDocumentSHA256,
			StandingIssuerPolicyPath:           standingResult.PolicyPath,
			StandingIssuerPolicyDocumentSHA256: standingResult.PolicyDocumentSHA256,
			IssuerAllowedSignersPath:           issuerTrust, IssuerPrivateKeyPath: issuerKey,
			ReceiptSignerAllowedSignersPath: base.signerTrustPath,
			OutputStoreRoot:                 filepath.Join(base.fixture.root, "automatic-review-issuer-ledger"),
		},
	}
}

func issuerSignerConfig(fixture *automaticReviewIssuerFixture, issued AutomaticReviewPolicyIssuerResult) AutomaticReviewSignerConfig {
	config := fixture.base.signerConfig
	config.ReviewOverlayPath = fixture.intent.OverlayPath
	config.ReviewOverlayDocumentSHA256 = fixture.intent.OverlayDocumentSHA256
	config.ReviewReceiptPath = issued.ReceiptPath
	config.ReviewReceiptDocumentSHA256 = issued.ReceiptDocumentSHA256
	config.ReviewPolicyPath = issued.PolicyPath
	config.ReviewPolicyDocumentSHA256 = issued.PolicyDocumentSHA256
	config.ReviewPolicySignaturePath = issued.PolicySignaturePath
	config.ReviewPolicyAllowedSignersPath = fixture.issuerTrust
	config.IssuerLedgerStoreRoot = fixture.config.OutputStoreRoot
	config.IssuerDecisionPath = issued.DecisionPath
	config.IssuerDecisionDocumentSHA256 = issued.DecisionDocumentSHA256
	config.OutputStoreRoot = filepath.Join(fixture.base.fixture.root, "issued-receipt-signer-ledger")
	return config
}

// TestAutomaticPolicyIssuerEndToEndUnattended checks that the signed policy binds its exact bytes
// and that receipt signing and compilation preserve the issuer and policy ancestry.
func TestAutomaticPolicyIssuerEndToEndUnattended(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	issued, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime)
	if err != nil {
		t.Fatal(err)
	}
	if issued.State != "accepted" || issued.Policy.PolicyReviewerPrincipal != automaticReviewPolicyIssuerPrincipal ||
		issued.Policy.IssuerPolicyID != fixture.standing.PolicyID ||
		issued.Policy.IssuerPolicyDocumentSHA256 != fixture.standingHash ||
		issued.Policy.SignerKeySHA256 == issued.Policy.PolicyReviewerKeySHA256 ||
		issued.Decision.State != "accepted" || issued.Decision.RelatedIntentID == "" {
		t.Fatalf("unattended issuer result is incomplete: %#v", issued)
	}
	policyBytes, _ := os.ReadFile(issued.PolicyPath)
	signature, _ := os.ReadFile(issued.PolicySignaturePath)
	issuerTrust, _ := os.ReadFile(fixture.issuerTrust)
	if err := verifyExactKeySSHSIG(policyBytes, signature, issuerTrust, automaticReviewPolicyIssuerPrincipal,
		automaticReviewPolicySignatureNamespace, issued.Policy.PolicyReviewerKeySHA256); err != nil {
		t.Fatalf("independent issued-policy verification failed: %v", err)
	}
	if err := verifyExactKeySSHSIG([]byte("arbitrary policy\n"), signature, issuerTrust,
		automaticReviewPolicyIssuerPrincipal, automaticReviewPolicySignatureNamespace,
		issued.Policy.PolicyReviewerKeySHA256); err == nil {
		t.Fatal("fixed-purpose issuer became an arbitrary payload signer")
	}

	signerConfig := issuerSignerConfig(fixture, issued)
	signed, err := automaticSignReviewAt(signerConfig, fixture.transactionTime.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if signed.Decision.IssuerDecisionID != issued.Decision.DecisionID ||
		signed.Decision.Inputs.IssuerDecisionDocumentSHA256 != issued.DecisionDocumentSHA256 ||
		!validDigest(signed.Decision.Inputs.IssuerLedgerAnchorSHA256) {
		t.Fatalf("receipt signer lost exact issuer ledger ancestry: %#v", signed.Decision)
	}

	config := &fixture.base.fixture.config
	config.ReviewOverlayPath = fixture.intent.OverlayPath
	config.ReviewReceiptPath = issued.ReceiptPath
	config.ReviewSignaturePath = signed.SignaturePath
	config.AllowedSignersPath = fixture.base.signerTrustPath
	config.ReviewPolicyPath = issued.PolicyPath
	config.ReviewPolicySignaturePath = issued.PolicySignaturePath
	config.ReviewPolicyAllowedSignersPath = fixture.issuerTrust
	config.AutomaticReviewLedgerStoreRoot = signerConfig.OutputStoreRoot
	config.AutomaticReviewDecisionPath = signed.DecisionPath
	config.AutomaticReviewDecisionSHA256 = signed.DecisionDocumentSHA256
	config.AutomaticReviewIssuerLedgerStoreRoot = fixture.config.OutputStoreRoot
	config.AutomaticReviewIssuerDecisionPath = issued.DecisionPath
	config.AutomaticReviewIssuerDecisionSHA256 = issued.DecisionDocumentSHA256
	compiled, err := Compile(*config)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.Manifest.ReviewAdmission == nil || compiled.Manifest.ReviewAdmission.ReviewPolicyID != issued.Policy.PolicyID {
		t.Fatal("compiled manifest lost automatically issued policy ancestry")
	}
}

// TestAutomaticPolicyIssuerRejectsSelfConsistentCandidateOutsidePinnedCompilerCAS checks that a
// valid intent for a self-consistent candidate still requires the candidate to reside in the pinned
// compiler CAS.
func TestAutomaticPolicyIssuerRejectsSelfConsistentCandidateOutsidePinnedCompilerCAS(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	forged := fixture.base.candidate
	forged.RetrievalCandidateSHA256 = "sha256:" + strings.Repeat("7", 64)
	coreBytes, _ := json.Marshal(forged.TaskEvidenceManifestCore)
	forged.ManifestHash = digestBytes(coreBytes)
	forged.ManifestID = "task-evidence-manifest:" + strings.TrimPrefix(forged.ManifestHash, "sha256:")
	forgedBytes, _ := marshalDocument(forged)
	if err := validateTaskEvidenceManifest(forged); err != nil {
		t.Fatalf("forged control candidate is not self-consistent: %v", err)
	}
	forgedPath := filepath.Join(fixture.base.fixture.root, "caller-controlled-forged-candidate.json")
	if err := os.WriteFile(forgedPath, forgedBytes, 0o444); err != nil {
		t.Fatal(err)
	}
	intent, err := PrepareAutomaticReviewIntent(PrepareAutomaticReviewIntentConfig{
		RequestPath:           fixture.base.fixture.config.RequestPath,
		RequestDocumentSHA256: digestBytes(fixture.base.requestBytes),
		CandidateManifestPath: forgedPath, CandidateManifestDocumentSHA256: digestBytes(forgedBytes),
		OutputStoreRoot: filepath.Join(fixture.base.fixture.root, "forged-intent-store"),
		ReviewedAt:      "2026-07-16T13:00:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
	})
	if err != nil {
		t.Fatalf("control intent preparation failed before issuer provenance gate: %v", err)
	}
	config := fixture.config
	config.CandidateManifestPath = forgedPath
	config.CandidateManifestDocumentSHA256 = digestBytes(forgedBytes)
	config.ReviewOverlayPath = intent.OverlayPath
	config.ReviewOverlayDocumentSHA256 = intent.OverlayDocumentSHA256
	config.ReviewIntentPath = intent.IntentPath
	config.ReviewIntentDocumentSHA256 = intent.IntentDocumentSHA256
	if _, err := automaticAuthorizeReviewPolicyAt(config, fixture.transactionTime); err == nil ||
		!strings.Contains(err.Error(), "deployment-pinned canonical compiler CAS") {
		t.Fatalf("issuer accepted a caller-forged candidate outside its pinned compiler CAS: %v", err)
	}
}

// TestAutomaticPolicyIssuerRejectsWritableCanonicalCompilerCAS checks that issuance rejects store
// directories writable by group or others and candidate objects owned by an untrusted user.
func TestAutomaticPolicyIssuerRejectsWritableCanonicalCompilerCAS(t *testing.T) {
	t.Run("writable root", func(t *testing.T) {
		requireMappedRoot(t)
		fixture := newAutomaticReviewIssuerFixture(t)
		if err := os.Chmod(fixture.standing.CandidateManifestStoreRoot, 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "group- or world-writable") {
			t.Fatalf("writable canonical compiler CAS root was accepted: %v", err)
		}
	})

	t.Run("writable hash directory", func(t *testing.T) {
		requireMappedRoot(t)
		fixture := newAutomaticReviewIssuerFixture(t)
		if err := os.Chmod(filepath.Dir(fixture.config.CandidateManifestPath), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "canonical directory is group- or world-writable") {
			t.Fatalf("writable canonical compiler CAS hash directory was accepted: %v", err)
		}
	})

	t.Run("foreign-owned leaf", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("changing the candidate owner requires root")
		}
		fixture := newAutomaticReviewIssuerFixture(t)
		if err := os.Chown(fixture.config.CandidateManifestPath, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "not owned by root or the service") {
			t.Fatalf("foreign-owned canonical compiler CAS object was accepted: %v", err)
		}
	})
}

// TestAutomaticPolicyIssuerCrashRecoveryFreezesIssuedAt checks that recovery uses the durable
// intent's timestamp and that exact replay returns the same policy, receipt, and decision.
func TestAutomaticPolicyIssuerCrashRecoveryFreezesIssuedAt(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	crash := errors.New("simulated issuer crash after intent")
	first := fixture.config
	first.afterIntent = func() error { return crash }
	if _, err := automaticAuthorizeReviewPolicyAt(first, fixture.transactionTime); !errors.Is(err, crash) {
		t.Fatalf("issuer crash hook did not interrupt after durable intent: %v", err)
	}
	head, err := readAutomaticReviewIssuerHeadForTest(fixture.config.OutputStoreRoot)
	if err != nil || head == nil || head.Sequence != 1 {
		t.Fatalf("durable issuer intent missing after crash: %#v %v", head, err)
	}
	intentDecision, err := readAutomaticReviewIssuerDecisionForTest(fixture.config.OutputStoreRoot, head.DecisionDocumentSHA256)
	if err != nil {
		t.Fatal(err)
	}
	result, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if result.Policy.IssuedAt != intentDecision.DecidedAt || result.Decision.Sequence != 2 ||
		result.Decision.RelatedIntentID != intentDecision.DecisionID {
		t.Fatalf("issuer recovery changed or duplicated its exact intent: %#v / %#v", result.Policy, result.Decision)
	}
	replayed, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime.Add(2*time.Second))
	if err != nil || replayed.Policy.PolicyID != result.Policy.PolicyID ||
		replayed.Receipt.ReceiptID != result.Receipt.ReceiptID || replayed.Decision.DecisionID != result.Decision.DecisionID {
		t.Fatalf("exact issuer replay was not idempotent: %#v %v", replayed, err)
	}
}

// TestAutomaticPolicyIssuerCrashAfterSigningPublishesNoOrphanAuthority checks that a crash after
// signing leaves one open intent and publishes no policy or signature. Retrying completes that
// intent.
func TestAutomaticPolicyIssuerCrashAfterSigningPublishesNoOrphanAuthority(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	crash := errors.New("simulated crash after policy signature")
	first := fixture.config
	first.afterPolicySign = func() error { return crash }
	if _, err := automaticAuthorizeReviewPolicyAt(first, fixture.transactionTime); !errors.Is(err, crash) {
		t.Fatalf("post-sign crash hook did not interrupt issuance: %v", err)
	}
	head, err := readAutomaticReviewIssuerHeadForTest(fixture.config.OutputStoreRoot)
	if err != nil || head == nil || head.Sequence != 1 {
		t.Fatalf("post-sign crash did not preserve exactly one open intent: %#v %v", head, err)
	}
	for _, pattern := range []string{
		filepath.Join(fixture.config.OutputStoreRoot, "task-evidence-automatic-review-policy-signatures", "sha256", "*", "*.sshsig"),
		filepath.Join(fixture.config.OutputStoreRoot, "task-evidence-automatic-review-policies", "sha256", "*", "*.json"),
	} {
		matches, _ := filepath.Glob(pattern)
		if len(matches) != 0 {
			t.Fatalf("post-sign crash published orphan authority: %v", matches)
		}
	}
	recovered, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime.Add(time.Second))
	if err != nil || recovered.State != "accepted" || recovered.Decision.Sequence != 2 {
		t.Fatalf("post-sign crash did not recover exact open intent: %#v %v", recovered, err)
	}
}

// TestAutomaticPolicyIssuerAuditsRejectionsAndNeverPublishesAuthority checks that issuance records
// rejections without signing when scope, key, or timing violates the standing policy.
func TestAutomaticPolicyIssuerAuditsRejectionsAndNeverPublishesAuthority(t *testing.T) {
	requireMappedRoot(t)
	t.Run("scope rights", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		bytes, _ := os.ReadFile(fixture.standingPath)
		var standing AutomaticReviewIssuerPolicy
		if err := decodeStrictCanonical(bytes, &standing); err != nil {
			t.Fatal(err)
		}
		standing.AllowedRightsUses = []string{"internal_research"}
		standing, _ = newAutomaticReviewIssuerPolicy(standing.AutomaticReviewIssuerPolicyCore)
		bytes, _ = marshalDocument(standing)
		path, err := writeImmutableObject(filepath.Join(fixture.base.fixture.root, "scope-standing-store"),
			"task-evidence-automatic-review-issuer-policies", digestBytes(bytes), bytes,
			maxAutomaticReviewIssuerPolicyBytes, ".json")
		if err != nil {
			t.Fatal(err)
		}
		fixture.config.StandingIssuerPolicyPath = path
		fixture.config.StandingIssuerPolicyDocumentSHA256 = digestBytes(bytes)
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "scope_not_allowed") {
			t.Fatalf("out-of-scope rights were not audited: %v", err)
		}
		assertIssuerRejectedWithoutSignature(t, fixture.config.OutputStoreRoot)
	})

	t.Run("wrong issuer key", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		fixture.config.IssuerPrivateKeyPath = generateReviewKey(t, fixture.base.fixture.root, "wrong-unattended-issuer-key")
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil {
			t.Fatal("wrong issuer key was accepted")
		}
		assertIssuerRejectedWithoutSignature(t, fixture.config.OutputStoreRoot)
	})

	t.Run("stale intent", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config,
			time.Date(2026, 7, 16, 13, 20, 1, 0, time.UTC)); err == nil {
			t.Fatal("stale receipt intent was accepted")
		}
		assertIssuerRejectedWithoutSignature(t, fixture.config.OutputStoreRoot)
	})

	t.Run("receipt outlives standing policy", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		config := replaceAutomaticReviewIssuerIntent(t, fixture,
			"2026-07-16T14:30:00Z", "2026-07-16T15:00:01Z")
		if _, err := automaticAuthorizeReviewPolicyAt(config,
			time.Date(2026, 7, 16, 14, 31, 0, 0, time.UTC)); err == nil ||
			!strings.Contains(err.Error(), "intent_time_invalid") {
			t.Fatalf("receipt beyond standing effective_to was not audit-rejected: %v", err)
		}
		assertIssuerRejectedWithoutSignature(t, config.OutputStoreRoot)
	})

	t.Run("receipt outlives standing revocation", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		standing := fixture.standing
		standing.RevokedAt = "2026-07-16T13:20:00Z"
		standing, _ = newAutomaticReviewIssuerPolicy(standing.AutomaticReviewIssuerPolicyCore)
		standingBytes, _ := marshalDocument(standing)
		path, err := writeImmutableObject(filepath.Join(fixture.base.fixture.root, "revoked-standing-store"),
			"task-evidence-automatic-review-issuer-policies", digestBytes(standingBytes), standingBytes,
			maxAutomaticReviewIssuerPolicyBytes, ".json")
		if err != nil {
			t.Fatal(err)
		}
		fixture.config.StandingIssuerPolicyPath = path
		fixture.config.StandingIssuerPolicyDocumentSHA256 = digestBytes(standingBytes)
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "intent_time_invalid") {
			t.Fatalf("receipt beyond standing revocation was not audit-rejected: %v", err)
		}
		assertIssuerRejectedWithoutSignature(t, fixture.config.OutputStoreRoot)
	})
}

// TestAutomaticPolicyIssuerTOCTOUAndConcurrency checks that issuance rejects writable standing
// policy and changed intent bytes, and that concurrent identical requests return the same policy
// and decision.
func TestAutomaticPolicyIssuerTOCTOUAndConcurrency(t *testing.T) {
	requireMappedRoot(t)
	t.Run("writable standing authority", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		if err := os.Chmod(fixture.standingPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil ||
			!strings.Contains(err.Error(), "not immutable") {
			t.Fatalf("writable standing issuer policy was accepted: %v", err)
		}
	})

	t.Run("intent changes before sign", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		fixture.config.beforeSign = func() {
			if err := os.Chmod(fixture.intent.IntentPath, 0o644); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(fixture.intent.IntentPath)
			data[len(data)-2] ^= 1
			if err := os.WriteFile(fixture.intent.IntentPath, data, 0o444); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime); err == nil {
			t.Fatal("TOCTOU intent mutation was accepted")
		}
		assertIssuerRejectedWithoutSignature(t, fixture.config.OutputStoreRoot)
	})

	t.Run("exact concurrent transaction", func(t *testing.T) {
		fixture := newAutomaticReviewIssuerFixture(t)
		results := make([]AutomaticReviewPolicyIssuerResult, 2)
		errorsSeen := make([]error, 2)
		var wait sync.WaitGroup
		for index := range results {
			wait.Add(1)
			go func(index int) {
				defer wait.Done()
				results[index], errorsSeen[index] = automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime)
			}(index)
		}
		wait.Wait()
		if errorsSeen[0] != nil || errorsSeen[1] != nil ||
			!reflect.DeepEqual(results[0].Policy, results[1].Policy) ||
			results[0].Decision.DecisionID != results[1].Decision.DecisionID {
			t.Fatalf("concurrent exact issuance diverged: %#v %#v / %v %v", results[0], results[1], errorsSeen[0], errorsSeen[1])
		}
	})
}

// TestReceiptSignerRequiresAcceptedIssuerLedger checks that a valid issuer signature cannot
// authorize signing without the accepted issuer ledger decision.
func TestReceiptSignerRequiresAcceptedIssuerLedger(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	issued, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime)
	if err != nil {
		t.Fatal(err)
	}
	config := issuerSignerConfig(fixture, issued)
	config.IssuerDecisionPath = ""
	config.IssuerDecisionDocumentSHA256 = ""
	config.IssuerLedgerStoreRoot = ""
	if _, err := automaticSignReviewAt(config, fixture.transactionTime.Add(time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "issuer_authority_invalid") {
		t.Fatalf("valid issuer signature bypassed issuer ledger authority: %v", err)
	}
}

// TestReceiptSignerRejectsTamperedIssuerLedgerHead checks that the signer reports invalid issuer
// authority after the issuer ledger head is modified.
func TestReceiptSignerRejectsTamperedIssuerLedgerHead(t *testing.T) {
	requireMappedRoot(t)
	fixture := newAutomaticReviewIssuerFixture(t)
	issued, err := automaticAuthorizeReviewPolicyAt(fixture.config, fixture.transactionTime)
	if err != nil {
		t.Fatal(err)
	}
	headPath := filepath.Join(fixture.config.OutputStoreRoot, automaticReviewIssuerLedgerHead)
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(headPath, 0o644); err != nil {
		t.Fatal(err)
	}
	headBytes[len(headBytes)-2] ^= 1
	if err := os.WriteFile(headPath, headBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := automaticSignReviewAt(issuerSignerConfig(fixture, issued),
		fixture.transactionTime.Add(time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "issuer_authority_invalid") {
		t.Fatalf("receipt signer accepted a tampered issuer ledger head: %v", err)
	}
}

func TestAutomaticPolicyIssuerLedgerCapacityFailsBeforeTwoRecordAttempt(t *testing.T) {
	head := &AutomaticReviewIssuerLedgerHead{AutomaticReviewIssuerLedgerHeadCore: AutomaticReviewIssuerLedgerHeadCore{
		Sequence: uint64(maxAutomaticReviewLedgerDepth - 1),
	}}
	err := requireAutomaticReviewIssuerLedgerCapacity(head, 2)
	var capacity *AutomaticReviewLedgerCapacityError
	if !errors.As(err, &capacity) || capacity.Remaining != 1 || capacity.Required != 2 {
		t.Fatalf("issuer did not preflight its complete intent+terminal capacity: %#v %v", capacity, err)
	}
}

func assertIssuerRejectedWithoutSignature(t *testing.T, root string) {
	t.Helper()
	head, err := readAutomaticReviewIssuerHeadForTest(root)
	if err != nil || head == nil || head.Sequence != 2 {
		t.Fatalf("issuer rejection did not append intent+terminal: %#v %v", head, err)
	}
	decision, err := readAutomaticReviewIssuerDecisionForTest(root, head.DecisionDocumentSHA256)
	if err != nil || decision.State != "rejected" || decision.RelatedIntentID == "" {
		t.Fatalf("issuer rejection terminal is invalid: %#v %v", decision, err)
	}
	matches, _ := filepath.Glob(filepath.Join(root, "task-evidence-automatic-review-policy-signatures", "sha256", "*", "*.sshsig"))
	if len(matches) != 0 {
		t.Fatal("rejected issuer attempt published an authority signature")
	}
}

func replaceAutomaticReviewIssuerIntent(t *testing.T, fixture *automaticReviewIssuerFixture,
	reviewedAt, expiresAt string) AutomaticReviewPolicyIssuerConfig {
	t.Helper()
	prepared, err := PrepareAutomaticReviewIntent(PrepareAutomaticReviewIntentConfig{
		RequestPath:                     fixture.base.fixture.config.RequestPath,
		RequestDocumentSHA256:           digestBytes(fixture.base.requestBytes),
		CandidateManifestPath:           fixture.base.signerConfig.CandidateManifestPath,
		CandidateManifestDocumentSHA256: digestBytes(fixture.base.candidateBytes),
		OutputStoreRoot:                 filepath.Join(fixture.base.fixture.root, "replacement-issuer-intent-store"),
		ReviewedAt:                      reviewedAt, ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	config := fixture.config
	config.ReviewOverlayPath = prepared.OverlayPath
	config.ReviewOverlayDocumentSHA256 = prepared.OverlayDocumentSHA256
	config.ReviewIntentPath = prepared.IntentPath
	config.ReviewIntentDocumentSHA256 = prepared.IntentDocumentSHA256
	return config
}

func readAutomaticReviewIssuerHeadForTest(rootPath string) (*AutomaticReviewIssuerLedgerHead, error) {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.root.Close() }()
	return readAndVerifyAutomaticReviewIssuerLedgerBound(store)
}

func readAutomaticReviewIssuerDecisionForTest(rootPath, hash string) (AutomaticReviewIssuerDecision, error) {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return AutomaticReviewIssuerDecision{}, err
	}
	defer func() { _ = store.root.Close() }()
	return readAutomaticReviewIssuerDecision(store, hash)
}

func TestAutomaticReviewIntentRejectsPolicyPlaceholder(t *testing.T) {
	fixture := newAutomaticReviewIssuerFixture(t)
	data, _ := os.ReadFile(fixture.intent.IntentPath)
	if bytes.Contains(data, []byte("review_policy_id")) || bytes.Contains(data, []byte("admission_method")) {
		t.Fatal("policy-neutral intent contains policy authority fields")
	}
}

func configureAutomaticIssuedReview(t *testing.T, fixture *testFixture, request TaskEvidenceRequest,
	candidate CompileResult) (string, string) {
	t.Helper()
	requestBytes := mustReadFile(t, fixture.config.RequestPath)
	candidateBytes := mustReadFile(t, candidate.ManifestPath)
	issuerKey := generateReviewKey(t, fixture.root, "materialize-unattended-policy-issuer")
	issuerTrust := filepath.Join(fixture.root, "materialize-unattended-policy-issuer.allowed_signers")
	writeAllowedSigners(t, issuerTrust, automaticReviewPolicyIssuerPrincipal, issuerKey+".pub")
	signerKey := generateReviewKey(t, fixture.root, "materialize-unattended-receipt-signer")
	signerTrust := filepath.Join(fixture.root, "materialize-unattended-receipt-signer.allowed_signers")
	writeAllowedSigners(t, signerTrust, automaticReviewPrincipal, signerKey+".pub")
	issuerDigest, err := principalKeyDigest(mustReadFile(t, issuerTrust), automaticReviewPolicyIssuerPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	signerDigest, err := principalKeyDigest(mustReadFile(t, signerTrust), automaticReviewPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	standingCore := AutomaticReviewIssuerPolicyCore{
		SchemaVersion: schemaVersion, PolicyKind: automaticReviewIssuerPolicyKind, State: "accepted",
		ValidationProfile: automaticReviewIssuerValidationProfile,
		IssuerPrincipal:   automaticReviewPolicyIssuerPrincipal, IssuerKeySHA256: issuerDigest,
		ReceiptSignerPrincipal: automaticReviewPrincipal, ReceiptSignerKeySHA256: signerDigest,
		PolicySignatureNamespace:  automaticReviewPolicySignatureNamespace,
		ReceiptSignatureNamespace: reviewSignatureNamespace,
		EffectiveFrom:             "2026-07-16T12:00:00Z", EffectiveTo: "2026-07-16T14:00:00Z",
		MaximumReceiptValiditySeconds: 7200, MaximumDecisionLagSeconds: 3600,
		MaximumIntentAgeSeconds: 600, MaximumFutureSkewSeconds: 5,
		CandidateManifestStoreRoot:       fixture.config.OutputStoreRoot,
		AllowedAdmissionPolicySHA256:     []string{candidate.Manifest.AdmissionPolicySHA256},
		AllowedCompilerVersions:          []string{candidate.Manifest.CompilerVersion},
		AllowedRetrievalExecutableSHA256: []string{candidate.Manifest.RetrievalExecutableSHA256},
		AllowedRetrievalCandidateSHA256:  []string{candidate.Manifest.RetrievalCandidateSHA256},
		AllowedRegistryGenerations:       []string{candidate.Manifest.RegistryGeneration},
		AllowedEvidenceGenerations:       []string{candidate.Manifest.EvidenceGeneration},
		AllowedPrincipalScopes:           []string{request.PrincipalScope}, AllowedStages: []string{request.Stage},
		AllowedClassifications: []string{request.Classification}, AllowedRightsUses: []string{request.RightsUse},
		AllowedOutputProfiles: []string{request.OutputProfile},
	}
	standingCorePath := filepath.Join(fixture.root, "materialize-unattended-standing-core.json")
	standingCoreBytes, _ := marshalDocument(standingCore)
	if err := os.WriteFile(standingCorePath, standingCoreBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	standing, err := MaterializeAutomaticReviewIssuerPolicy(MaterializeAutomaticReviewIssuerPolicyConfig{
		PolicyCorePath:  standingCorePath,
		OutputStoreRoot: filepath.Join(fixture.root, "materialize-unattended-standing-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareAutomaticReviewIntent(PrepareAutomaticReviewIntentConfig{
		RequestPath: fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(requestBytes),
		CandidateManifestPath: candidate.ManifestPath, CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		OutputStoreRoot: filepath.Join(fixture.root, "materialize-unattended-intent-store"),
		ReviewedAt:      "2026-07-16T12:20:00Z", ExpiresAt: "2026-07-16T13:30:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	issuerRoot := filepath.Join(fixture.root, "materialize-unattended-issuer-ledger")
	issued, err := automaticAuthorizeReviewPolicyAt(AutomaticReviewPolicyIssuerConfig{
		RequestPath: fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(requestBytes),
		CandidateManifestPath: candidate.ManifestPath, CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		ReviewOverlayPath: prepared.OverlayPath, ReviewOverlayDocumentSHA256: prepared.OverlayDocumentSHA256,
		ReviewIntentPath: prepared.IntentPath, ReviewIntentDocumentSHA256: prepared.IntentDocumentSHA256,
		StandingIssuerPolicyPath:           standing.PolicyPath,
		StandingIssuerPolicyDocumentSHA256: standing.PolicyDocumentSHA256,
		IssuerAllowedSignersPath:           issuerTrust, IssuerPrivateKeyPath: issuerKey,
		ReceiptSignerAllowedSignersPath: signerTrust, OutputStoreRoot: issuerRoot,
	}, time.Date(2026, 7, 16, 12, 22, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	signerRoot := filepath.Join(fixture.root, "materialize-unattended-signer-ledger")
	signed, err := automaticSignReviewAt(AutomaticReviewSignerConfig{
		RequestPath: fixture.config.RequestPath, RequestDocumentSHA256: digestBytes(requestBytes),
		CandidateManifestPath: candidate.ManifestPath, CandidateManifestDocumentSHA256: digestBytes(candidateBytes),
		ReviewOverlayPath: prepared.OverlayPath, ReviewOverlayDocumentSHA256: prepared.OverlayDocumentSHA256,
		ReviewReceiptPath: issued.ReceiptPath, ReviewReceiptDocumentSHA256: issued.ReceiptDocumentSHA256,
		ReviewPolicyPath: issued.PolicyPath, ReviewPolicyDocumentSHA256: issued.PolicyDocumentSHA256,
		ReviewPolicySignaturePath: issued.PolicySignaturePath, ReviewPolicyAllowedSignersPath: issuerTrust,
		SignerAllowedSignersPath: signerTrust, SignerPrivateKeyPath: signerKey,
		IssuerLedgerStoreRoot: issuerRoot, IssuerDecisionPath: issued.DecisionPath,
		IssuerDecisionDocumentSHA256: issued.DecisionDocumentSHA256, OutputStoreRoot: signerRoot,
	}, time.Date(2026, 7, 16, 12, 25, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	fixture.config.ReviewOverlayPath = prepared.OverlayPath
	fixture.config.ReviewReceiptPath = issued.ReceiptPath
	fixture.config.ReviewSignaturePath = signed.SignaturePath
	fixture.config.AllowedSignersPath = signerTrust
	fixture.config.ReviewPolicyPath = issued.PolicyPath
	fixture.config.ReviewPolicySignaturePath = issued.PolicySignaturePath
	fixture.config.ReviewPolicyAllowedSignersPath = issuerTrust
	fixture.config.AutomaticReviewLedgerStoreRoot = signerRoot
	fixture.config.AutomaticReviewDecisionPath = signed.DecisionPath
	fixture.config.AutomaticReviewDecisionSHA256 = signed.DecisionDocumentSHA256
	fixture.config.AutomaticReviewIssuerLedgerStoreRoot = issuerRoot
	fixture.config.AutomaticReviewIssuerDecisionPath = issued.DecisionPath
	fixture.config.AutomaticReviewIssuerDecisionSHA256 = issued.DecisionDocumentSHA256
	return issuerTrust, issuerRoot
}
