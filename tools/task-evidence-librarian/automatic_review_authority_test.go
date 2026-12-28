package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAutomaticReviewCompileRequiresAcceptedLedgerAuthority checks that compilation requires a
// pinned accepted decision at its canonical path, a safe ledger head, a durable claim, and a
// separate ledger store.
func TestAutomaticReviewCompileRequiresAcceptedLedgerAuthority(t *testing.T) {
	requireMappedRoot(t)
	t.Run("valid signature alone is insufficient", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		result := signAndConfigureAutomaticCompile(t, setup)
		setup.fixture.config.AutomaticReviewLedgerStoreRoot = ""
		setup.fixture.config.AutomaticReviewDecisionPath = ""
		setup.fixture.config.AutomaticReviewDecisionSHA256 = ""

		if _, err := Compile(setup.fixture.config); err == nil ||
			!strings.Contains(err.Error(), "ledger store and accepted decision together") {
			t.Fatalf("valid automatic SSH signature bypassed decision-ledger authority: %v", err)
		}
		if _, err := os.Stat(result.SignaturePath); err != nil {
			t.Fatalf("test did not retain the otherwise valid automatic signature: %v", err)
		}
	})

	t.Run("wrong accepted decision pin", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		signAndConfigureAutomaticCompile(t, setup)
		setup.fixture.config.AutomaticReviewDecisionSHA256 = digestBytes([]byte("different decision\n"))
		if _, err := Compile(setup.fixture.config); err == nil ||
			!strings.Contains(err.Error(), "authority decision is missing or changed") {
			t.Fatalf("wrong automatic decision pin was accepted: %v", err)
		}
	})

	t.Run("noncanonical accepted decision path", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		signAndConfigureAutomaticCompile(t, setup)
		claimRelative, err := automaticReviewClaimRelative(setup.drafts.ReceiptDocumentSHA256)
		if err != nil {
			t.Fatal(err)
		}
		setup.fixture.config.AutomaticReviewDecisionPath = filepath.Join(
			setup.signerConfig.OutputStoreRoot, claimRelative)
		if _, err := Compile(setup.fixture.config); err == nil ||
			!strings.Contains(err.Error(), "exact canonical ledger path") {
			t.Fatalf("noncanonical automatic decision path was accepted: %v", err)
		}
	})

	t.Run("unsafe current ledger head", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		signAndConfigureAutomaticCompile(t, setup)
		headPath := filepath.Join(setup.signerConfig.OutputStoreRoot, automaticReviewLedgerHead)
		if err := os.Chmod(headPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(setup.fixture.config); err == nil {
			t.Fatal("unsafe current automatic ledger head was accepted")
		}
	})

	t.Run("accepted intent claim removed", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		signAndConfigureAutomaticCompile(t, setup)
		claimRelative, err := automaticReviewClaimRelative(setup.drafts.ReceiptDocumentSHA256)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(setup.signerConfig.OutputStoreRoot, claimRelative)); err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(setup.fixture.config); err == nil ||
			!strings.Contains(err.Error(), "hard-linked receipt claim") {
			t.Fatalf("accepted decision survived loss of its durable claim: %v", err)
		}
	})

	t.Run("ledger store overlaps compiler store", func(t *testing.T) {
		setup := newAutomaticReviewFixture(t)
		signAndConfigureAutomaticCompile(t, setup)
		setup.fixture.config.AutomaticReviewLedgerStoreRoot = setup.fixture.config.OutputStoreRoot
		if _, err := Compile(setup.fixture.config); err == nil ||
			!strings.Contains(err.Error(), "must remain outside") {
			t.Fatalf("automatic ledger/compiler root overlap was accepted: %v", err)
		}
	})
}

// TestAutomaticReviewCompileAcceptsPinnedDecisionInAdvancedLedger checks that compilation retains
// the accepted decision and the newer ledger anchor after an audited replay rejection.
func TestAutomaticReviewCompileAcceptsPinnedDecisionInAdvancedLedger(t *testing.T) {
	requireMappedRoot(t)
	setup := newAutomaticReviewFixture(t)
	accepted := signAndConfigureAutomaticCompile(t, setup)
	_, replayErr := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 6, 0, 0, time.UTC))
	var replay *AutomaticReviewRejectedError
	if !errors.As(replayErr, &replay) || replay.ReasonCode != "receipt_replay" {
		t.Fatalf("expected an audited replay entry before compilation: %v", replayErr)
	}

	compiled, err := Compile(setup.fixture.config)
	if err != nil {
		t.Fatalf("pinned accepted decision stopped working after a valid advanced head: %v", err)
	}
	admission := compiled.Manifest.ReviewAdmission
	if admission == nil || admission.AutomaticReviewDecisionID != accepted.Decision.DecisionID ||
		admission.AutomaticReviewDecisionDocumentSHA256 != accepted.DecisionDocumentSHA256 ||
		admission.AutomaticReviewLedgerAnchorSequence != 3 ||
		admission.AutomaticReviewLedgerAnchorDecisionID == accepted.Decision.DecisionID {
		t.Fatalf("advanced ledger admission lost its accepted decision or current anchor: %#v", admission)
	}
	if _, err := validateReviewedManifestReference(setup.fixture.config.OutputStoreRoot,
		setup.signerTrustPath, setup.policyTrustPath, compiled.Manifest); err != nil {
		t.Fatalf("retained advanced-head authority did not replay: %v", err)
	}
}

// TestAutomaticReviewMaterializationRevalidatesExternalAndRetainedLedgerProof checks that
// materialization accepts a valid advanced head and rejects writable retained decisions, unsafe
// heads, and replaced or overlapping ledger roots.
func TestAutomaticReviewMaterializationRevalidatesExternalAndRetainedLedgerProof(t *testing.T) {
	requireMappedRoot(t)
	t.Run("advanced head remains valid", func(t *testing.T) {
		fixture, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			automaticReview: true, materializedAt: "2026-07-16T12:30:00Z",
		})
		appendAutomaticReviewUnrelatedDecision(t, config.ExternalAutomaticReviewLedgerStoreRoot,
			time.Date(2026, 7, 16, 12, 26, 0, 0, time.UTC))
		if _, err := MaterializeEvidencePack(config); err != nil {
			t.Fatalf("valid advanced automatic ledger head blocked materialization: %v", err)
		}
		_ = fixture
	})

	t.Run("retained accepted decision changed", func(t *testing.T) {
		fixture, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			automaticReview: true, materializedAt: "2026-07-16T12:30:00Z",
		})
		manifest := readTaskEvidenceManifestForAuthorityTest(t, config.TaskManifestPath)
		retained := filepath.Join(config.TaskManifestStoreRoot,
			filepath.FromSlash(manifest.ReviewAdmission.AutomaticReviewDecisionObjectPath))
		if err := os.Chmod(retained, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := MaterializeEvidencePack(config); err == nil {
			t.Fatal("materialization accepted a mutable retained decision")
		}
		_ = fixture
	})

	t.Run("current external ledger head changed", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			automaticReview: true, materializedAt: "2026-07-16T12:30:00Z",
		})
		headPath := filepath.Join(config.ExternalAutomaticReviewLedgerStoreRoot, automaticReviewLedgerHead)
		if err := os.Chmod(headPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := MaterializeEvidencePack(config); err == nil {
			t.Fatal("materialization accepted an unsafe current external ledger head")
		}
	})

	t.Run("external ledger root replaced", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			automaticReview: true, materializedAt: "2026-07-16T12:30:00Z",
		})
		root := config.ExternalAutomaticReviewLedgerStoreRoot
		if err := os.Rename(root, root+"-replaced"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := MaterializeEvidencePack(config); err == nil {
			t.Fatal("materialization accepted a substituted empty ledger root")
		}
	})

	t.Run("external ledger overlaps materialization store", func(t *testing.T) {
		_, config, _ := newMaterializationFixtureWith(t, materializationFixtureOptions{
			automaticReview: true, materializedAt: "2026-07-16T12:30:00Z",
		})
		config.ExternalAutomaticReviewLedgerStoreRoot = config.OutputStoreRoot
		if _, err := MaterializeEvidencePack(config); err == nil ||
			!strings.Contains(err.Error(), "must not overlap") {
			t.Fatalf("automatic ledger/materialization root overlap was accepted: %v", err)
		}
	})
}

func signAndConfigureAutomaticCompile(t *testing.T, setup *automaticReviewFixture) AutomaticReviewSignerResult {
	t.Helper()
	result, err := automaticSignReviewAt(setup.signerConfig,
		time.Date(2026, 7, 16, 13, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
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
	return result
}

func appendAutomaticReviewUnrelatedDecision(t *testing.T, root string, decidedAt time.Time) {
	t.Helper()
	if err := withAutomaticReviewLedgerLock(root, func(store *automaticReviewLedgerStore) error {
		head, err := readAndVerifyAutomaticReviewLedgerBound(store)
		if err != nil || head == nil {
			return errors.New("automatic review authority test ledger has no verified head")
		}
		current, err := readAutomaticReviewDecision(store, head.DecisionDocumentSHA256)
		if err != nil {
			return err
		}
		inputs := automaticReviewInputs{
			receipt:         ReviewReceipt{ReceiptID: current.ReceiptID},
			policy:          AutomaticReviewPolicy{PolicyID: current.ReviewPolicyID},
			signerKeySHA256: current.SignerKeySHA256,
			digests:         current.Inputs,
		}
		_, _, _, err = appendAutomaticReviewDecision(store, head,
			newAutomaticReviewDecisionCore(head, inputs, decidedAt,
				"rejected", "unrelated_authority_test", "", ""))
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func readTaskEvidenceManifestForAuthorityTest(t *testing.T, path string) TaskEvidenceManifest {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest TaskEvidenceManifest
	if err := decodeStrictCanonical(data, &manifest); err != nil || manifest.ReviewAdmission == nil {
		t.Fatalf("automatic authority test manifest is invalid: %v", err)
	}
	return manifest
}
