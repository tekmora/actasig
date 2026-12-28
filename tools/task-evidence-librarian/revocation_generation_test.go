package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type globalRevocationTestFixture struct {
	t                *testing.T
	fixture          *testFixture
	impact           ImpactConfig
	revocationPolicy string
	generationKey    string
	generationPolicy string
	pointerKey       string
	pointerPolicy    string
	stateRoot        string
}

func newGlobalRevocationTestFixture(t *testing.T) *globalRevocationTestFixture {
	t.Helper()
	fixture, impact, _ := newImpactFixture(t, materializationFixtureOptions{}, "2026-07-16T13:30:00Z", nil)
	_, _, revocationPolicy, _ := registerFixtureRevocation(t, fixture, impact,
		"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
	generationKey := generateReviewKey(t, fixture.root, "global-revocation-generation-key")
	generationPolicy := filepath.Join(fixture.root, "global-revocation-generation.allowed_signers")
	writeAllowedSigners(t, generationPolicy, "tel-global-generation", generationKey+".pub")
	pointerKey := generateReviewKey(t, fixture.root, "global-revocation-pointer-key")
	pointerPolicy := filepath.Join(fixture.root, "global-revocation-pointer.allowed_signers")
	writeAllowedSigners(t, pointerPolicy, "tel-global-pointer", pointerKey+".pub")
	return &globalRevocationTestFixture{t: t, fixture: fixture, impact: impact,
		revocationPolicy: revocationPolicy, generationKey: generationKey, generationPolicy: generationPolicy,
		pointerKey: pointerKey, pointerPolicy: pointerPolicy, stateRoot: filepath.Join(fixture.root, "global-state")}
}

func TestGlobalRevocationBoundStateRootRejectsPathReplacement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "revocation-state")
	moved := root + "-moved"
	err := withGlobalRevocationPointerLock(root, func(state *globalRevocationStateStore) error {
		if err := os.Rename(root, moved); err != nil {
			return err
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			return err
		}
		return writeAtomicGlobalRevocationPointerAliasBound(state, []byte("{}\n"))
	})
	if err == nil {
		t.Fatal("replaced global revocation state root accepted a pointer publication")
	}
	for _, candidate := range []string{root, moved} {
		if _, statErr := os.Lstat(filepath.Join(candidate, globalRevocationPointerAlias)); !os.IsNotExist(statErr) {
			t.Fatalf("root replacement exposed a pointer alias under %s: %v", candidate, statErr)
		}
	}
}

// TestGlobalRevocationPointerRejectsWritableBootstrapTrust checks that a correctly signed bootstrap
// pointer is rejected when its external trust file is writable by other users.
func TestGlobalRevocationPointerRejectsWritableBootstrapTrust(t *testing.T) {
	requireMappedRoot(t)
	fx := newGlobalRevocationTestFixture(t)
	generation := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
	registration := fx.registerGeneration(generation)
	pointer := fx.preparePointer(registration, "bootstrap", "2026-07-16T13:05:00Z",
		"2026-07-16T17:00:00Z", "")
	signature := signFixtureDocument(t, fx.fixture.root, fx.pointerKey, pointer.PointerPath,
		revocationPointerSignatureNamespace, "unsafe-pointer-trust")
	if err := os.Chmod(fx.pointerPolicy, 0o666); err != nil {
		t.Fatal(err)
	}
	_, err := ApplyGlobalRevocationPointer(ApplyGlobalRevocationPointerConfig{
		PointerPath: pointer.PointerPath, PointerDocumentSHA256: pointer.PointerDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
		OutputStoreRoot: fx.impact.OutputStoreRoot, StateRoot: fx.stateRoot,
		ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy,
	})
	if err == nil || !strings.Contains(err.Error(), "trust root") {
		t.Fatalf("writable pointer bootstrap trust was accepted: %v", err)
	}
}

func (fx *globalRevocationTestFixture) prepareGeneration(generatedAt, expiresAt string,
	base *PrepareGlobalRevocationGenerationResult) PrepareGlobalRevocationGenerationResult {
	fx.t.Helper()
	config := PrepareGlobalRevocationGenerationConfig{
		TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot, OutputStoreRoot: fx.impact.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		Issuer:                               "tel-global-generation", GeneratedAt: generatedAt, ExpiresAt: expiresAt,
	}
	if base != nil {
		config.BaseGenerationPath = base.GenerationPath
		config.BaseGenerationDocumentSHA256 = base.GenerationDocumentSHA256
	}
	result, err := PrepareGlobalRevocationGeneration(config)
	if err != nil {
		fx.t.Fatal(err)
	}
	return result
}

func (fx *globalRevocationTestFixture) registerGeneration(
	prepared PrepareGlobalRevocationGenerationResult) RegisterGlobalRevocationGenerationResult {
	fx.t.Helper()
	signature := signFixtureDocument(fx.t, fx.fixture.root, fx.generationKey, prepared.GenerationPath,
		revocationGenerationSignatureNamespace, "generation-"+shortFixtureID(prepared.Generation.GenerationID))
	result, err := RegisterGlobalRevocationGeneration(RegisterGlobalRevocationGenerationConfig{
		GenerationPath: prepared.GenerationPath, GenerationDocumentSHA256: prepared.GenerationDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
		OutputStoreRoot:                      fx.impact.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
	})
	if err != nil {
		fx.t.Fatal(err)
	}
	return result
}

func (fx *globalRevocationTestFixture) preparePointer(registration RegisterGlobalRevocationGenerationResult,
	decision, updatedAt, expiresAt, expect string) PrepareGlobalRevocationPointerResult {
	fx.t.Helper()
	result, err := PrepareGlobalRevocationPointer(PrepareGlobalRevocationPointerConfig{
		RegistrationPath:           registration.RegistrationPath,
		RegistrationDocumentSHA256: registration.RegistrationDocumentSHA256,
		TaskManifestStoreRoot:      fx.impact.TaskManifestStoreRoot, OutputStoreRoot: fx.impact.OutputStoreRoot,
		StateRoot: fx.stateRoot, ExternalReviewAllowedSignersPath: fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy, Actor: "tel-global-pointer",
		Decision: decision, UpdatedAt: updatedAt, ExpiresAt: expiresAt, ExpectPointerID: expect,
	})
	if err != nil {
		fx.t.Fatal(err)
	}
	return result
}

func (fx *globalRevocationTestFixture) applyPointer(
	prepared PrepareGlobalRevocationPointerResult) (ApplyGlobalRevocationPointerResult, error) {
	fx.t.Helper()
	signature := signFixtureDocument(fx.t, fx.fixture.root, fx.pointerKey, prepared.PointerPath,
		revocationPointerSignatureNamespace, "pointer-"+shortFixtureID(prepared.Pointer.PointerID))
	return ApplyGlobalRevocationPointer(ApplyGlobalRevocationPointerConfig{
		PointerPath: prepared.PointerPath, PointerDocumentSHA256: prepared.PointerDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
		OutputStoreRoot: fx.impact.OutputStoreRoot, StateRoot: fx.stateRoot,
		ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy,
	})
}

func (fx *globalRevocationTestFixture) status(asOf string) (GlobalRevocationStatus, error) {
	fx.t.Helper()
	return ReadGlobalRevocationStatus(GlobalRevocationStatusConfig{
		TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot, OutputStoreRoot: fx.impact.OutputStoreRoot,
		StateRoot: fx.stateRoot, ExternalReviewAllowedSignersPath: fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy, AsOf: asOf,
	})
}

// TestGlobalRevocationGenerationPointerLifecycleIsBitemporalAndRollbackSafe checks signed
// bootstrap, promotion, and replay with issue-time visibility and pointer expiry. Rollback
// preserves the revocation set, and stale updates fail compare-and-swap.
func TestGlobalRevocationGenerationPointerLifecycleIsBitemporalAndRollbackSafe(t *testing.T) {
	requireMappedRoot(t)
	fx := newGlobalRevocationTestFixture(t)
	empty := fx.prepareGeneration("2026-07-16T12:45:00Z", "2026-07-16T18:00:00Z", nil)
	if len(empty.Generation.Entries) != 0 || empty.Generation.RecordCount != 0 {
		t.Fatalf("future-issued revocation leaked into historical generation: %#v", empty.Generation)
	}
	emptySigned := fx.registerGeneration(empty)
	emptyReplay := fx.prepareGeneration("2026-07-16T12:45:00Z", "2026-07-16T18:00:00Z", nil)
	emptySignedReplay := fx.registerGeneration(emptyReplay)
	if emptyReplay.GenerationPath != empty.GenerationPath ||
		emptyReplay.GenerationDocumentSHA256 != empty.GenerationDocumentSHA256 ||
		emptySignedReplay.RegistrationPath != emptySigned.RegistrationPath ||
		emptySignedReplay.RegistrationDocumentSHA256 != emptySigned.RegistrationDocumentSHA256 {
		t.Fatal("identical generation/signature registration replay did not reuse immutable CAS objects")
	}
	bootstrap := fx.preparePointer(emptySigned, "bootstrap", "2026-07-16T12:46:00Z",
		"2026-07-16T17:00:00Z", "")
	bootstrapApply, err := fx.applyPointer(bootstrap)
	if err != nil || bootstrapApply.Idempotent || bootstrapApply.Pointer.Revision != 1 {
		t.Fatalf("signed bootstrap failed: result=%#v err=%v", bootstrapApply, err)
	}

	revoked := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T20:00:00Z", &empty)
	if len(revoked.Generation.Entries) != 1 || revoked.Generation.Entries[0].IssuedAt != "2026-07-16T13:00:00Z" {
		t.Fatalf("current generation did not bind exact issued revocation: %#v", revoked.Generation)
	}
	revokedSigned := fx.registerGeneration(revoked)
	promote := fx.preparePointer(revokedSigned, "promote", "2026-07-16T13:05:00Z",
		"2026-07-16T19:00:00Z", bootstrapApply.Pointer.PointerID)
	promoted, err := fx.applyPointer(promote)
	if err != nil || promoted.Pointer.Revision != 2 {
		t.Fatalf("signed promotion failed: result=%#v err=%v", promoted, err)
	}
	status, err := fx.status("2026-07-16T13:30:00Z")
	if err != nil || status.State != "verified_signed_current" || status.Revision != 2 ||
		len(status.EffectiveRevocations) != 1 || status.EffectiveRevocations[0].AncestryKey == "" {
		t.Fatalf("signed current projection is invalid: status=%#v err=%v", status, err)
	}

	if _, err := PrepareGlobalRevocationPointer(PrepareGlobalRevocationPointerConfig{
		RegistrationPath:           emptySigned.RegistrationPath,
		RegistrationDocumentSHA256: emptySigned.RegistrationDocumentSHA256,
		TaskManifestStoreRoot:      fx.impact.TaskManifestStoreRoot, OutputStoreRoot: fx.impact.OutputStoreRoot,
		StateRoot: fx.stateRoot, ExternalReviewAllowedSignersPath: fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy, Actor: "tel-global-pointer", Decision: "rollback",
		UpdatedAt: "2026-07-16T13:10:00Z", ExpiresAt: "2026-07-16T17:30:00Z",
		ExpectPointerID: promoted.Pointer.PointerID,
	}); err == nil || !strings.Contains(err.Error(), "silently un-revoke") {
		t.Fatalf("rollback that erases a revocation was accepted: %v", err)
	}

	sameClosure := fx.prepareGeneration("2026-07-16T14:00:00Z", "2026-07-16T21:00:00Z", &revoked)
	sameClosureSigned := fx.registerGeneration(sameClosure)
	firstPrepared := fx.preparePointer(sameClosureSigned, "promote", "2026-07-16T14:05:00Z",
		"2026-07-16T20:00:00Z", promoted.Pointer.PointerID)
	stalePrepared := fx.preparePointer(sameClosureSigned, "promote", "2026-07-16T14:06:00Z",
		"2026-07-16T20:00:00Z", promoted.Pointer.PointerID)
	third, err := fx.applyPointer(firstPrepared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.applyPointer(stalePrepared); err == nil || !strings.Contains(err.Error(), "compare-and-swap") {
		t.Fatalf("stale signed pointer changed current state: %v", err)
	}
	rollback := fx.preparePointer(revokedSigned, "rollback", "2026-07-16T15:00:00Z",
		"2026-07-16T18:30:00Z", third.Pointer.PointerID)
	rolledBack, err := fx.applyPointer(rollback)
	if err != nil || rolledBack.Pointer.CurrentGenerationID != revoked.Generation.GenerationID ||
		rolledBack.Pointer.Revision != 4 {
		t.Fatalf("same-closure exact rollback failed: result=%#v err=%v", rolledBack, err)
	}
	replayed, err := fx.applyPointer(rollback)
	if err != nil || !replayed.Idempotent || replayed.Publication.PublicationID != rolledBack.Publication.PublicationID {
		t.Fatalf("exact pointer replay was not idempotent: result=%#v err=%v", replayed, err)
	}
	postAuthorizationWindow, err := fx.status("2026-07-16T16:00:00Z")
	if err != nil || len(postAuthorizationWindow.EffectiveRevocations) != 1 {
		t.Fatalf("irreversible revocation vanished after its signing authorization window: %#v %v",
			postAuthorizationWindow, err)
	}
	if _, err := fx.status("2026-07-16T18:30:00Z"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired current pointer remained authoritative: %v", err)
	}
	for _, path := range []string{empty.GenerationPath, revoked.GenerationPath, sameClosure.GenerationPath,
		rolledBack.Publication.PointerObjectPath} {
		if !filepath.IsAbs(path) {
			path = filepath.Join(fx.impact.OutputStoreRoot, filepath.FromSlash(path))
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o444 {
			t.Fatalf("global revocation lifecycle artifact is mutable: %s %v", path, err)
		}
	}
}

// TestGlobalRevocationGenerationPointerFailsClosedOnTamperAndAuthorityDrift checks rejection of
// wrong generation and pointer signers and detects changes to the current alias, stored generation,
// or external pointer trust.
func TestGlobalRevocationGenerationPointerFailsClosedOnTamperAndAuthorityDrift(t *testing.T) {
	requireMappedRoot(t)
	t.Run("wrong generation signature", func(t *testing.T) {
		fx := newGlobalRevocationTestFixture(t)
		prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
		wrongKey := generateReviewKey(t, fx.fixture.root, "wrong-generation-key")
		signature := signFixtureDocument(t, fx.fixture.root, wrongKey, prepared.GenerationPath,
			revocationGenerationSignatureNamespace, "wrong-generation")
		_, err := RegisterGlobalRevocationGeneration(RegisterGlobalRevocationGenerationConfig{
			GenerationPath: prepared.GenerationPath, GenerationDocumentSHA256: prepared.GenerationDocumentSHA256,
			SignaturePath: signature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
			OutputStoreRoot:                      fx.impact.OutputStoreRoot,
			ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
			ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
			ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		})
		if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("wrong generation signer was accepted: %v", err)
		}
	})

	t.Run("pointer signature and alias tamper", func(t *testing.T) {
		fx := newGlobalRevocationTestFixture(t)
		prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
		registered := fx.registerGeneration(prepared)
		pointer := fx.preparePointer(registered, "bootstrap", "2026-07-16T13:05:00Z",
			"2026-07-16T17:00:00Z", "")
		wrongKey := generateReviewKey(t, fx.fixture.root, "wrong-pointer-key")
		wrongSignature := signFixtureDocument(t, fx.fixture.root, wrongKey, pointer.PointerPath,
			revocationPointerSignatureNamespace, "wrong-pointer")
		_, err := ApplyGlobalRevocationPointer(ApplyGlobalRevocationPointerConfig{
			PointerPath: pointer.PointerPath, PointerDocumentSHA256: pointer.PointerDocumentSHA256,
			SignaturePath: wrongSignature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
			OutputStoreRoot: fx.impact.OutputStoreRoot, StateRoot: fx.stateRoot,
			ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
			ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
			ExternalGenerationAllowedSignersPath: fx.generationPolicy,
			ExternalPointerAllowedSignersPath:    fx.pointerPolicy,
		})
		if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("wrong pointer signer was accepted: %v", err)
		}
		if _, err := fx.applyPointer(pointer); err != nil {
			t.Fatal(err)
		}
		alias := filepath.Join(fx.stateRoot, globalRevocationPointerAlias)
		data, err := os.ReadFile(alias)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(alias, 0o644); err != nil {
			t.Fatal(err)
		}
		data[len(data)-2] ^= 1
		if err := os.WriteFile(alias, data, 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.status("2026-07-16T13:30:00Z"); err == nil {
			t.Fatal("tampered current pointer alias remained authoritative")
		}
	})

	t.Run("external pointer trust drift", func(t *testing.T) {
		fx := newGlobalRevocationTestFixture(t)
		prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
		registered := fx.registerGeneration(prepared)
		pointer := fx.preparePointer(registered, "bootstrap", "2026-07-16T13:05:00Z",
			"2026-07-16T17:00:00Z", "")
		if _, err := fx.applyPointer(pointer); err != nil {
			t.Fatal(err)
		}
		policy, _ := os.ReadFile(fx.pointerPolicy)
		if err := os.Chmod(fx.pointerPolicy, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.pointerPolicy, append(policy, []byte("# drift\n")...), 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.status("2026-07-16T13:30:00Z"); err == nil ||
			!strings.Contains(err.Error(), "trust root differs") {
			t.Fatalf("changed external pointer trust root was accepted: %v", err)
		}
	})

	t.Run("stored generation tamper", func(t *testing.T) {
		fx := newGlobalRevocationTestFixture(t)
		prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
		registered := fx.registerGeneration(prepared)
		pointer := fx.preparePointer(registered, "bootstrap", "2026-07-16T13:05:00Z",
			"2026-07-16T17:00:00Z", "")
		if _, err := fx.applyPointer(pointer); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(prepared.GenerationPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(prepared.GenerationPath, 0o644); err != nil {
			t.Fatal(err)
		}
		data[len(data)-2] ^= 1
		if err := os.WriteFile(prepared.GenerationPath, data, 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.status("2026-07-16T13:30:00Z"); err == nil {
			t.Fatal("tampered current generation remained authoritative")
		}
	})
}

// TestGlobalRevocationPointerConcurrentExactReplayUsesOneCASPublication checks that concurrent
// applications of one signed pointer return the same publication and make only one state change.
func TestGlobalRevocationPointerConcurrentExactReplayUsesOneCASPublication(t *testing.T) {
	requireMappedRoot(t)
	fx := newGlobalRevocationTestFixture(t)
	prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
	registered := fx.registerGeneration(prepared)
	pointer := fx.preparePointer(registered, "bootstrap", "2026-07-16T13:05:00Z",
		"2026-07-16T17:00:00Z", "")
	signature := signFixtureDocument(t, fx.fixture.root, fx.pointerKey, pointer.PointerPath,
		revocationPointerSignatureNamespace, "concurrent-pointer")
	config := ApplyGlobalRevocationPointerConfig{
		PointerPath: pointer.PointerPath, PointerDocumentSHA256: pointer.PointerDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: fx.impact.TaskManifestStoreRoot,
		OutputStoreRoot: fx.impact.OutputStoreRoot, StateRoot: fx.stateRoot,
		ExternalReviewAllowedSignersPath:     fx.impact.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: fx.revocationPolicy,
		ExternalGenerationAllowedSignersPath: fx.generationPolicy,
		ExternalPointerAllowedSignersPath:    fx.pointerPolicy,
	}
	const workers = 8
	results := make([]ApplyGlobalRevocationPointerResult, workers)
	errorsByWorker := make([]error, workers)
	var group sync.WaitGroup
	for index := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			results[index], errorsByWorker[index] = ApplyGlobalRevocationPointer(config)
		}()
	}
	group.Wait()
	nonIdempotent := 0
	for index, err := range errorsByWorker {
		if err != nil || results[index].Publication.PublicationID != results[0].Publication.PublicationID {
			t.Fatalf("concurrent exact replay %d diverged: result=%#v err=%v", index, results[index], err)
		}
		if !results[index].Idempotent {
			nonIdempotent++
		}
	}
	if nonIdempotent != 1 {
		t.Fatalf("concurrent exact replay published %d non-idempotent transitions", nonIdempotent)
	}
}

func signFixtureDocument(t *testing.T, root, keyPath, sourcePath, namespace, name string) string {
	t.Helper()
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, name+"-to-sign.json")
	if err := os.WriteFile(destination, data, 0o644); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", keyPath, "-n", namespace, destination)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sign fixture document: %v: %s", err, output)
	}
	return destination + ".sig"
}

func shortFixtureID(value string) string {
	parts := strings.Split(value, ":")
	last := parts[len(parts)-1]
	if len(last) > 12 {
		return last[:12]
	}
	return last
}

// TestGlobalRevocationGenerationCanonicalIdentityRejectsSelfConsistentEntryRewrite checks that
// recomputing the generation identity cannot authorize a changed receipt digest. It also checks the
// original document's trailing newline.
func TestGlobalRevocationGenerationCanonicalIdentityRejectsSelfConsistentEntryRewrite(t *testing.T) {
	requireMappedRoot(t)
	fx := newGlobalRevocationTestFixture(t)
	prepared := fx.prepareGeneration("2026-07-16T13:00:00Z", "2026-07-16T18:00:00Z", nil)
	changed := prepared.Generation
	changed.Entries = append([]GlobalRevocationGenerationEntry(nil), changed.Entries...)
	changed.Entries[0].ReviewReceiptDocumentSHA256 = "sha256:" + strings.Repeat("f", 64)
	coreBytes, _ := jsonMarshalForTest(changed.GlobalRevocationGenerationCore)
	changed.GenerationPayloadSHA256 = digestBytes(coreBytes)
	changed.GenerationID = "task-evidence-revocation-generation:" + strings.TrimPrefix(changed.GenerationPayloadSHA256, "sha256:")
	if err := verifyGlobalRevocationGenerationEntries(changed, fx.impact.TaskManifestStoreRoot,
		fx.impact.OutputStoreRoot, fx.impact.ExternalAllowedSignersPath,
		fx.impact.ExternalReviewPolicyAllowedSignersPath, fx.revocationPolicy); err == nil ||
		!strings.Contains(err.Error(), "differs from its exact signed ancestry") {
		t.Fatalf("self-consistent generation entry rewrite escaped ancestry verification: %v", err)
	}
	original, _ := os.ReadFile(prepared.GenerationPath)
	if !bytes.HasSuffix(original, []byte("\n")) {
		t.Fatal("canonical generation document lost newline")
	}
}

func jsonMarshalForTest(value any) ([]byte, error) {
	return json.Marshal(value)
}
