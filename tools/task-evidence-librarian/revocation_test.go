package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestPostReviewRevocationRegistryInvalidatesWithoutMutatingReceipt checks that a signed revocation
// reuses its registry record on replay and invalidates matching evidence while preserving the
// original receipt and historical pack.
func TestPostReviewRevocationRegistryInvalidatesWithoutMutatingReceipt(t *testing.T) {
	requireMappedRoot(t)
	fixture, impactConfig, pack := newImpactFixture(t, materializationFixtureOptions{},
		"2026-07-16T13:30:00Z", nil)
	receiptPath := filepath.Join(impactConfig.TaskManifestStoreRoot,
		filepath.FromSlash(loadManifestAdmission(t, impactConfig.TaskManifestPath).ReceiptObjectPath))
	packPath, err := immutableObjectPath(impactConfig.OutputStoreRoot, "evidence-packs", pack.PackPayloadSHA256, ".json")
	if err != nil {
		t.Fatal(err)
	}
	receiptBefore := mustReadFile(t, receiptPath)
	packBefore := mustReadFile(t, packPath)
	prepared, registered, revocationPolicy, signaturePath := registerFixtureRevocation(t, fixture,
		impactConfig, "erroneous_review", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
	impactConfig.ExternalRevocationAllowedSignersPath = revocationPolicy

	second, err := RegisterPostReviewRevocation(RegisterRevocationConfig{
		StatementPath: prepared.StatementPath, StatementDocumentSHA256: prepared.StatementDocumentSHA256,
		SignaturePath: signaturePath, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
		OutputStoreRoot:                      impactConfig.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: revocationPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.RecordPath != registered.RecordPath || second.Record.RecordID != registered.Record.RecordID {
		t.Fatal("identical signed revocation did not reuse one immutable registry record")
	}
	result, err := AssessEvidenceImpact(impactConfig)
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.State != "impact_detected" || result.Manifest.CurrentProjectionEligible ||
		result.Manifest.RevocationRegistry.State != "verified_signed_closure" ||
		result.Manifest.RevocationRegistry.EvaluatedRecordCount != 1 ||
		result.Manifest.RevocationRegistry.EffectiveRevocationCount != 1 ||
		!hasGovernedRevocation(result.Manifest.ReferenceReasons, prepared.Statement.StatementID) ||
		len(result.Manifest.ImpactedPacks) != 1 ||
		!hasGovernedRevocation(result.Manifest.ImpactedPacks[0].Reasons, prepared.Statement.StatementID) {
		t.Fatalf("signed post-review revocation did not invalidate the exact ancestry: %#v", result.Manifest)
	}
	if result.Manifest.ChangeAuthorityState != "state_derived_only" ||
		result.Manifest.RevocationTrustPolicySHA256 != digestFile(t, revocationPolicy) {
		t.Fatal("registry authority was confused with caller-declared change authority")
	}
	if !bytes.Equal(receiptBefore, mustReadFile(t, receiptPath)) {
		t.Fatal("post-review revocation mutated the original signed receipt")
	}
	if !bytes.Equal(packBefore, mustReadFile(t, packPath)) {
		t.Fatal("post-review revocation mutated the historical pack bytes")
	}
	info, err := os.Stat(packPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o444 {
		t.Fatalf("historical pack permissions = %o, want 0444", got)
	}
}

// TestPostReviewRevocationRegistryIsBitemporalAndKeepsScheduledSemantics checks that a revocation
// with an earlier effective date is absent from assessments before issuance and applies at issue
// time.
func TestPostReviewRevocationRegistryIsBitemporalAndKeepsScheduledSemantics(t *testing.T) {
	requireMappedRoot(t)
	fixture, impactConfig, pack := newImpactFixture(t, materializationFixtureOptions{},
		"2026-07-16T12:45:00Z", nil)
	_, _, revocationPolicy, _ := registerFixtureRevocation(t, fixture, impactConfig,
		"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
	impactConfig.ExternalRevocationAllowedSignersPath = revocationPolicy
	writeImpactRequest(t, impactConfig.RequestPath, impactRequestForPack(pack,
		impactConfig.TaskManifestDocumentSHA256, "2026-07-16T12:45:00Z", nil))
	historical, err := AssessEvidenceImpact(impactConfig)
	if err != nil {
		t.Fatal(err)
	}
	if historical.Manifest.State != "clear" || historical.Manifest.RevocationRegistry.State != "verified_empty" ||
		historical.Manifest.RevocationRegistry.EvaluatedRecordCount != 0 ||
		len(historical.Manifest.ReferenceReasons) != 0 || len(historical.Manifest.ImpactedPacks) != 0 {
		t.Fatalf("later-issued revocation leaked into historical assessment: %#v", historical.Manifest)
	}
	writeImpactRequest(t, impactConfig.RequestPath, impactRequestForPack(pack,
		impactConfig.TaskManifestDocumentSHA256, "2026-07-16T13:00:00Z", nil))
	current, err := AssessEvidenceImpact(impactConfig)
	if err != nil || !hasImpactReason(current.Manifest.ReferenceReasons, "review_revoked") {
		t.Fatalf("revocation was not applied at issue time: %v %#v", err, current.Manifest)
	}
}

// TestPostReviewRevocationIsScopedToExactReviewedAncestry checks that revocation affects only the
// pack with the matching receipt and manifest ancestry.
func TestPostReviewRevocationIsScopedToExactReviewedAncestry(t *testing.T) {
	requireMappedRoot(t)
	fixture, impactConfig, referencePack := newImpactFixture(t, materializationFixtureOptions{},
		"2026-07-16T13:30:00Z", nil)
	foreignPack := addSecondReviewedPack(t, fixture, "2026-07-18T12:15:00Z", "")
	_, _, policy, _ := registerFixtureRevocation(t, fixture, impactConfig,
		"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
	impactConfig.ExternalRevocationAllowedSignersPath = policy
	writeImpactRequest(t, impactConfig.RequestPath, impactRequestForPack(referencePack,
		impactConfig.TaskManifestDocumentSHA256, "2026-07-16T13:30:00Z", nil))
	result, err := AssessEvidenceImpact(impactConfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Manifest.ImpactedPacks) != 1 ||
		result.Manifest.ImpactedPacks[0].PackID != referencePack.PackID ||
		result.Manifest.ImpactedPacks[0].PackID == foreignPack.PackID ||
		result.Manifest.Traversal.UnaffectedPackCount != 1 {
		t.Fatalf("post-review revocation escaped its exact receipt/manifest ancestry: %#v", result.Manifest)
	}
}

// TestPostReviewRevocationRejectsConflictReplayScopeTimeAndTrustFailures checks rejection of
// conflicting statements, replayed records or signatures, duplicate JSON keys, mismatched trust,
// and invalid effective or authorization times.
func TestPostReviewRevocationRejectsConflictReplayScopeTimeAndTrustFailures(t *testing.T) {
	requireMappedRoot(t)
	t.Run("conflicting signed statements", func(t *testing.T) {
		fixture, impactConfig, pack := newImpactFixture(t, materializationFixtureOptions{},
			"2026-07-16T13:30:00Z", nil)
		_, _, policy, _ := registerFixtureRevocation(t, fixture, impactConfig,
			"erroneous_review", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
		registerFixtureRevocationWithPolicy(t, fixture, impactConfig, policy,
			"policy_violation", "2026-07-16T12:40:00Z", "2026-07-16T13:05:00Z")
		impactConfig.ExternalRevocationAllowedSignersPath = policy
		writeImpactRequest(t, impactConfig.RequestPath, impactRequestForPack(pack,
			impactConfig.TaskManifestDocumentSHA256, "2026-07-16T13:30:00Z", nil))
		if _, err := AssessEvidenceImpact(impactConfig); err == nil || !strings.Contains(err.Error(), "conflicting statements") {
			t.Fatalf("conflicting irreversible revocations were accepted: %v", err)
		}
	})

	t.Run("record replay under wrong identity", func(t *testing.T) {
		fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
			"2026-07-16T13:30:00Z", nil)
		_, registered, policy, _ := registerFixtureRevocation(t, fixture, impactConfig,
			"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
		impactConfig.ExternalRevocationAllowedSignersPath = policy
		data, err := os.ReadFile(registered.RecordPath)
		if err != nil {
			t.Fatal(err)
		}
		wrong := strings.Repeat("f", 64)
		if strings.Contains(registered.RecordPath, wrong) {
			wrong = strings.Repeat("e", 64)
		}
		wrongPath := filepath.Join(impactConfig.OutputStoreRoot, "task-evidence-revocation-records", "sha256", wrong[:2], wrong+".json")
		if err := os.MkdirAll(filepath.Dir(wrongPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wrongPath, data, 0o444); err != nil {
			t.Fatal(err)
		}
		if _, err := AssessEvidenceImpact(impactConfig); err == nil || !strings.Contains(err.Error(), "path differs") {
			t.Fatalf("registry record replay escaped CAS identity: %v", err)
		}
	})

	t.Run("signature replay", func(t *testing.T) {
		fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
			"2026-07-16T13:30:00Z", nil)
		first, _, policy, firstSignature := registerFixtureRevocation(t, fixture, impactConfig,
			"erroneous_review", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
		_ = first
		second := prepareFixtureRevocation(t, impactConfig, policy, "policy_violation",
			"2026-07-16T12:40:00Z", "2026-07-16T13:05:00Z")
		_, err := RegisterPostReviewRevocation(RegisterRevocationConfig{
			StatementPath: second.StatementPath, StatementDocumentSHA256: second.StatementDocumentSHA256,
			SignaturePath: firstSignature, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
			OutputStoreRoot:                      impactConfig.OutputStoreRoot,
			ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
			ExternalRevocationAllowedSignersPath: policy,
		})
		if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("signature from another statement was replayed: %v", err)
		}
	})

	t.Run("duplicate canonical key", func(t *testing.T) {
		fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
			"2026-07-16T13:30:00Z", nil)
		key := generateReviewKey(t, fixture.root, "duplicate-revocation-key")
		policy := filepath.Join(fixture.root, "duplicate-revocation.allowed_signers")
		writeAllowedSigners(t, policy, "tel-revoker", key+".pub")
		prepared := prepareFixtureRevocation(t, impactConfig, policy, "operator_revoked",
			"2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
		document, err := os.ReadFile(prepared.StatementPath)
		if err != nil {
			t.Fatal(err)
		}
		duplicate := []byte("{\n  \"statement_id\": \"" + prepared.Statement.StatementID + "\",\n")
		document = bytes.Replace(document, []byte("{\n"), duplicate, 1)
		if err := os.Remove(prepared.StatementPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prepared.StatementPath, document, 0o444); err != nil {
			t.Fatal(err)
		}
		signature := signRevocationStatement(t, fixture.root, key, prepared.StatementPath,
			prepared.Statement.StatementID)
		_, err = RegisterPostReviewRevocation(RegisterRevocationConfig{
			StatementPath: prepared.StatementPath, StatementDocumentSHA256: digestBytes(document),
			SignaturePath: signature, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
			OutputStoreRoot:                      impactConfig.OutputStoreRoot,
			ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
			ExternalRevocationAllowedSignersPath: policy,
		})
		if err == nil || !strings.Contains(err.Error(), "not canonical JSON") {
			t.Fatalf("duplicate revocation statement key was accepted: %v", err)
		}
	})

	t.Run("wrong revocation trust root", func(t *testing.T) {
		fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
			"2026-07-16T13:30:00Z", nil)
		_, _, policy, _ := registerFixtureRevocation(t, fixture, impactConfig,
			"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
		otherKey := generateReviewKey(t, fixture.root, "other-revocation-key")
		writeAllowedSigners(t, policy, "tel-revoker", otherKey+".pub")
		impactConfig.ExternalRevocationAllowedSignersPath = policy
		if _, err := AssessEvidenceImpact(impactConfig); err == nil || !strings.Contains(err.Error(), "trust root differs") {
			t.Fatalf("wrong external revocation root authorized registry: %v", err)
		}
	})

	for _, test := range []struct {
		name, effective, issued, expires, want string
	}{
		{"effective before review", "2026-07-16T12:00:00Z", "2026-07-16T13:00:00Z", "2026-07-16T14:00:00Z", "predates the accepted review"},
		{"issued before effective", "2026-07-16T13:10:00Z", "2026-07-16T13:00:00Z", "2026-07-16T14:00:00Z", "predates its effective"},
		{"expired authorization", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z", "2026-07-16T13:00:00Z", "outside its bounded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
				"2026-07-16T13:30:00Z", nil)
			key := generateReviewKey(t, fixture.root, "time-revocation-key")
			policy := filepath.Join(fixture.root, "time-revocation.allowed_signers")
			writeAllowedSigners(t, policy, "tel-revoker", key+".pub")
			_, err := PreparePostReviewRevocation(PrepareRevocationConfig{
				TaskManifestPath:                     impactConfig.TaskManifestPath,
				TaskManifestDocumentSHA256:           impactConfig.TaskManifestDocumentSHA256,
				TaskManifestStoreRoot:                impactConfig.TaskManifestStoreRoot,
				OutputStoreRoot:                      impactConfig.OutputStoreRoot,
				ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
				ExternalRevocationAllowedSignersPath: policy,
				Issuer:                               "tel-revoker", ReasonCode: "operator_revoked", EffectiveAt: test.effective,
				IssuedAt: test.issued, AuthorizationExpiresAt: test.expires,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("invalid revocation time relation was accepted: %v", err)
			}
		})
	}
}

// TestPostReviewRevocationRegistryRejectsSymlinkAndReusesCASConcurrently checks that concurrent
// registration reuses one record and that assessment rejects a symlink cycle in the registry.
func TestPostReviewRevocationRegistryRejectsSymlinkAndReusesCASConcurrently(t *testing.T) {
	requireMappedRoot(t)
	fixture, impactConfig, _ := newImpactFixture(t, materializationFixtureOptions{},
		"2026-07-16T13:30:00Z", nil)
	prepared, _, policy, signature := registerFixtureRevocation(t, fixture, impactConfig,
		"operator_revoked", "2026-07-16T12:30:00Z", "2026-07-16T13:00:00Z")
	impactConfig.ExternalRevocationAllowedSignersPath = policy
	const workers = 8
	results := make([]RegisterRevocationResult, workers)
	errorsByWorker := make([]error, workers)
	var group sync.WaitGroup
	for index := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			results[index], errorsByWorker[index] = RegisterPostReviewRevocation(RegisterRevocationConfig{
				StatementPath: prepared.StatementPath, StatementDocumentSHA256: prepared.StatementDocumentSHA256,
				SignaturePath: signature, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
				OutputStoreRoot:                      impactConfig.OutputStoreRoot,
				ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
				ExternalRevocationAllowedSignersPath: policy,
			})
		}()
	}
	group.Wait()
	for index, err := range errorsByWorker {
		if err != nil || results[index].RecordPath != results[0].RecordPath {
			t.Fatalf("concurrent registry writer %d did not reuse one CAS object: %v", index, err)
		}
	}
	shaRoot := filepath.Join(impactConfig.OutputStoreRoot, "task-evidence-revocation-records", "sha256")
	prefix := unusedCanonicalRevocationPrefix(t, shaRoot)
	if err := os.Symlink("..", filepath.Join(shaRoot, prefix)); err != nil {
		t.Fatal(err)
	}
	if _, err := AssessEvidenceImpact(impactConfig); err == nil || !strings.Contains(err.Error(), "non-canonical prefix") {
		t.Fatalf("symlink entered revocation registry traversal: %v", err)
	}
}

func unusedCanonicalRevocationPrefix(t *testing.T, shaRoot string) string {
	t.Helper()
	const hexadecimal = "0123456789abcdef"
	for value := 0; value < 256; value++ {
		prefix := string([]byte{hexadecimal[value>>4], hexadecimal[value&0x0f]})
		if _, err := os.Lstat(filepath.Join(shaRoot, prefix)); os.IsNotExist(err) {
			return prefix
		} else if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("revocation CAS test could not find an unused canonical prefix")
	return ""
}

func registerFixtureRevocation(t *testing.T, fixture *testFixture, impactConfig ImpactConfig,
	reason, effectiveAt, issuedAt string) (PrepareRevocationResult, RegisterRevocationResult, string, string) {
	t.Helper()
	key := generateReviewKey(t, fixture.root, "revocation-key")
	policy := filepath.Join(fixture.root, "revocation.allowed_signers")
	writeAllowedSigners(t, policy, "tel-revoker", key+".pub")
	prepared := prepareFixtureRevocation(t, impactConfig, policy, reason, effectiveAt, issuedAt)
	signature := signRevocationStatement(t, fixture.root, key, prepared.StatementPath, prepared.Statement.StatementID)
	registered, err := RegisterPostReviewRevocation(RegisterRevocationConfig{
		StatementPath: prepared.StatementPath, StatementDocumentSHA256: prepared.StatementDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
		OutputStoreRoot:                      impactConfig.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return prepared, registered, policy, signature
}

func registerFixtureRevocationWithPolicy(t *testing.T, fixture *testFixture, impactConfig ImpactConfig,
	policy, reason, effectiveAt, issuedAt string) RegisterRevocationResult {
	t.Helper()
	prepared := prepareFixtureRevocation(t, impactConfig, policy, reason, effectiveAt, issuedAt)
	key := filepath.Join(fixture.root, "revocation-key")
	signature := signRevocationStatement(t, fixture.root, key, prepared.StatementPath, prepared.Statement.StatementID)
	registered, err := RegisterPostReviewRevocation(RegisterRevocationConfig{
		StatementPath: prepared.StatementPath, StatementDocumentSHA256: prepared.StatementDocumentSHA256,
		SignaturePath: signature, TaskManifestStoreRoot: impactConfig.TaskManifestStoreRoot,
		OutputStoreRoot:                      impactConfig.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return registered
}

func prepareFixtureRevocation(t *testing.T, impactConfig ImpactConfig, policy, reason, effectiveAt,
	issuedAt string) PrepareRevocationResult {
	t.Helper()
	result, err := PreparePostReviewRevocation(PrepareRevocationConfig{
		TaskManifestPath:                     impactConfig.TaskManifestPath,
		TaskManifestDocumentSHA256:           impactConfig.TaskManifestDocumentSHA256,
		TaskManifestStoreRoot:                impactConfig.TaskManifestStoreRoot,
		OutputStoreRoot:                      impactConfig.OutputStoreRoot,
		ExternalReviewAllowedSignersPath:     impactConfig.ExternalAllowedSignersPath,
		ExternalRevocationAllowedSignersPath: policy,
		Issuer:                               "tel-revoker", ReasonCode: reason, EffectiveAt: effectiveAt, IssuedAt: issuedAt,
		AuthorizationExpiresAt: "2026-07-16T14:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func signRevocationStatement(t *testing.T, root, keyPath, statementPath, identity string) string {
	t.Helper()
	data, err := os.ReadFile(statementPath)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimPrefix(identity, "task-evidence-revocation:")[:12]
	payloadPath := filepath.Join(root, "revocation-to-sign-"+base+".json")
	if err := os.WriteFile(payloadPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", keyPath,
		"-n", revocationSignatureNamespace, payloadPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sign revocation statement: %v: %s", err, output)
	}
	return payloadPath + ".sig"
}

func loadManifestAdmission(t *testing.T, manifestPath string) ReviewAdmission {
	t.Helper()
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest TaskEvidenceManifest
	if err := decodeStrictCanonical(data, &manifest); err != nil || manifest.ReviewAdmission == nil {
		t.Fatalf("load reviewed manifest admission: %v", err)
	}
	return *manifest.ReviewAdmission
}

func hasGovernedRevocation(reasons []ImpactReason, statementID string) bool {
	for _, reason := range reasons {
		if reason.ReasonCode == "review_revoked" && reason.Origin == "governed_revocation_registry" &&
			reason.ChangeID == statementID && reason.ObservedState == "post_review_revocation_effective" {
			return true
		}
	}
	return false
}

func digestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return digestBytes(data)
}
