package main

import (
	"errors"
	"fmt"
)

// readAutomaticReviewRevocationStatus resolves the only signed current
// revocation projection. Automatic review ancestry fails closed when that
// projection is unavailable, expired, invalid, or contains the exact admitted
// manifest/receipt ancestry. The caller reads it before work and again before
// publication to obtain compare-and-swap semantics across materialization.
func readAutomaticReviewRevocationStatus(config MaterializeConfig, manifest TaskEvidenceManifest,
	asOf string, state *globalRevocationStateStore) (GlobalRevocationStatus, error) {
	var zero GlobalRevocationStatus
	if manifest.ReviewAdmission == nil ||
		manifest.ReviewAdmission.AdmissionMethod != automaticReviewAdmissionMethod {
		return zero, nil
	}
	required := []struct{ label, value string }{
		{"global revocation output store", config.RevocationOutputStoreRoot},
		{"global revocation state root", config.RevocationStateRoot},
		{"external revocation allowed signers", config.ExternalRevocationAllowedSignersPath},
		{"external generation allowed signers", config.ExternalGenerationAllowedSignersPath},
		{"external pointer allowed signers", config.ExternalPointerAllowedSignersPath},
		{"external policy-reviewer allowed signers", config.ExternalReviewPolicyAllowedSignersPath},
	}
	for _, field := range required {
		if field.value == "" {
			return zero, fmt.Errorf("automatic review materialization requires %s", field.label)
		}
	}
	status, err := readGlobalRevocationStatusBound(GlobalRevocationStatusConfig{
		TaskManifestStoreRoot:                  config.TaskManifestStoreRoot,
		OutputStoreRoot:                        config.RevocationOutputStoreRoot,
		StateRoot:                              config.RevocationStateRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath,
		AsOf:                                   asOf,
	}, state)
	if err != nil {
		return zero, fmt.Errorf("automatic review signed global revocation status: %w", err)
	}
	admission := *manifest.ReviewAdmission
	expected := digestBytes([]byte(revocationAncestryKey(manifest.ManifestID, manifest.ManifestHash,
		config.TaskManifestDocumentSHA256, admission.ReceiptID)))
	for _, entry := range status.EffectiveRevocations {
		if entry.AncestryKey == expected {
			return zero, errors.New("automatic review ancestry is globally revoked at materialization")
		}
	}
	return status, nil
}
