package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

func automaticReviewIssuerAdmissionPresent(admission ReviewAdmission) bool {
	for _, value := range []string{
		admission.AutomaticReviewIssuerPolicyID, admission.AutomaticReviewIssuerPolicyPayloadSHA256,
		admission.AutomaticReviewIssuerPolicyDocumentSHA256, admission.AutomaticReviewIssuerPolicyObjectPath,
		admission.AutomaticReviewReceiptIntentID, admission.AutomaticReviewReceiptIntentPayloadSHA256,
		admission.AutomaticReviewReceiptIntentDocumentSHA256, admission.AutomaticReviewReceiptIntentObjectPath,
		admission.AutomaticReviewIssuerDecisionID, admission.AutomaticReviewIssuerDecisionPayloadSHA256,
		admission.AutomaticReviewIssuerDecisionDocumentSHA256, admission.AutomaticReviewIssuerDecisionObjectPath,
		admission.AutomaticReviewIssuerIntentID, admission.AutomaticReviewIssuerIntentPayloadSHA256,
		admission.AutomaticReviewIssuerIntentDocumentSHA256, admission.AutomaticReviewIssuerIntentObjectPath,
		admission.AutomaticReviewIssuerLedgerAnchorHeadID,
		admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256,
		admission.AutomaticReviewIssuerLedgerAnchorDecisionID,
		admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256,
		admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256,
	} {
		if value != "" {
			return true
		}
	}
	return admission.AutomaticReviewIssuerDecisionSequence != 0 ||
		admission.AutomaticReviewIssuerIntentSequence != 0 ||
		admission.AutomaticReviewIssuerLedgerAnchorSequence != 0
}

func validateReviewedManifestForMaterialization(config MaterializeConfig, admitted TaskEvidenceManifest, materializedAt string) error {
	if admitted.ReviewAdmission != nil &&
		admitted.ReviewAdmission.AdmissionMethod == automaticReviewAdmissionMethod {
		return withAutomaticReviewMaterializationAuthority(config, admitted, materializedAt, nil)
	}
	receipt, err := validateReviewedManifestReference(
		config.TaskManifestStoreRoot,
		config.ExternalAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
		admitted,
	)
	if err != nil {
		return err
	}
	return validateReviewAtMaterializationTime(receipt, materializedAt)
}

func withAutomaticReviewMaterializationAuthority(config MaterializeConfig, admitted TaskEvidenceManifest,
	materializedAt string, operation func() error) error {
	if admitted.ReviewAdmission == nil ||
		admitted.ReviewAdmission.AdmissionMethod != automaticReviewAdmissionMethod {
		if operation != nil {
			return operation()
		}
		return nil
	}
	if config.ExternalAutomaticReviewLedgerStoreRoot == "" {
		return errors.New("automatic review materialization requires the external decision ledger store")
	}
	admission := *admitted.ReviewAdmission
	return withAutomaticReviewLedgerReadLock(config.ExternalAutomaticReviewLedgerStoreRoot,
		func(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead) error {
			receipt, err := validateReviewedManifestReference(
				config.TaskManifestStoreRoot, config.ExternalAllowedSignersPath,
				config.ExternalReviewPolicyAllowedSignersPath, admitted)
			if err != nil {
				return err
			}
			if err := validateReviewAtMaterializationTime(receipt, materializedAt); err != nil {
				return err
			}
			policyBytes, err := readReviewArtifact(config.TaskManifestStoreRoot,
				admission.ReviewPolicyObjectPath, "task-evidence-automatic-review-policies",
				admission.ReviewPolicyDocumentSHA256, ".json", maxAutomaticReviewPolicyBytes,
				"automatic review policy")
			if err != nil {
				return err
			}
			var policy AutomaticReviewPolicy
			if err := decodeStrictCanonical(policyBytes, &policy); err != nil ||
				validateAutomaticReviewPolicy(policyBytes, policy) != nil {
				return errors.New("automatic review policy is not valid at materialization")
			}
			at, err := parseCanonicalUTC(materializedAt)
			if err != nil {
				return err
			}
			from, _ := parseCanonicalUTC(policy.EffectiveFrom)
			to, _ := parseCanonicalUTC(policy.EffectiveTo)
			if at.Before(from) || !at.Before(to) {
				return errors.New("automatic review policy is not effective at materialization")
			}
			if policy.RevokedAt != "" {
				revokedAt, _ := parseCanonicalUTC(policy.RevokedAt)
				if !at.Before(revokedAt) {
					return errors.New("automatic review policy is revoked at materialization")
				}
			}
			candidatePath, err := immutableObjectPath(config.TaskManifestStoreRoot,
				"task-evidence-manifests", admission.CandidateManifestHash, ".json")
			if err != nil {
				return err
			}
			candidateBytes, err := readImmutableObject(candidatePath,
				"automatic review candidate manifest", maxTaskManifestBytes)
			if err != nil {
				return err
			}
			binding := automaticReviewAuthorityBinding{
				Receipt: receipt, Policy: policy,
				SignatureSHA256: admission.SignatureSHA256, SignerKeySHA256: policy.SignerKeySHA256,
				Inputs: AutomaticReviewInputDigests{
					RequestDocumentSHA256:       admission.ReviewRequestDocumentSHA256,
					CandidateDocumentSHA256:     digestBytes(candidateBytes),
					OverlayDocumentSHA256:       admission.OverlayDocumentSHA256,
					ReceiptDocumentSHA256:       admission.ReceiptDocumentSHA256,
					ReviewPolicyDocumentSHA256:  admission.ReviewPolicyDocumentSHA256,
					ReviewPolicySignatureSHA256: admission.ReviewPolicySignatureSHA256,
					ReviewPolicyTrustSHA256:     admission.ReviewPolicyTrustSHA256,
					SignerTrustSHA256:           admission.TrustPolicySHA256,
				},
			}
			current, err := verifyAutomaticReviewLedgerAuthorityBound(store, head, "",
				admission.AutomaticReviewDecisionDocumentSHA256, binding)
			if err != nil {
				return err
			}
			if err := verifyAutomaticReviewAdmissionAnchorBound(store, head, admission); err != nil {
				return err
			}
			if err := validateAutomaticAuthorityFileSeparation(
				current.AcceptedExternalObjectPath,
				filepath.Join(config.TaskManifestStoreRoot,
					filepath.FromSlash(admission.AutomaticReviewDecisionObjectPath)),
				"automatic review accepted decision"); err != nil {
				return err
			}
			if err := validateAutomaticAuthorityFileSeparation(
				current.IntentExternalObjectPath,
				filepath.Join(config.TaskManifestStoreRoot,
					filepath.FromSlash(admission.AutomaticReviewIntentObjectPath)),
				"automatic review intent"); err != nil {
				return err
			}
			if policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
				if err := validateAutomaticReviewIssuerMaterializationAuthority(config, admission, policy, receipt); err != nil {
					return err
				}
			}
			if operation != nil {
				if err := operation(); err != nil {
					return err
				}
				if policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
					return validateAutomaticReviewIssuerMaterializationAuthority(config, admission, policy, receipt)
				}
			}
			return nil
		})
}

func validateAutomaticReviewIssuerMaterializationAuthority(config MaterializeConfig, admission ReviewAdmission,
	policy AutomaticReviewPolicy, receipt ReviewReceipt) error {
	if config.ExternalAutomaticReviewIssuerLedgerStoreRoot == "" {
		return errors.New("automatically issued policy materialization requires the external issuer ledger store")
	}
	acceptedPath, err := immutableObjectPath(config.ExternalAutomaticReviewIssuerLedgerStoreRoot,
		"task-evidence-automatic-review-issuer-decisions",
		admission.AutomaticReviewIssuerDecisionDocumentSHA256, ".json")
	if err != nil {
		return err
	}
	authority, err := readAutomaticReviewIssuerAuthority(
		config.ExternalAutomaticReviewIssuerLedgerStoreRoot, acceptedPath,
		admission.AutomaticReviewIssuerDecisionDocumentSHA256, policy, receipt,
		admission.ReviewPolicySignatureSHA256, AutomaticReviewIssuerInputDigests{
			RequestDocumentSHA256:        admission.ReviewRequestDocumentSHA256,
			CandidateDocumentSHA256:      policy.CandidateManifestDocumentSHA256,
			OverlayDocumentSHA256:        admission.OverlayDocumentSHA256,
			IntentDocumentSHA256:         admission.AutomaticReviewReceiptIntentDocumentSHA256,
			StandingPolicyDocumentSHA256: admission.AutomaticReviewIssuerPolicyDocumentSHA256,
			IssuerTrustSHA256:            admission.ReviewPolicyTrustSHA256,
			ReceiptSignerTrustSHA256:     admission.TrustPolicySHA256,
		}, admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256)
	if err != nil {
		return fmt.Errorf("automatic review issuer materialization authority: %w", err)
	}
	if authority.Accepted.DecisionID != admission.AutomaticReviewIssuerDecisionID ||
		authority.Accepted.DecisionPayloadSHA256 != admission.AutomaticReviewIssuerDecisionPayloadSHA256 ||
		authority.Accepted.Sequence != admission.AutomaticReviewIssuerDecisionSequence ||
		authority.Intent.DecisionID != admission.AutomaticReviewIssuerIntentID ||
		authority.Intent.DecisionPayloadSHA256 != admission.AutomaticReviewIssuerIntentPayloadSHA256 ||
		authority.IntentDocumentSHA256 != admission.AutomaticReviewIssuerIntentDocumentSHA256 ||
		authority.StandingPolicy.PolicyID != admission.AutomaticReviewIssuerPolicyID ||
		authority.StandingPolicy.PolicyPayloadSHA256 != admission.AutomaticReviewIssuerPolicyPayloadSHA256 ||
		authority.ReceiptIntent.IntentID != admission.AutomaticReviewReceiptIntentID ||
		authority.ReceiptIntent.IntentPayloadSHA256 != admission.AutomaticReviewReceiptIntentPayloadSHA256 ||
		authority.Anchor.DecisionID != admission.AutomaticReviewIssuerLedgerAnchorDecisionID ||
		authority.Anchor.DecisionPayloadSHA256 != admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256 ||
		authority.Anchor.Sequence != admission.AutomaticReviewIssuerLedgerAnchorSequence {
		return errors.New("automatic review issuer external authority differs from retained admission")
	}
	headCore := AutomaticReviewIssuerLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewIssuerLedgerHeadKind,
		Sequence: authority.Anchor.Sequence, DecisionID: authority.Anchor.DecisionID,
		DecisionPayloadSHA256:  authority.Anchor.DecisionPayloadSHA256,
		DecisionDocumentSHA256: authority.AnchorDocumentSHA256,
	}
	headCoreBytes, _ := json.Marshal(headCore)
	headPayload := digestBytes(headCoreBytes)
	if headPayload != admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256 ||
		"task-evidence-automatic-review-issuer-head:"+strings.TrimPrefix(headPayload, "sha256:") !=
			admission.AutomaticReviewIssuerLedgerAnchorHeadID {
		return errors.New("automatic review issuer ledger head anchor differs from retained admission")
	}
	for _, item := range []struct {
		collection string
		digest     string
		retained   string
		label      string
	}{
		{"task-evidence-automatic-review-issuer-decisions", admission.AutomaticReviewIssuerDecisionDocumentSHA256,
			admission.AutomaticReviewIssuerDecisionObjectPath, "automatic review issuer accepted decision"},
		{"task-evidence-automatic-review-issuer-decisions", admission.AutomaticReviewIssuerIntentDocumentSHA256,
			admission.AutomaticReviewIssuerIntentObjectPath, "automatic review issuer intent"},
		{"task-evidence-automatic-review-issuer-policies", admission.AutomaticReviewIssuerPolicyDocumentSHA256,
			admission.AutomaticReviewIssuerPolicyObjectPath, "automatic review issuer standing policy"},
		{"task-evidence-automatic-review-intents", admission.AutomaticReviewReceiptIntentDocumentSHA256,
			admission.AutomaticReviewReceiptIntentObjectPath, "automatic review receipt intent"},
	} {
		external, pathErr := immutableObjectPath(config.ExternalAutomaticReviewIssuerLedgerStoreRoot,
			item.collection, item.digest, ".json")
		if pathErr != nil {
			return pathErr
		}
		if err := validateAutomaticAuthorityFileSeparation(external,
			filepath.Join(config.TaskManifestStoreRoot, filepath.FromSlash(item.retained)), item.label); err != nil {
			return err
		}
	}
	return nil
}

// validateReviewedManifestReference verifies the complete immutable review
// ancestry and external trust root without asserting that the review remains
// active at a later transaction time. Invalidation needs this narrower
// reference authority so an expired or effectively revoked review can still be
// identified and quarantined without treating it as active materialization
// authority.
func validateReviewedManifestReference(
	taskManifestStoreRoot string,
	externalAllowedSignersPath string,
	externalAutomaticPolicyAllowedSignersPath string,
	admitted TaskEvidenceManifest,
) (ReviewReceipt, error) {
	var zero ReviewReceipt
	if admitted.State != "complete" || admitted.ReviewAdmission == nil {
		return zero, errors.New("evidence packs require an accepted task-scoped reviewed manifest")
	}
	admission := *admitted.ReviewAdmission
	candidatePath, err := immutableObjectPath(taskManifestStoreRoot, "task-evidence-manifests", admission.CandidateManifestHash, ".json")
	if err != nil {
		return zero, err
	}
	candidateBytes, err := readImmutableObject(candidatePath, "candidate task evidence manifest", maxTaskManifestBytes)
	if err != nil {
		return zero, err
	}
	var candidate TaskEvidenceManifest
	if err := decodeStrictCanonical(candidateBytes, &candidate); err != nil {
		return zero, fmt.Errorf("candidate task evidence manifest: %w", err)
	}
	if err := validateTaskEvidenceManifest(candidate); err != nil {
		return zero, fmt.Errorf("candidate task evidence manifest: %w", err)
	}
	if candidate.State != "partial" || candidate.ManifestID != admission.CandidateManifestID || candidate.ManifestHash != admission.CandidateManifestHash {
		return zero, errors.New("review admission candidate binding is invalid")
	}

	overlayBytes, err := readReviewArtifact(taskManifestStoreRoot, admission.OverlayObjectPath,
		"task-evidence-overlays", admission.OverlayDocumentSHA256, ".json", maxReviewOverlayBytes, "review overlay")
	if err != nil {
		return zero, err
	}
	receiptBytes, err := readReviewArtifact(taskManifestStoreRoot, admission.ReceiptObjectPath,
		"task-evidence-review-receipts", admission.ReceiptDocumentSHA256, ".json", maxReviewReceiptBytes, "review receipt")
	if err != nil {
		return zero, err
	}
	signatureBytes, err := readReviewArtifact(taskManifestStoreRoot, admission.SignatureObjectPath,
		"task-evidence-review-signatures", admission.SignatureSHA256, ".sshsig", maxReviewSignatureBytes, "review signature")
	if err != nil {
		return zero, err
	}
	retainedPolicy, err := readReviewArtifact(taskManifestStoreRoot, admission.TrustPolicyObjectPath,
		"task-evidence-review-trust-policies", admission.TrustPolicySHA256, ".allowed_signers", maxAllowedSignersBytes, "retained review trust policy")
	if err != nil {
		return zero, err
	}
	var automaticPolicyBytes, automaticPolicySignature, automaticPolicyTrust, automaticRequestBytes []byte
	var automaticDecisionBytes, automaticIntentBytes []byte
	var automaticIssuerPolicyBytes, automaticReceiptIntentBytes, automaticIssuerDecisionBytes, automaticIssuerIntentBytes []byte
	var externalAutomaticPolicyTrust []byte
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		if externalAutomaticPolicyAllowedSignersPath == "" {
			return zero, errors.New("automatic review ancestry requires an external policy-reviewer trust root")
		}
		automaticPolicyBytes, err = readReviewArtifact(taskManifestStoreRoot, admission.ReviewPolicyObjectPath,
			"task-evidence-automatic-review-policies", admission.ReviewPolicyDocumentSHA256, ".json",
			maxAutomaticReviewPolicyBytes, "automatic review policy")
		if err != nil {
			return zero, err
		}
		automaticPolicySignature, err = readReviewArtifact(taskManifestStoreRoot, admission.ReviewPolicySignatureObjectPath,
			"task-evidence-automatic-review-policy-signatures", admission.ReviewPolicySignatureSHA256, ".sshsig",
			maxReviewSignatureBytes, "automatic review policy signature")
		if err != nil {
			return zero, err
		}
		automaticPolicyTrust, err = readReviewArtifact(taskManifestStoreRoot, admission.ReviewPolicyTrustObjectPath,
			"task-evidence-automatic-review-policy-trust", admission.ReviewPolicyTrustSHA256, ".allowed_signers",
			maxAllowedSignersBytes, "automatic review policy trust")
		if err != nil {
			return zero, err
		}
		externalAutomaticPolicyTrust, err = readStableFile(externalAutomaticPolicyAllowedSignersPath,
			"external automatic review policy allowed signers", maxAllowedSignersBytes)
		if err != nil || !bytes.Equal(externalAutomaticPolicyTrust, automaticPolicyTrust) ||
			digestBytes(externalAutomaticPolicyTrust) != admission.ReviewPolicyTrustSHA256 {
			return zero, errors.New("external automatic review policy trust does not match retained ancestry")
		}
		if err := validateExternalTrustRootFile(externalAutomaticPolicyAllowedSignersPath,
			filepath.Join(taskManifestStoreRoot, filepath.FromSlash(admission.ReviewPolicyTrustObjectPath)),
			"automatic review policy"); err != nil {
			return zero, err
		}
		automaticRequestBytes, err = readReviewArtifact(taskManifestStoreRoot, admission.ReviewRequestObjectPath,
			"task-evidence-automatic-review-requests", admission.ReviewRequestDocumentSHA256, ".json",
			maxRequestBytes, "automatic review request")
		if err != nil {
			return zero, err
		}
		automaticDecisionBytes, err = readReviewArtifact(taskManifestStoreRoot,
			admission.AutomaticReviewDecisionObjectPath,
			"task-evidence-automatic-review-accepted-decisions",
			admission.AutomaticReviewDecisionDocumentSHA256, ".json",
			maxAutomaticReviewDecisionBytes, "retained automatic review accepted decision")
		if err != nil {
			return zero, err
		}
		automaticIntentBytes, err = readReviewArtifact(taskManifestStoreRoot,
			admission.AutomaticReviewIntentObjectPath,
			"task-evidence-automatic-review-intents",
			admission.AutomaticReviewIntentDocumentSHA256, ".json",
			maxAutomaticReviewDecisionBytes, "retained automatic review intent")
		if err != nil {
			return zero, err
		}
		if admission.AutomaticReviewIssuerPolicyDocumentSHA256 != "" {
			automaticIssuerPolicyBytes, err = readReviewArtifact(taskManifestStoreRoot,
				admission.AutomaticReviewIssuerPolicyObjectPath,
				"task-evidence-automatic-review-issuer-policies",
				admission.AutomaticReviewIssuerPolicyDocumentSHA256, ".json",
				maxAutomaticReviewIssuerPolicyBytes, "retained automatic review issuer policy")
			if err != nil {
				return zero, err
			}
			automaticReceiptIntentBytes, err = readReviewArtifact(taskManifestStoreRoot,
				admission.AutomaticReviewReceiptIntentObjectPath,
				"task-evidence-automatic-review-receipt-intents",
				admission.AutomaticReviewReceiptIntentDocumentSHA256, ".json",
				maxAutomaticReviewIntentBytes, "retained automatic review receipt intent")
			if err != nil {
				return zero, err
			}
			automaticIssuerDecisionBytes, err = readReviewArtifact(taskManifestStoreRoot,
				admission.AutomaticReviewIssuerDecisionObjectPath,
				"task-evidence-automatic-review-issuer-accepted-decisions",
				admission.AutomaticReviewIssuerDecisionDocumentSHA256, ".json",
				maxAutomaticReviewIssuerDecisionBytes, "retained automatic review issuer accepted decision")
			if err != nil {
				return zero, err
			}
			automaticIssuerIntentBytes, err = readReviewArtifact(taskManifestStoreRoot,
				admission.AutomaticReviewIssuerIntentObjectPath,
				"task-evidence-automatic-review-issuer-intents",
				admission.AutomaticReviewIssuerIntentDocumentSHA256, ".json",
				maxAutomaticReviewIssuerDecisionBytes, "retained automatic review issuer intent")
			if err != nil {
				return zero, err
			}
		}
	}
	externalPolicy, err := readStableFile(externalAllowedSignersPath, "external allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if digestBytes(externalPolicy) != admission.TrustPolicySHA256 || !bytes.Equal(externalPolicy, retainedPolicy) {
		return zero, errors.New("external allowed signers do not match the reviewed manifest trust binding")
	}
	if err := validateExternalTrustRootFile(externalAllowedSignersPath,
		filepath.Join(taskManifestStoreRoot, filepath.FromSlash(admission.TrustPolicyObjectPath)),
		"review"); err != nil {
		return zero, err
	}

	var overlay ReviewOverlay
	if err := decodeStrictCanonical(overlayBytes, &overlay); err != nil {
		return zero, fmt.Errorf("review overlay: %w", err)
	}
	var receipt ReviewReceipt
	if err := decodeStrictCanonical(receiptBytes, &receipt); err != nil {
		return zero, fmt.Errorf("review receipt: %w", err)
	}
	reviewRequest := TaskEvidenceRequest{
		RequestID: admitted.RequestID, RequestPayloadSHA256: admitted.RequestPayloadSHA256,
		TaskEvidenceRequestCore: TaskEvidenceRequestCore{
			RequestedAsOf: admitted.CompiledAt, RegistryGeneration: admitted.RegistryGeneration,
			EvidenceGeneration: admitted.EvidenceGeneration,
		},
	}
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		if err := decodeStrictCanonical(automaticRequestBytes, &reviewRequest); err != nil ||
			validateRequest(&reviewRequest) != nil || digestBytes(automaticRequestBytes) != admission.ReviewRequestDocumentSHA256 {
			return zero, errors.New("retained automatic review request is not canonical and valid")
		}
	}
	if err := validateReviewOverlay(overlay, reviewRequest, candidate); err != nil {
		return zero, err
	}
	if err := validateReviewReceipt(receipt, overlay, overlayBytes, reviewRequest, candidate); err != nil {
		return zero, err
	}
	var automaticPolicy AutomaticReviewPolicy
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		if err := decodeStrictCanonical(automaticPolicyBytes, &automaticPolicy); err != nil ||
			validateAutomaticReviewPolicy(automaticPolicyBytes, automaticPolicy) != nil ||
			validateAutomaticReceiptAgainstPolicy(receipt, automaticPolicy) != nil ||
			receipt.ReviewPolicySHA256 != digestBytes(automaticPolicyBytes) ||
			validateAutomaticReviewPolicyBinding(automaticPolicy, automaticRequestBytes, reviewRequest,
				candidateBytes, candidate, overlayBytes, overlay,
				reviewIntentSHA256(receipt.ReviewReceiptCore)) != nil {
			return zero, errors.New("automatic review policy ancestry is invalid")
		}
		if _, keyErr := exactPrincipalTrustPolicy(externalAutomaticPolicyTrust,
			automaticPolicy.PolicyReviewerPrincipal, automaticPolicy.PolicyReviewerKeySHA256); keyErr != nil ||
			verifyExactKeySSHSIG(automaticPolicyBytes, automaticPolicySignature, externalAutomaticPolicyTrust,
				automaticPolicy.PolicyReviewerPrincipal, automaticReviewPolicySignatureNamespace,
				automaticPolicy.PolicyReviewerKeySHA256) != nil {
			return zero, errors.New("automatic review policy retained signature or trust is invalid")
		}
		if _, keyErr := exactPrincipalTrustPolicy(externalPolicy, receipt.Reviewer,
			automaticPolicy.SignerKeySHA256); keyErr != nil {
			return zero, errors.New("automatic review signer trust differs from reviewed policy")
		}
	}
	if err := validateAllowedSignersPolicy(externalPolicy, receipt.Reviewer); err != nil {
		return zero, fmt.Errorf("allowed signers: %w", err)
	}
	if receipt.Reviewer == automaticReviewPrincipal {
		if err := verifyExactKeySSHSIG(receiptBytes, signatureBytes, externalPolicy, receipt.Reviewer,
			reviewSignatureNamespace, automaticPolicy.SignerKeySHA256); err != nil {
			return zero, fmt.Errorf("automatic review signature verification failed: %w", err)
		}
	} else if err := verifyReviewSSHSIG(receiptBytes, signatureBytes, externalPolicy, receipt.Reviewer); err != nil {
		return zero, fmt.Errorf("review signature verification failed: %w", err)
	}
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		binding := automaticReviewAuthorityBinding{
			Receipt: receipt, Policy: automaticPolicy,
			SignatureSHA256: digestBytes(signatureBytes), SignerKeySHA256: automaticPolicy.SignerKeySHA256,
			Inputs: AutomaticReviewInputDigests{
				RequestDocumentSHA256:       digestBytes(automaticRequestBytes),
				CandidateDocumentSHA256:     digestBytes(candidateBytes),
				OverlayDocumentSHA256:       digestBytes(overlayBytes),
				ReceiptDocumentSHA256:       digestBytes(receiptBytes),
				ReviewPolicyDocumentSHA256:  digestBytes(automaticPolicyBytes),
				ReviewPolicySignatureSHA256: digestBytes(automaticPolicySignature),
				ReviewPolicyTrustSHA256:     digestBytes(automaticPolicyTrust),
				SignerTrustSHA256:           digestBytes(externalPolicy),
			},
		}
		if err := validateRetainedAutomaticReviewAuthority(admission, automaticDecisionBytes,
			automaticIntentBytes, binding); err != nil {
			return zero, err
		}
		if automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			var receiptSignerDecision AutomaticReviewDecision
			if decodeStrictCanonical(automaticDecisionBytes, &receiptSignerDecision) != nil {
				return zero, errors.New("retained automatic review signer decision is invalid")
			}
			expectedReceiptIntent, _ := automaticReviewReceiptIntentFromReceipt(receipt)
			expectedReceiptIntentBytes, _ := marshalDocument(expectedReceiptIntent)
			expectedIssuerInputs := AutomaticReviewIssuerInputDigests{
				RequestDocumentSHA256:        digestBytes(automaticRequestBytes),
				CandidateDocumentSHA256:      digestBytes(candidateBytes),
				OverlayDocumentSHA256:        digestBytes(overlayBytes),
				IntentDocumentSHA256:         digestBytes(expectedReceiptIntentBytes),
				StandingPolicyDocumentSHA256: automaticPolicy.IssuerPolicyDocumentSHA256,
				IssuerTrustSHA256:            digestBytes(automaticPolicyTrust),
				ReceiptSignerTrustSHA256:     digestBytes(externalPolicy),
			}
			if err := validateRetainedAutomaticReviewIssuerAuthority(admission, automaticPolicy, receipt,
				digestBytes(automaticPolicySignature), expectedIssuerInputs, automaticIssuerPolicyBytes,
				automaticReceiptIntentBytes, automaticIssuerDecisionBytes, automaticIssuerIntentBytes,
				receiptSignerDecision); err != nil {
				return zero, err
			}
		} else if automaticReviewIssuerAdmissionPresent(admission) {
			return zero, errors.New("manually reviewed automatic policy cannot carry unattended issuer ancestry")
		}
	}

	expectedAdmission := ReviewAdmission{
		CandidateManifestID: candidate.ManifestID, CandidateManifestHash: candidate.ManifestHash,
		OverlayID: overlay.OverlayID, OverlayPayloadSHA256: overlay.OverlayPayloadSHA256,
		OverlayDocumentSHA256: digestBytes(overlayBytes), OverlayObjectPath: admission.OverlayObjectPath,
		ReceiptID: receipt.ReceiptID, ReceiptPayloadSHA256: receipt.ReceiptPayloadSHA256,
		ReceiptDocumentSHA256: digestBytes(receiptBytes), ReceiptObjectPath: admission.ReceiptObjectPath,
		Reviewer: receipt.Reviewer, Decision: receipt.Decision, ReviewedAt: receipt.ReviewedAt,
		ExpiresAt: receipt.ExpiresAt, RevokedAt: receipt.RevokedAt,
		SignatureFormat: "sshsig-ed25519", SignatureNamespace: reviewSignatureNamespace,
		SignatureSHA256: digestBytes(signatureBytes), SignatureObjectPath: admission.SignatureObjectPath,
		TrustPolicySHA256: digestBytes(externalPolicy), TrustPolicyObjectPath: admission.TrustPolicyObjectPath,
	}
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		expectedAdmission.AdmissionMethod = automaticReviewAdmissionMethod
		expectedAdmission.ReviewPolicyID = automaticPolicy.PolicyID
		expectedAdmission.ReviewPolicyPayloadSHA256 = automaticPolicy.PolicyPayloadSHA256
		expectedAdmission.ReviewPolicyDocumentSHA256 = digestBytes(automaticPolicyBytes)
		expectedAdmission.ReviewPolicyObjectPath = admission.ReviewPolicyObjectPath
		expectedAdmission.ReviewPolicySignatureSHA256 = digestBytes(automaticPolicySignature)
		expectedAdmission.ReviewPolicySignatureObjectPath = admission.ReviewPolicySignatureObjectPath
		expectedAdmission.ReviewPolicySignatureNamespace = automaticReviewPolicySignatureNamespace
		expectedAdmission.ReviewPolicyTrustSHA256 = digestBytes(automaticPolicyTrust)
		expectedAdmission.ReviewPolicyTrustObjectPath = admission.ReviewPolicyTrustObjectPath
		expectedAdmission.ReviewRequestDocumentSHA256 = digestBytes(automaticRequestBytes)
		expectedAdmission.ReviewRequestObjectPath = admission.ReviewRequestObjectPath
		expectedAdmission.AutomaticReviewDecisionID = admission.AutomaticReviewDecisionID
		expectedAdmission.AutomaticReviewDecisionPayloadSHA256 = admission.AutomaticReviewDecisionPayloadSHA256
		expectedAdmission.AutomaticReviewDecisionDocumentSHA256 = digestBytes(automaticDecisionBytes)
		expectedAdmission.AutomaticReviewDecisionObjectPath = admission.AutomaticReviewDecisionObjectPath
		expectedAdmission.AutomaticReviewDecisionSequence = admission.AutomaticReviewDecisionSequence
		expectedAdmission.AutomaticReviewIntentID = admission.AutomaticReviewIntentID
		expectedAdmission.AutomaticReviewIntentPayloadSHA256 = admission.AutomaticReviewIntentPayloadSHA256
		expectedAdmission.AutomaticReviewIntentDocumentSHA256 = digestBytes(automaticIntentBytes)
		expectedAdmission.AutomaticReviewIntentObjectPath = admission.AutomaticReviewIntentObjectPath
		expectedAdmission.AutomaticReviewIntentSequence = admission.AutomaticReviewIntentSequence
		expectedAdmission.AutomaticReviewClaimObjectPath = admission.AutomaticReviewClaimObjectPath
		expectedAdmission.AutomaticReviewClaimDocumentSHA256 = admission.AutomaticReviewClaimDocumentSHA256
		expectedAdmission.AutomaticReviewClaimReceiptSHA256 = admission.AutomaticReviewClaimReceiptSHA256
		expectedAdmission.AutomaticReviewLedgerAnchorHeadID = admission.AutomaticReviewLedgerAnchorHeadID
		expectedAdmission.AutomaticReviewLedgerAnchorPayloadSHA256 = admission.AutomaticReviewLedgerAnchorPayloadSHA256
		expectedAdmission.AutomaticReviewLedgerAnchorSequence = admission.AutomaticReviewLedgerAnchorSequence
		expectedAdmission.AutomaticReviewLedgerAnchorDecisionID = admission.AutomaticReviewLedgerAnchorDecisionID
		expectedAdmission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256 =
			admission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256
		expectedAdmission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256 =
			admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256
		if automaticPolicy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
			expectedAdmission.AutomaticReviewIssuerPolicyID = admission.AutomaticReviewIssuerPolicyID
			expectedAdmission.AutomaticReviewIssuerPolicyPayloadSHA256 = admission.AutomaticReviewIssuerPolicyPayloadSHA256
			expectedAdmission.AutomaticReviewIssuerPolicyDocumentSHA256 = digestBytes(automaticIssuerPolicyBytes)
			expectedAdmission.AutomaticReviewIssuerPolicyObjectPath = admission.AutomaticReviewIssuerPolicyObjectPath
			expectedAdmission.AutomaticReviewReceiptIntentID = admission.AutomaticReviewReceiptIntentID
			expectedAdmission.AutomaticReviewReceiptIntentPayloadSHA256 = admission.AutomaticReviewReceiptIntentPayloadSHA256
			expectedAdmission.AutomaticReviewReceiptIntentDocumentSHA256 = digestBytes(automaticReceiptIntentBytes)
			expectedAdmission.AutomaticReviewReceiptIntentObjectPath = admission.AutomaticReviewReceiptIntentObjectPath
			expectedAdmission.AutomaticReviewIssuerDecisionID = admission.AutomaticReviewIssuerDecisionID
			expectedAdmission.AutomaticReviewIssuerDecisionPayloadSHA256 = admission.AutomaticReviewIssuerDecisionPayloadSHA256
			expectedAdmission.AutomaticReviewIssuerDecisionDocumentSHA256 = digestBytes(automaticIssuerDecisionBytes)
			expectedAdmission.AutomaticReviewIssuerDecisionObjectPath = admission.AutomaticReviewIssuerDecisionObjectPath
			expectedAdmission.AutomaticReviewIssuerDecisionSequence = admission.AutomaticReviewIssuerDecisionSequence
			expectedAdmission.AutomaticReviewIssuerIntentID = admission.AutomaticReviewIssuerIntentID
			expectedAdmission.AutomaticReviewIssuerIntentPayloadSHA256 = admission.AutomaticReviewIssuerIntentPayloadSHA256
			expectedAdmission.AutomaticReviewIssuerIntentDocumentSHA256 = digestBytes(automaticIssuerIntentBytes)
			expectedAdmission.AutomaticReviewIssuerIntentObjectPath = admission.AutomaticReviewIssuerIntentObjectPath
			expectedAdmission.AutomaticReviewIssuerIntentSequence = admission.AutomaticReviewIssuerIntentSequence
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorHeadID = admission.AutomaticReviewIssuerLedgerAnchorHeadID
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256 = admission.AutomaticReviewIssuerLedgerAnchorPayloadSHA256
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorSequence = admission.AutomaticReviewIssuerLedgerAnchorSequence
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorDecisionID = admission.AutomaticReviewIssuerLedgerAnchorDecisionID
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256 = admission.AutomaticReviewIssuerLedgerAnchorDecisionPayloadSHA256
			expectedAdmission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256 = admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256
		}
	}
	if !reflect.DeepEqual(admission, expectedAdmission) || admitted.OverlayIDs[0] != overlay.OverlayID {
		return zero, errors.New("reviewed manifest admission metadata does not match its exact signed artifacts")
	}

	expectedCore := candidate.TaskEvidenceManifestCore
	expectedCore.State = "complete"
	expectedCore.AuthorityState = "reviewed_task_scoped"
	expectedCore.ReviewState = "accepted"
	expectedCore.SignatureState = "verified_detached_review"
	expectedCore.OverlayIDs = []string{overlay.OverlayID}
	expectedCore.ReviewAdmission = &expectedAdmission
	expectedCore.InvalidationKeys = append([]string(nil), candidate.InvalidationKeys...)
	expectedCore.InvalidationKeys = append(expectedCore.InvalidationKeys,
		"overlay="+overlay.OverlayID,
		"review_receipt="+receipt.ReceiptID,
		"review_trust_policy="+admission.TrustPolicySHA256,
	)
	if admission.AdmissionMethod == automaticReviewAdmissionMethod {
		expectedCore.InvalidationKeys = append(expectedCore.InvalidationKeys,
			"automatic_review_policy="+admission.ReviewPolicyDocumentSHA256,
			"automatic_review_decision="+admission.AutomaticReviewDecisionDocumentSHA256,
			"automatic_review_intent="+admission.AutomaticReviewIntentDocumentSHA256,
			"automatic_review_ledger_anchor="+admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256,
		)
		if admission.AutomaticReviewIssuerDecisionDocumentSHA256 != "" {
			expectedCore.InvalidationKeys = append(expectedCore.InvalidationKeys,
				"automatic_review_issuer_policy="+admission.AutomaticReviewIssuerPolicyDocumentSHA256,
				"automatic_review_receipt_intent="+admission.AutomaticReviewReceiptIntentDocumentSHA256,
				"automatic_review_issuer_decision="+admission.AutomaticReviewIssuerDecisionDocumentSHA256,
				"automatic_review_issuer_intent="+admission.AutomaticReviewIssuerIntentDocumentSHA256,
				"automatic_review_issuer_ledger_anchor="+admission.AutomaticReviewIssuerLedgerAnchorDecisionDocumentSHA256,
			)
		}
	}
	sort.Strings(expectedCore.InvalidationKeys)
	expectedCore.InvalidationKeys = compactStrings(expectedCore.InvalidationKeys)
	if !reflect.DeepEqual(admitted.TaskEvidenceManifestCore, expectedCore) {
		return zero, errors.New("reviewed manifest is not the exact deterministic derivation of its signed candidate")
	}
	return receipt, nil
}

func validateReviewAtMaterializationTime(receipt ReviewReceipt, materializedAtText string) error {
	materializedAt, err := parseCanonicalUTC(materializedAtText)
	if err != nil {
		return err
	}
	reviewedAt, _ := parseCanonicalUTC(receipt.ReviewedAt)
	expiresAt, _ := parseCanonicalUTC(receipt.ExpiresAt)
	if materializedAt.Before(reviewedAt) {
		return errors.New("materialization predates the task evidence review")
	}
	if !expiresAt.After(materializedAt) {
		return errors.New("task evidence review is expired at materialization time")
	}
	if receipt.RevokedAt != "" {
		revokedAt, _ := parseCanonicalUTC(receipt.RevokedAt)
		if !revokedAt.After(materializedAt) {
			return errors.New("task evidence review is revoked at materialization time")
		}
	}
	return nil
}

func readReviewArtifact(storeRoot, relative, collection, expectedHash, extension string, maximum int64, label string) ([]byte, error) {
	expected, err := immutableObjectRelative(collection, expectedHash, extension)
	if err != nil {
		return nil, err
	}
	if relative != expected || filepath.IsAbs(relative) || strings.Contains(relative, "\\") {
		return nil, fmt.Errorf("%s object path is not canonical", label)
	}
	absolute := filepath.Join(storeRoot, filepath.FromSlash(relative))
	data, err := readImmutableObject(absolute, label, maximum)
	if err != nil {
		return nil, err
	}
	if digestBytes(data) != expectedHash {
		return nil, fmt.Errorf("%s whole-document SHA-256 is invalid", label)
	}
	return data, nil
}

func readImmutableObject(filePath, label string, maximum int64) ([]byte, error) {
	data, err := readStableFile(filePath, label, maximum)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o444 {
		return nil, fmt.Errorf("%s is not an immutable regular file", label)
	}
	return data, nil
}

func immutableObjectPath(root, collection, payloadHash, extension string) (string, error) {
	relative, err := immutableObjectRelative(collection, payloadHash, extension)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, filepath.FromSlash(relative)), nil
}

func immutableObjectRelative(collection, payloadHash, extension string) (string, error) {
	if !validDigest(payloadHash) || !validBoundedString(collection, 128, false) ||
		strings.ContainsAny(collection, `/\\.`) {
		return "", errors.New("immutable object identity is invalid")
	}
	if extension != ".json" && extension != ".sshsig" && extension != ".allowed_signers" {
		return "", errors.New("immutable object extension is invalid")
	}
	hexDigest := strings.TrimPrefix(payloadHash, "sha256:")
	return filepath.ToSlash(filepath.Join(collection, "sha256", hexDigest[:2], hexDigest+extension)), nil
}
