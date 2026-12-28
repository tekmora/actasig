package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	globalRevocationPointerKind                  = "task_evidence_global_revocation_pointer"
	globalRevocationPointerPublicationKind       = "task_evidence_global_revocation_pointer_publication"
	globalRevocationPointerPublicationState      = "verified_signed_current_pointer"
	globalRevocationPointerCollection            = "task-evidence-revocation-pointers"
	globalRevocationPointerPublicationCollection = "task-evidence-revocation-pointer-publications"
	globalRevocationPointerAlias                 = "task-evidence-revocation-current.json"
	globalRevocationPointerLock                  = ".task-evidence-revocation-current.lock"
)

type globalRevocationStateStore struct {
	path     string
	root     *os.Root
	info     fs.FileInfo
	lock     *os.File
	lockInfo fs.FileInfo
}

func (store *globalRevocationStateStore) verify() error {
	if err := verifyOutputRootBinding(store.path, store.root, store.info); err != nil {
		return err
	}
	current, err := store.root.Stat(".")
	opened, openErr := store.lock.Stat()
	named, namedErr := store.root.Lstat(globalRevocationPointerLock)
	if err != nil || current.Mode().Perm()&0o022 != 0 || openErr != nil || namedErr != nil ||
		opened.Mode().Perm() != 0o600 || named.Mode().Perm() != 0o600 ||
		!os.SameFile(store.lockInfo, opened) || !os.SameFile(opened, named) {
		return errors.New("global revocation state or pointer lock changed during authority operation")
	}
	return nil
}

func PrepareGlobalRevocationPointer(config PrepareGlobalRevocationPointerConfig) (PrepareGlobalRevocationPointerResult, error) {
	var zero PrepareGlobalRevocationPointerResult
	if err := validatePrepareGlobalRevocationPointerConfig(config); err != nil {
		return zero, err
	}
	targetRegistration, targetRegistrationBytes, targetGeneration, err := loadAndVerifySignedGlobalGeneration(
		config.RegistrationPath, config.RegistrationDocumentSHA256,
		globalRevocationVerificationConfigFromPrepare(config))
	if err != nil {
		return zero, err
	}
	updatedAt, _ := parseCanonicalUTC(config.UpdatedAt)
	expiresAt, _ := parseCanonicalUTC(config.ExpiresAt)
	generationExpiresAt, _ := parseCanonicalUTC(targetGeneration.ExpiresAt)
	if !expiresAt.After(updatedAt) || expiresAt.After(generationExpiresAt) {
		return zero, errors.New("global revocation pointer expiry must follow update and not exceed generation expiry")
	}
	pointerPolicy, _, err := readExternalAuthorityFile(config.ExternalPointerAllowedSignersPath,
		"external global revocation pointer allowed signers", maxAllowedSignersBytes)
	if err != nil {
		return zero, err
	}
	if err := validateAllowedSignersPolicy(pointerPolicy, config.Actor); err != nil {
		return zero, fmt.Errorf("global revocation pointer allowed signers: %w", err)
	}

	current, currentGeneration, err := readAndVerifyCurrentGlobalRevocationPointer(
		globalRevocationVerificationConfigFromPrepare(config), false)
	if err != nil {
		return zero, err
	}
	core := GlobalRevocationPointerCore{
		SchemaVersion: schemaVersion, PointerKind: globalRevocationPointerKind,
		CurrentGenerationID:               targetGeneration.GenerationID,
		CurrentGenerationDocumentSHA256:   targetRegistration.GenerationDocumentSHA256,
		CurrentRegistrationID:             targetRegistration.RegistrationID,
		CurrentRegistrationDocumentSHA256: digestBytes(targetRegistrationBytes),
		UpdatedAt:                         config.UpdatedAt, ExpiresAt: config.ExpiresAt, Actor: config.Actor,
		PointerTrustPolicySHA256: digestBytes(pointerPolicy),
		SignatureNamespace:       revocationPointerSignatureNamespace,
	}
	if current == nil {
		if config.Decision != "bootstrap" || config.ExpectPointerID != "" || targetGeneration.BaseGenerationID != nil {
			return zero, errors.New("global revocation pointer bootstrap requires empty state and a root generation")
		}
		core.Decision, core.Revision = "bootstrap", 1
	} else {
		if config.ExpectPointerID == "" || config.ExpectPointerID != current.Pointer.PointerID {
			return zero, errors.New("global revocation pointer compare-and-swap expectation is stale")
		}
		currentUpdatedAt, _ := parseCanonicalUTC(current.Pointer.UpdatedAt)
		if !updatedAt.After(currentUpdatedAt) {
			return zero, errors.New("global revocation pointer update time must advance")
		}
		priorDocument, _ := marshalDocument(current.Pointer)
		core.PriorPointerID = &current.Pointer.PointerID
		priorSHA := digestBytes(priorDocument)
		core.PriorPointerDocumentSHA256 = &priorSHA
		core.Revision = current.Pointer.Revision + 1
		previousGenerationID := current.Pointer.CurrentGenerationID
		previousGenerationSHA := current.Pointer.CurrentGenerationDocumentSHA256
		previousRegistrationID := current.Pointer.CurrentRegistrationID
		previousRegistrationSHA := current.Pointer.CurrentRegistrationDocumentSHA256
		core.PreviousGenerationID, core.PreviousGenerationDocumentSHA256 = &previousGenerationID, &previousGenerationSHA
		core.PreviousRegistrationID, core.PreviousRegistrationDocumentSHA256 = &previousRegistrationID, &previousRegistrationSHA
		switch config.Decision {
		case "promote":
			if targetGeneration.BaseGenerationID == nil ||
				*targetGeneration.BaseGenerationID != current.Pointer.CurrentGenerationID ||
				*targetGeneration.BaseGenerationDocumentSHA256 != current.Pointer.CurrentGenerationDocumentSHA256 {
				return zero, errors.New("promoted global revocation generation does not extend exact current ancestry")
			}
			if err := requireMonotonicRevocationEntries(currentGeneration.Entries, targetGeneration.Entries); err != nil {
				return zero, err
			}
			core.Decision = "promoted"
		case "rollback":
			if current.Pointer.PreviousGenerationID == nil || current.Pointer.PreviousRegistrationID == nil ||
				targetGeneration.GenerationID != *current.Pointer.PreviousGenerationID ||
				targetRegistration.RegistrationID != *current.Pointer.PreviousRegistrationID ||
				targetRegistration.GenerationDocumentSHA256 != *current.Pointer.PreviousGenerationDocumentSHA256 ||
				digestBytes(targetRegistrationBytes) != *current.Pointer.PreviousRegistrationDocumentSHA256 {
				return zero, errors.New("global revocation rollback target is not the exact prior previous generation")
			}
			if err := requireMonotonicRevocationEntries(currentGeneration.Entries, targetGeneration.Entries); err != nil {
				return zero, errors.New("global revocation rollback would silently un-revoke accepted ancestry")
			}
			core.Decision = "rolled_back"
		default:
			return zero, errors.New("global revocation pointer decision is invalid")
		}
	}
	pointer, err := sealGlobalRevocationPointer(core)
	if err != nil {
		return zero, err
	}
	document, err := marshalDocument(pointer)
	if err != nil {
		return zero, err
	}
	path, err := writeImmutableObject(config.OutputStoreRoot, globalRevocationPointerCollection,
		pointer.PointerPayloadSHA256, document, maxRevocationPointerBytes, ".json")
	if err != nil {
		return zero, err
	}
	return PrepareGlobalRevocationPointerResult{Pointer: pointer, PointerPath: path,
		PointerDocumentSHA256: digestBytes(document)}, nil
}

func ApplyGlobalRevocationPointer(config ApplyGlobalRevocationPointerConfig) (ApplyGlobalRevocationPointerResult, error) {
	var zero ApplyGlobalRevocationPointerResult
	verifyConfig, err := validateApplyGlobalRevocationPointerConfig(config)
	if err != nil {
		return zero, err
	}
	pointerBytes, err := hashPinnedFile(config.PointerPath, "global revocation pointer",
		config.PointerDocumentSHA256, maxRevocationPointerBytes)
	if err != nil {
		return zero, err
	}
	immutablePointer, err := readImmutableObject(config.PointerPath, "global revocation pointer",
		maxRevocationPointerBytes)
	if err != nil || !bytes.Equal(pointerBytes, immutablePointer) {
		return zero, errors.New("global revocation pointer is not an exact immutable object")
	}
	var pointer GlobalRevocationPointer
	if err := decodeStrictCanonical(pointerBytes, &pointer); err != nil || validateGlobalRevocationPointer(pointer) != nil {
		return zero, errors.New("global revocation pointer is invalid")
	}
	expectedPointerPath, _ := immutableObjectPath(config.OutputStoreRoot, globalRevocationPointerCollection,
		pointer.PointerPayloadSHA256, ".json")
	if filepath.Clean(expectedPointerPath) != filepath.Clean(config.PointerPath) {
		return zero, errors.New("global revocation pointer escaped its canonical CAS identity")
	}
	signature, err := readStableFile(config.SignaturePath, "global revocation pointer signature",
		maxReviewSignatureBytes)
	if err != nil {
		return zero, err
	}
	pointerPolicy, err := readStableFile(config.ExternalPointerAllowedSignersPath,
		"external global revocation pointer allowed signers", maxAllowedSignersBytes)
	if err != nil || digestBytes(pointerPolicy) != pointer.PointerTrustPolicySHA256 {
		return zero, errors.New("global revocation pointer trust root differs from its signed binding")
	}
	if err := validateAllowedSignersPolicy(pointerPolicy, pointer.Actor); err != nil {
		return zero, fmt.Errorf("global revocation pointer allowed signers: %w", err)
	}
	if err := verifySSHSIG(pointerBytes, signature, pointerPolicy, pointer.Actor,
		revocationPointerSignatureNamespace); err != nil {
		return zero, fmt.Errorf("global revocation pointer signature verification failed: %w", err)
	}

	pointerPath, _ := immutableObjectRelative(globalRevocationPointerCollection,
		pointer.PointerPayloadSHA256, ".json")
	signatureObject, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-pointer-signatures", digestBytes(signature), signature,
		maxReviewSignatureBytes, ".sshsig")
	if err != nil {
		return zero, err
	}
	policyObject, err := writeImmutableObject(config.OutputStoreRoot,
		"task-evidence-revocation-pointer-trust-policies", digestBytes(pointerPolicy), pointerPolicy,
		maxAllowedSignersBytes, ".allowed_signers")
	if err != nil {
		return zero, err
	}
	signatureRelative, _ := filepath.Rel(config.OutputStoreRoot, signatureObject)
	policyRelative, _ := filepath.Rel(config.OutputStoreRoot, policyObject)
	publication, err := sealGlobalRevocationPointerPublication(GlobalRevocationPointerPublicationCore{
		SchemaVersion: schemaVersion, RecordKind: globalRevocationPointerPublicationKind,
		State: globalRevocationPointerPublicationState, Pointer: pointer,
		PointerDocumentSHA256: config.PointerDocumentSHA256, PointerObjectPath: pointerPath,
		SignatureSHA256: digestBytes(signature), SignatureObjectPath: filepath.ToSlash(signatureRelative),
		TrustPolicySHA256: digestBytes(pointerPolicy), TrustPolicyObjectPath: filepath.ToSlash(policyRelative),
	})
	if err != nil {
		return zero, err
	}
	publicationBytes, _ := marshalDocument(publication)
	publicationPath, err := writeImmutableObject(config.OutputStoreRoot,
		globalRevocationPointerPublicationCollection, publication.PublicationPayloadSHA256,
		publicationBytes, maxRevocationPointerBytes, ".json")
	if err != nil {
		return zero, err
	}
	_ = publicationPath

	result := ApplyGlobalRevocationPointerResult{State: "current", Pointer: pointer, Publication: publication}
	err = withGlobalRevocationPointerLock(config.StateRoot, func(state *globalRevocationStateStore) error {
		current, currentGeneration, err := readAndVerifyCurrentGlobalRevocationPointerBound(verifyConfig, false, state)
		if err != nil {
			return err
		}
		if current != nil && current.Pointer.PointerID == pointer.PointerID {
			if current.PublicationID != publication.PublicationID {
				return errors.New("global revocation pointer replay uses a different authority artifact")
			}
			result.Idempotent = true
			return nil
		}
		if pointer.PriorPointerID == nil {
			if current != nil || pointer.Decision != "bootstrap" || pointer.Revision != 1 {
				return errors.New("global revocation pointer bootstrap compare-and-swap failed")
			}
		} else {
			if current == nil || current.Pointer.PointerID != *pointer.PriorPointerID {
				return errors.New("global revocation pointer compare-and-swap failed")
			}
			currentBytes, _ := marshalDocument(current.Pointer)
			if digestBytes(currentBytes) != *pointer.PriorPointerDocumentSHA256 ||
				pointer.Revision != current.Pointer.Revision+1 {
				return errors.New("global revocation pointer prior binding is invalid")
			}
		}
		targetRegistration, targetGeneration, err := loadSignedGenerationByID(pointer.CurrentRegistrationID,
			pointer.CurrentRegistrationDocumentSHA256, verifyConfig)
		if err != nil || targetGeneration.GenerationID != pointer.CurrentGenerationID ||
			targetRegistration.GenerationDocumentSHA256 != pointer.CurrentGenerationDocumentSHA256 {
			return errors.New("global revocation pointer target generation is invalid")
		}
		updatedAt, _ := parseCanonicalUTC(pointer.UpdatedAt)
		expiresAt, _ := parseCanonicalUTC(pointer.ExpiresAt)
		generationExpiresAt, _ := parseCanonicalUTC(targetGeneration.ExpiresAt)
		generationCreatedAt, _ := parseCanonicalUTC(targetGeneration.GeneratedAt)
		if updatedAt.Before(generationCreatedAt) || !expiresAt.After(updatedAt) || expiresAt.After(generationExpiresAt) {
			return errors.New("global revocation pointer temporal window is invalid")
		}
		if current == nil && targetGeneration.BaseGenerationID != nil {
			return errors.New("global revocation pointer bootstrap target is not a root generation")
		}
		if current != nil {
			currentUpdatedAt, _ := parseCanonicalUTC(current.Pointer.UpdatedAt)
			if !updatedAt.After(currentUpdatedAt) {
				return errors.New("global revocation pointer chronology did not advance")
			}
			if pointer.PreviousGenerationID == nil || *pointer.PreviousGenerationID != current.Pointer.CurrentGenerationID ||
				pointer.PreviousGenerationDocumentSHA256 == nil || *pointer.PreviousGenerationDocumentSHA256 != current.Pointer.CurrentGenerationDocumentSHA256 ||
				pointer.PreviousRegistrationID == nil || *pointer.PreviousRegistrationID != current.Pointer.CurrentRegistrationID ||
				pointer.PreviousRegistrationDocumentSHA256 == nil || *pointer.PreviousRegistrationDocumentSHA256 != current.Pointer.CurrentRegistrationDocumentSHA256 {
				return errors.New("global revocation pointer previous binding is invalid")
			}
			switch pointer.Decision {
			case "promoted":
				if targetGeneration.BaseGenerationID == nil || *targetGeneration.BaseGenerationID != current.Pointer.CurrentGenerationID ||
					*targetGeneration.BaseGenerationDocumentSHA256 != current.Pointer.CurrentGenerationDocumentSHA256 {
					return errors.New("global revocation promotion does not extend current generation")
				}
			case "rolled_back":
				if current.Pointer.PreviousGenerationID == nil || targetGeneration.GenerationID != *current.Pointer.PreviousGenerationID ||
					current.Pointer.PreviousGenerationDocumentSHA256 == nil || targetRegistration.GenerationDocumentSHA256 != *current.Pointer.PreviousGenerationDocumentSHA256 ||
					current.Pointer.PreviousRegistrationID == nil || targetRegistration.RegistrationID != *current.Pointer.PreviousRegistrationID ||
					current.Pointer.PreviousRegistrationDocumentSHA256 == nil || pointer.CurrentRegistrationDocumentSHA256 != *current.Pointer.PreviousRegistrationDocumentSHA256 {
					return errors.New("global revocation rollback target changed after preparation")
				}
			}
			if err := requireMonotonicRevocationEntries(currentGeneration.Entries, targetGeneration.Entries); err != nil {
				return errors.New("global revocation pointer transition would erase accepted revocation ancestry")
			}
		}
		if err := revalidateGlobalRevocationPointerProposal(config, pointerBytes, signature, pointerPolicy,
			publication); err != nil {
			return err
		}
		return writeAtomicGlobalRevocationPointerAliasBound(state, publicationBytes)
	})
	if err != nil {
		return zero, err
	}
	return result, nil
}

func revalidateGlobalRevocationPointerProposal(config ApplyGlobalRevocationPointerConfig,
	pointerBytes, signature, pointerPolicy []byte, publication GlobalRevocationPointerPublication) error {
	currentPointer, err := readImmutableObject(config.PointerPath, "global revocation pointer", maxRevocationPointerBytes)
	if err != nil || !bytes.Equal(currentPointer, pointerBytes) || digestBytes(currentPointer) != config.PointerDocumentSHA256 {
		return errors.New("global revocation pointer changed before current publication")
	}
	currentSignature, err := readStableFile(config.SignaturePath, "global revocation pointer signature",
		maxReviewSignatureBytes)
	if err != nil || !bytes.Equal(currentSignature, signature) {
		return errors.New("global revocation pointer signature changed before current publication")
	}
	currentPolicy, _, err := readExternalAuthorityFile(config.ExternalPointerAllowedSignersPath,
		"external global revocation pointer allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(currentPolicy, pointerPolicy) {
		return errors.New("global revocation pointer trust root changed before current publication")
	}
	retainedPolicyPath := filepath.Join(config.OutputStoreRoot,
		filepath.FromSlash(publication.TrustPolicyObjectPath))
	if err := validateExternalTrustRootFile(config.ExternalPointerAllowedSignersPath, retainedPolicyPath,
		"global revocation pointer"); err != nil {
		return err
	}
	if err := verifySSHSIG(pointerBytes, signature, pointerPolicy, publication.Pointer.Actor,
		revocationPointerSignatureNamespace); err != nil {
		return errors.New("global revocation pointer authority changed before current publication")
	}
	return nil
}

func ReadGlobalRevocationStatus(config GlobalRevocationStatusConfig) (GlobalRevocationStatus, error) {
	return readGlobalRevocationStatusBound(config, nil)
}

func readGlobalRevocationStatusBound(config GlobalRevocationStatusConfig,
	state *globalRevocationStateStore) (GlobalRevocationStatus, error) {
	var zero GlobalRevocationStatus
	if _, err := parseCanonicalUTC(config.AsOf); err != nil {
		return zero, err
	}
	verifyConfig := globalRevocationVerificationConfig{
		TaskManifestStoreRoot: config.TaskManifestStoreRoot, OutputStoreRoot: config.OutputStoreRoot,
		StateRoot: config.StateRoot, ExternalReviewAllowedSignersPath: config.ExternalReviewAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath,
	}
	publication, generation, err := readAndVerifyCurrentGlobalRevocationPointerBound(verifyConfig, true, state)
	if err != nil {
		return zero, err
	}
	asOf, _ := parseCanonicalUTC(config.AsOf)
	updatedAt, _ := parseCanonicalUTC(publication.Pointer.UpdatedAt)
	pointerExpiresAt, _ := parseCanonicalUTC(publication.Pointer.ExpiresAt)
	generationExpiresAt, _ := parseCanonicalUTC(generation.ExpiresAt)
	if asOf.Before(updatedAt) {
		return zero, errors.New("global revocation pointer was not current at the requested transaction time")
	}
	if !asOf.Before(pointerExpiresAt) || !asOf.Before(generationExpiresAt) {
		return zero, errors.New("global revocation current state is expired")
	}
	effective := make([]GlobalRevocationGenerationEntry, 0, len(generation.Entries))
	for _, entry := range generation.Entries {
		issuedAt, _ := parseCanonicalUTC(entry.IssuedAt)
		effectiveAt, _ := parseCanonicalUTC(entry.EffectiveAt)
		if !issuedAt.After(asOf) && !effectiveAt.After(asOf) {
			effective = append(effective, entry)
		}
	}
	return GlobalRevocationStatus{State: "verified_signed_current", PointerID: publication.Pointer.PointerID,
		Revision: publication.Pointer.Revision, CurrentGenerationID: generation.GenerationID,
		CurrentRegistrationID: publication.Pointer.CurrentRegistrationID, UpdatedAt: publication.Pointer.UpdatedAt,
		ExpiresAt: publication.Pointer.ExpiresAt, EffectiveRevocations: effective}, nil
}

type globalRevocationVerificationConfig struct {
	TaskManifestStoreRoot                  string
	OutputStoreRoot                        string
	StateRoot                              string
	ExternalReviewAllowedSignersPath       string
	ExternalReviewPolicyAllowedSignersPath string
	ExternalRevocationAllowedSignersPath   string
	ExternalGenerationAllowedSignersPath   string
	ExternalPointerAllowedSignersPath      string
}

func globalRevocationVerificationConfigFromPrepare(config PrepareGlobalRevocationPointerConfig) globalRevocationVerificationConfig {
	return globalRevocationVerificationConfig{TaskManifestStoreRoot: config.TaskManifestStoreRoot,
		OutputStoreRoot: config.OutputStoreRoot, StateRoot: config.StateRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalReviewAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath}
}

func validateApplyGlobalRevocationPointerConfig(config ApplyGlobalRevocationPointerConfig) (globalRevocationVerificationConfig, error) {
	result := globalRevocationVerificationConfig{TaskManifestStoreRoot: config.TaskManifestStoreRoot,
		OutputStoreRoot: config.OutputStoreRoot, StateRoot: config.StateRoot,
		ExternalReviewAllowedSignersPath:       config.ExternalReviewAllowedSignersPath,
		ExternalReviewPolicyAllowedSignersPath: config.ExternalReviewPolicyAllowedSignersPath,
		ExternalRevocationAllowedSignersPath:   config.ExternalRevocationAllowedSignersPath,
		ExternalGenerationAllowedSignersPath:   config.ExternalGenerationAllowedSignersPath,
		ExternalPointerAllowedSignersPath:      config.ExternalPointerAllowedSignersPath}
	if err := validateGlobalRevocationVerificationConfig(result, false); err != nil {
		return result, err
	}
	if !validDigest(config.PointerDocumentSHA256) || !isWithin(config.OutputStoreRoot, config.PointerPath) {
		return result, errors.New("global revocation pointer path or document pin is invalid")
	}
	if err := validateNoSymlinkPath(config.SignaturePath); err != nil || isWithin(config.OutputStoreRoot, config.SignaturePath) {
		return result, errors.New("global revocation pointer signature must remain external")
	}
	return result, nil
}

func validatePrepareGlobalRevocationPointerConfig(config PrepareGlobalRevocationPointerConfig) error {
	verify := globalRevocationVerificationConfigFromPrepare(config)
	if err := validateGlobalRevocationVerificationConfig(verify, false); err != nil {
		return err
	}
	if !validDigest(config.RegistrationDocumentSHA256) || !isWithin(config.OutputStoreRoot, config.RegistrationPath) {
		return errors.New("signed global revocation generation path or document pin is invalid")
	}
	if !reviewPrincipalPattern.MatchString(config.Actor) {
		return errors.New("global revocation pointer actor is invalid")
	}
	if _, err := parseCanonicalUTC(config.UpdatedAt); err != nil {
		return err
	}
	if _, err := parseCanonicalUTC(config.ExpiresAt); err != nil {
		return err
	}
	return nil
}

func validateGlobalRevocationVerificationConfig(config globalRevocationVerificationConfig, stateMustExist bool) error {
	if err := validateDirectory(config.TaskManifestStoreRoot, "task manifest store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.OutputStoreRoot, "global revocation output store", true); err != nil {
		return err
	}
	if err := validateDirectory(config.StateRoot, "global revocation state root", stateMustExist); err != nil {
		return err
	}
	for label, path := range map[string]string{
		"external review allowed signers":     config.ExternalReviewAllowedSignersPath,
		"external revocation allowed signers": config.ExternalRevocationAllowedSignersPath,
		"external generation allowed signers": config.ExternalGenerationAllowedSignersPath,
		"external pointer allowed signers":    config.ExternalPointerAllowedSignersPath,
	} {
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) || isWithin(config.StateRoot, path) {
			return fmt.Errorf("%s must remain an external safe trust root", label)
		}
	}
	if config.ExternalReviewPolicyAllowedSignersPath != "" {
		path := config.ExternalReviewPolicyAllowedSignersPath
		if err := validateNoSymlinkPath(path); err != nil || isWithin(config.OutputStoreRoot, path) || isWithin(config.StateRoot, path) {
			return errors.New("external automatic review policy allowed signers must remain an external safe trust root")
		}
	}
	return nil
}

func loadAndVerifySignedGlobalGeneration(path, expectedSHA string, config globalRevocationVerificationConfig) (
	SignedGlobalRevocationGeneration, []byte, GlobalRevocationGeneration, error) {
	var zeroRegistration SignedGlobalRevocationGeneration
	var zeroGeneration GlobalRevocationGeneration
	data, err := hashPinnedFile(path, "signed global revocation generation", expectedSHA,
		maxRevocationGenerationBytes)
	if err != nil {
		return zeroRegistration, nil, zeroGeneration, err
	}
	immutable, err := readImmutableObject(path, "signed global revocation generation", maxRevocationGenerationBytes)
	if err != nil || !bytes.Equal(data, immutable) {
		return zeroRegistration, nil, zeroGeneration, errors.New("signed global revocation generation is not immutable")
	}
	var registration SignedGlobalRevocationGeneration
	if err := decodeStrictCanonical(data, &registration); err != nil || validateSignedGlobalRevocationGeneration(registration) != nil {
		return zeroRegistration, nil, zeroGeneration, errors.New("signed global revocation generation is invalid")
	}
	expectedPath, _ := immutableObjectPath(config.OutputStoreRoot, signedRevocationGenerationCollection,
		registration.RegistrationPayloadSHA256, ".json")
	if filepath.Clean(expectedPath) != filepath.Clean(path) {
		return zeroRegistration, nil, zeroGeneration, errors.New("signed global revocation generation escaped CAS identity")
	}
	generationPath := filepath.Join(config.OutputStoreRoot, filepath.FromSlash(registration.GenerationObjectPath))
	generation, generationBytes, err := loadGlobalRevocationGeneration(generationPath,
		registration.GenerationDocumentSHA256, config.OutputStoreRoot)
	if err != nil || generation.GenerationID != registration.GenerationID ||
		generation.GenerationPayloadSHA256 != registration.GenerationPayloadSHA256 {
		return zeroRegistration, nil, zeroGeneration, errors.New("signed global revocation generation payload binding is invalid")
	}
	signature, err := readReviewArtifact(config.OutputStoreRoot, registration.SignatureObjectPath,
		"task-evidence-revocation-generation-signatures", registration.SignatureSHA256, ".sshsig",
		maxReviewSignatureBytes, "retained global revocation generation signature")
	if err != nil {
		return zeroRegistration, nil, zeroGeneration, err
	}
	retainedPolicy, err := readReviewArtifact(config.OutputStoreRoot, registration.TrustPolicyObjectPath,
		"task-evidence-revocation-generation-trust-policies", registration.TrustPolicySHA256, ".allowed_signers",
		maxAllowedSignersBytes, "retained global revocation generation policy")
	if err != nil {
		return zeroRegistration, nil, zeroGeneration, err
	}
	externalPolicy, err := readStableFile(config.ExternalGenerationAllowedSignersPath,
		"external global revocation generation allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(retainedPolicy, externalPolicy) || digestBytes(externalPolicy) != generation.GenerationTrustPolicySHA256 {
		return zeroRegistration, nil, zeroGeneration, errors.New("global revocation generation external trust root differs")
	}
	if err := validateExternalTrustRootFile(config.ExternalGenerationAllowedSignersPath,
		filepath.Join(config.OutputStoreRoot, filepath.FromSlash(registration.TrustPolicyObjectPath)),
		"global revocation generation"); err != nil {
		return zeroRegistration, nil, zeroGeneration, err
	}
	if err := verifySSHSIG(generationBytes, signature, externalPolicy, registration.Issuer,
		revocationGenerationSignatureNamespace); err != nil {
		return zeroRegistration, nil, zeroGeneration, errors.New("global revocation generation signature is invalid")
	}
	if registration.RegisteredAt != generation.GeneratedAt || registration.Issuer != generation.GenerationIssuer {
		return zeroRegistration, nil, zeroGeneration, errors.New("global revocation generation registration chronology is invalid")
	}
	if err := verifyGlobalRevocationGenerationEntries(generation, config.TaskManifestStoreRoot,
		config.OutputStoreRoot, config.ExternalReviewAllowedSignersPath,
		config.ExternalReviewPolicyAllowedSignersPath,
		config.ExternalRevocationAllowedSignersPath); err != nil {
		return zeroRegistration, nil, zeroGeneration, err
	}
	return registration, data, generation, nil
}

func loadSignedGenerationByID(id, documentSHA string, config globalRevocationVerificationConfig) (
	SignedGlobalRevocationGeneration, GlobalRevocationGeneration, error) {
	var zeroRegistration SignedGlobalRevocationGeneration
	var zeroGeneration GlobalRevocationGeneration
	if !validPrefixedHexDigest(id, "task-evidence-signed-revocation-generation:") || !validDigest(documentSHA) {
		return zeroRegistration, zeroGeneration, errors.New("signed revocation generation pointer binding is invalid")
	}
	payload := "sha256:" + strings.TrimPrefix(id, "task-evidence-signed-revocation-generation:")
	path, err := immutableObjectPath(config.OutputStoreRoot, signedRevocationGenerationCollection, payload, ".json")
	if err != nil {
		return zeroRegistration, zeroGeneration, err
	}
	registration, _, generation, err := loadAndVerifySignedGlobalGeneration(path, documentSHA, config)
	return registration, generation, err
}

func sealGlobalRevocationPointer(core GlobalRevocationPointerCore) (GlobalRevocationPointer, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return GlobalRevocationPointer{}, err
	}
	digest := digestBytes(data)
	result := GlobalRevocationPointer{PointerID: "task-evidence-revocation-pointer:" +
		strings.TrimPrefix(digest, "sha256:"), PointerPayloadSHA256: digest,
		GlobalRevocationPointerCore: core}
	if err := validateGlobalRevocationPointer(result); err != nil {
		return GlobalRevocationPointer{}, err
	}
	return result, nil
}

func validateGlobalRevocationPointer(pointer GlobalRevocationPointer) error {
	data, err := json.Marshal(pointer.GlobalRevocationPointerCore)
	if err != nil || pointer.PointerPayloadSHA256 != digestBytes(data) ||
		pointer.PointerID != "task-evidence-revocation-pointer:"+strings.TrimPrefix(pointer.PointerPayloadSHA256, "sha256:") {
		return errors.New("global revocation pointer immutable identity is invalid")
	}
	if pointer.SchemaVersion != schemaVersion || pointer.PointerKind != globalRevocationPointerKind ||
		!oneOf(pointer.Decision, "bootstrap", "promoted", "rolled_back") || pointer.Revision < 1 ||
		!validPrefixedHexDigest(pointer.CurrentGenerationID, "task-evidence-revocation-generation:") ||
		!validDigest(pointer.CurrentGenerationDocumentSHA256) ||
		!validPrefixedHexDigest(pointer.CurrentRegistrationID, "task-evidence-signed-revocation-generation:") ||
		!validDigest(pointer.CurrentRegistrationDocumentSHA256) ||
		!reviewPrincipalPattern.MatchString(pointer.Actor) || !validDigest(pointer.PointerTrustPolicySHA256) ||
		pointer.SignatureNamespace != revocationPointerSignatureNamespace {
		return errors.New("global revocation pointer contract is invalid")
	}
	updatedAt, updateErr := parseCanonicalUTC(pointer.UpdatedAt)
	expiresAt, expiryErr := parseCanonicalUTC(pointer.ExpiresAt)
	if updateErr != nil || expiryErr != nil || !expiresAt.After(updatedAt) {
		return errors.New("global revocation pointer temporal window is invalid")
	}
	nilGroup := pointer.PreviousGenerationID == nil && pointer.PreviousGenerationDocumentSHA256 == nil &&
		pointer.PreviousRegistrationID == nil && pointer.PreviousRegistrationDocumentSHA256 == nil &&
		pointer.PriorPointerID == nil && pointer.PriorPointerDocumentSHA256 == nil
	completeGroup := pointer.PreviousGenerationID != nil && pointer.PreviousGenerationDocumentSHA256 != nil &&
		pointer.PreviousRegistrationID != nil && pointer.PreviousRegistrationDocumentSHA256 != nil &&
		pointer.PriorPointerID != nil && pointer.PriorPointerDocumentSHA256 != nil
	if pointer.Decision == "bootstrap" {
		if pointer.Revision != 1 || !nilGroup {
			return errors.New("global revocation bootstrap pointer has prior state")
		}
	} else if !completeGroup || pointer.Revision < 2 ||
		!validPrefixedHexDigest(*pointer.PreviousGenerationID, "task-evidence-revocation-generation:") ||
		!validDigest(*pointer.PreviousGenerationDocumentSHA256) ||
		!validPrefixedHexDigest(*pointer.PreviousRegistrationID, "task-evidence-signed-revocation-generation:") ||
		!validDigest(*pointer.PreviousRegistrationDocumentSHA256) ||
		!validPrefixedHexDigest(*pointer.PriorPointerID, "task-evidence-revocation-pointer:") ||
		!validDigest(*pointer.PriorPointerDocumentSHA256) {
		return errors.New("global revocation pointer ancestry is invalid")
	}
	return nil
}

func sealGlobalRevocationPointerPublication(core GlobalRevocationPointerPublicationCore) (GlobalRevocationPointerPublication, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return GlobalRevocationPointerPublication{}, err
	}
	digest := digestBytes(data)
	result := GlobalRevocationPointerPublication{PublicationID: "task-evidence-revocation-pointer-publication:" +
		strings.TrimPrefix(digest, "sha256:"), PublicationPayloadSHA256: digest,
		GlobalRevocationPointerPublicationCore: core}
	if err := validateGlobalRevocationPointerPublication(result); err != nil {
		return GlobalRevocationPointerPublication{}, err
	}
	return result, nil
}

func validateGlobalRevocationPointerPublication(publication GlobalRevocationPointerPublication) error {
	data, err := json.Marshal(publication.GlobalRevocationPointerPublicationCore)
	if err != nil || publication.PublicationPayloadSHA256 != digestBytes(data) ||
		publication.PublicationID != "task-evidence-revocation-pointer-publication:"+
			strings.TrimPrefix(publication.PublicationPayloadSHA256, "sha256:") {
		return errors.New("global revocation pointer publication identity is invalid")
	}
	if publication.SchemaVersion != schemaVersion || publication.RecordKind != globalRevocationPointerPublicationKind ||
		publication.State != globalRevocationPointerPublicationState ||
		validateGlobalRevocationPointer(publication.Pointer) != nil ||
		!validDigest(publication.PointerDocumentSHA256) || !validDigest(publication.SignatureSHA256) ||
		!validDigest(publication.TrustPolicySHA256) || publication.TrustPolicySHA256 != publication.Pointer.PointerTrustPolicySHA256 {
		return errors.New("global revocation pointer publication contract is invalid")
	}
	pointerDocument, err := marshalDocument(publication.Pointer)
	if err != nil || digestBytes(pointerDocument) != publication.PointerDocumentSHA256 {
		return errors.New("global revocation pointer publication payload binding is invalid")
	}
	for _, binding := range []struct{ path, collection, hash, extension string }{
		{publication.PointerObjectPath, globalRevocationPointerCollection, publication.Pointer.PointerPayloadSHA256, ".json"},
		{publication.SignatureObjectPath, "task-evidence-revocation-pointer-signatures", publication.SignatureSHA256, ".sshsig"},
		{publication.TrustPolicyObjectPath, "task-evidence-revocation-pointer-trust-policies", publication.TrustPolicySHA256, ".allowed_signers"},
	} {
		expected, err := immutableObjectRelative(binding.collection, binding.hash, binding.extension)
		if err != nil || expected != binding.path {
			return errors.New("global revocation pointer publication artifact path is invalid")
		}
	}
	return nil
}

func readAndVerifyCurrentGlobalRevocationPointer(config globalRevocationVerificationConfig, required bool) (
	*GlobalRevocationPointerPublication, GlobalRevocationGeneration, error) {
	return readAndVerifyCurrentGlobalRevocationPointerBound(config, required, nil)
}

func readAndVerifyCurrentGlobalRevocationPointerBound(config globalRevocationVerificationConfig, required bool,
	state *globalRevocationStateStore) (*GlobalRevocationPointerPublication, GlobalRevocationGeneration, error) {
	var zeroGeneration GlobalRevocationGeneration
	var data []byte
	var err error
	if state != nil {
		if err := state.verify(); err != nil {
			return nil, zeroGeneration, err
		}
		if _, err := state.root.Lstat(globalRevocationPointerAlias); errors.Is(err, fs.ErrNotExist) {
			if required {
				return nil, zeroGeneration, errors.New("global revocation current pointer is missing")
			}
			return nil, zeroGeneration, nil
		} else if err != nil {
			return nil, zeroGeneration, err
		}
		data, _, err = readRootImmutableObject(state.root, globalRevocationPointerAlias, maxRevocationPointerBytes)
	} else {
		path := filepath.Join(config.StateRoot, globalRevocationPointerAlias)
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			if required {
				return nil, zeroGeneration, errors.New("global revocation current pointer is missing")
			}
			return nil, zeroGeneration, nil
		} else if err != nil {
			return nil, zeroGeneration, err
		}
		data, err = readImmutableObject(path, "global revocation current pointer alias", maxRevocationPointerBytes)
	}
	if err != nil {
		return nil, zeroGeneration, err
	}
	if state != nil {
		if err := state.verify(); err != nil {
			return nil, zeroGeneration, err
		}
	}
	/*
		The state alias is the only mutable projection. Everything below resolves
		immutable CAS ancestry and external trust from its exact bytes.
	*/
	if len(data) == 0 {
		if required {
			return nil, zeroGeneration, errors.New("global revocation current pointer is missing")
		}
		return nil, zeroGeneration, nil
	}
	var publication GlobalRevocationPointerPublication
	if err := decodeStrictCanonical(data, &publication); err != nil || validateGlobalRevocationPointerPublication(publication) != nil {
		return nil, zeroGeneration, errors.New("global revocation current pointer publication is invalid")
	}
	publicationPath, err := immutableObjectPath(config.OutputStoreRoot,
		globalRevocationPointerPublicationCollection, publication.PublicationPayloadSHA256, ".json")
	if err != nil {
		return nil, zeroGeneration, err
	}
	publicationObject, err := readImmutableObject(publicationPath,
		"immutable global revocation pointer publication", maxRevocationPointerBytes)
	if err != nil || !bytes.Equal(publicationObject, data) {
		return nil, zeroGeneration, errors.New("global revocation current pointer publication is absent from CAS")
	}
	pointerPath := filepath.Join(config.OutputStoreRoot, filepath.FromSlash(publication.PointerObjectPath))
	pointerBytes, err := readImmutableObject(pointerPath, "published global revocation pointer", maxRevocationPointerBytes)
	if err != nil || digestBytes(pointerBytes) != publication.PointerDocumentSHA256 {
		return nil, zeroGeneration, errors.New("global revocation current pointer payload is unavailable")
	}
	var pointer GlobalRevocationPointer
	if err := decodeStrictCanonical(pointerBytes, &pointer); err != nil || pointer.PointerID != publication.Pointer.PointerID ||
		!bytes.Equal(pointerBytes, mustMarshalGlobalRevocationPointer(publication.Pointer)) {
		return nil, zeroGeneration, errors.New("global revocation current pointer payload differs from publication")
	}
	signature, err := readReviewArtifact(config.OutputStoreRoot, publication.SignatureObjectPath,
		"task-evidence-revocation-pointer-signatures", publication.SignatureSHA256, ".sshsig",
		maxReviewSignatureBytes, "retained global revocation pointer signature")
	if err != nil {
		return nil, zeroGeneration, err
	}
	retainedPolicy, err := readReviewArtifact(config.OutputStoreRoot, publication.TrustPolicyObjectPath,
		"task-evidence-revocation-pointer-trust-policies", publication.TrustPolicySHA256, ".allowed_signers",
		maxAllowedSignersBytes, "retained global revocation pointer trust policy")
	if err != nil {
		return nil, zeroGeneration, err
	}
	externalPolicy, err := readStableFile(config.ExternalPointerAllowedSignersPath,
		"external global revocation pointer allowed signers", maxAllowedSignersBytes)
	if err != nil || !bytes.Equal(externalPolicy, retainedPolicy) {
		return nil, zeroGeneration, errors.New("global revocation pointer external trust root differs")
	}
	if err := validateExternalTrustRootFile(config.ExternalPointerAllowedSignersPath,
		filepath.Join(config.OutputStoreRoot, filepath.FromSlash(publication.TrustPolicyObjectPath)),
		"global revocation pointer"); err != nil {
		return nil, zeroGeneration, err
	}
	if err := verifySSHSIG(pointerBytes, signature, externalPolicy, pointer.Actor,
		revocationPointerSignatureNamespace); err != nil {
		return nil, zeroGeneration, errors.New("global revocation current pointer signature is invalid")
	}
	_, generation, err := loadSignedGenerationByID(pointer.CurrentRegistrationID,
		pointer.CurrentRegistrationDocumentSHA256, config)
	if err != nil || generation.GenerationID != pointer.CurrentGenerationID {
		return nil, zeroGeneration, errors.New("global revocation current generation is invalid")
	}
	return &publication, generation, nil
}

func mustMarshalGlobalRevocationPointer(pointer GlobalRevocationPointer) []byte {
	data, _ := marshalDocument(pointer)
	return data
}

func withGlobalRevocationPointerLock(stateRoot string, operation func(*globalRevocationStateStore) error) error {
	if err := validateDirectory(stateRoot, "global revocation state root", false); err != nil {
		return err
	}
	abs, err := filepath.Abs(stateRoot)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return err
	}
	if err := validateNoSymlinkPath(abs); err != nil {
		return err
	}
	if err := validateAuthorityDirectory(abs, "global revocation state root"); err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rootInfo, err := root.Stat(".")
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o022 != 0 {
		return errors.New("global revocation state root is unsafe")
	}
	lock, err := root.OpenFile(globalRevocationPointerLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	lockInfo, lockErr := lock.Stat()
	boundInfo, boundErr := root.Lstat(globalRevocationPointerLock)
	if lockErr != nil || boundErr != nil || !lockInfo.Mode().IsRegular() || !boundInfo.Mode().IsRegular() ||
		lockInfo.Mode().Perm() != 0o600 || boundInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(lockInfo, boundInfo) {
		return errors.New("global revocation pointer lock is unsafe")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	lockedInfo, lockErr := lock.Stat()
	boundInfo, boundErr = root.Lstat(globalRevocationPointerLock)
	if lockErr != nil || boundErr != nil || lockedInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode().Perm() != 0o600 || !os.SameFile(lockInfo, lockedInfo) || !os.SameFile(lockedInfo, boundInfo) {
		return errors.New("global revocation pointer lock changed while acquiring authority")
	}
	store := &globalRevocationStateStore{path: abs, root: root, info: rootInfo, lock: lock, lockInfo: lockInfo}
	if err := store.verify(); err != nil {
		return err
	}
	if err := operation(store); err != nil {
		return err
	}
	lockedInfo, lockErr = lock.Stat()
	boundInfo, boundErr = root.Lstat(globalRevocationPointerLock)
	if lockErr != nil || boundErr != nil || lockedInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode().Perm() != 0o600 || !os.SameFile(lockInfo, lockedInfo) || !os.SameFile(lockedInfo, boundInfo) {
		return errors.New("global revocation pointer lock changed during authority update")
	}
	return store.verify()
}

func writeAtomicGlobalRevocationPointerAliasBound(state *globalRevocationStateStore, publication []byte) error {
	if err := state.verify(); err != nil {
		return err
	}
	if info, err := state.root.Lstat(globalRevocationPointerAlias); err == nil &&
		(info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("global revocation pointer alias is unsafe")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	temporary := ".task-evidence-revocation-current-" + hex.EncodeToString(random) + ".tmp"
	file, err := state.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = state.root.Remove(temporary)
		}
	}()
	if written, err := file.Write(publication); err != nil || written != len(publication) {
		return errors.New("global revocation pointer alias staging write failed")
	}
	if err := file.Chmod(0o444); err != nil || file.Sync() != nil || file.Close() != nil {
		return errors.New("global revocation pointer alias staging sync failed")
	}
	if err := state.verify(); err != nil {
		return err
	}
	if err := state.root.Rename(temporary, globalRevocationPointerAlias); err != nil {
		return err
	}
	cleanup = false
	if err := syncRootDirectory(state.root, "."); err != nil {
		return err
	}
	committed, _, err := readRootImmutableObject(state.root, globalRevocationPointerAlias, maxRevocationPointerBytes)
	if err != nil || !bytes.Equal(committed, publication) {
		return errors.New("global revocation pointer alias post-publication verification failed")
	}
	return state.verify()
}
