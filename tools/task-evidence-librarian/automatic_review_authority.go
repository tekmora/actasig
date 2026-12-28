package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
)

type automaticReviewAuthorityBinding struct {
	Receipt         ReviewReceipt
	Policy          AutomaticReviewPolicy
	SignatureSHA256 string
	SignerKeySHA256 string
	Inputs          AutomaticReviewInputDigests
}

type automaticReviewLedgerAuthority struct {
	rootInfo                   fs.FileInfo
	Head                       AutomaticReviewLedgerHead
	AnchorDecision             AutomaticReviewDecision
	Accepted                   AutomaticReviewDecision
	AcceptedBytes              []byte
	AcceptedDocumentSHA256     string
	AcceptedExternalObjectPath string
	Intent                     AutomaticReviewDecision
	IntentBytes                []byte
	IntentDocumentSHA256       string
	IntentExternalObjectPath   string
	ClaimObjectPath            string
}

func withAutomaticReviewLedgerReadLock(rootPath string,
	operation func(*automaticReviewLedgerStore, *AutomaticReviewLedgerHead) error) error {
	store, err := openAutomaticReviewLedgerStore(rootPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.root.Close() }()
	lock, err := store.root.OpenFile(automaticReviewLedgerLock, os.O_RDWR, 0)
	if err != nil {
		return errors.New("automatic review ledger lock is unavailable")
	}
	defer func() { _ = lock.Close() }()
	lockInfo, lockErr := lock.Stat()
	boundInfo, boundErr := store.root.Lstat(automaticReviewLedgerLock)
	if lockErr != nil || boundErr != nil || !lockInfo.Mode().IsRegular() || !boundInfo.Mode().IsRegular() ||
		lockInfo.Mode().Perm() != 0o600 || boundInfo.Mode().Perm() != 0o600 ||
		boundInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(lockInfo, boundInfo) {
		return errors.New("automatic review ledger lock is unsafe")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	store.lock = lock
	store.lockInfo = lockInfo
	if err := store.verify(); err != nil {
		return err
	}
	head, err := readAndVerifyAutomaticReviewLedgerBound(store)
	if err != nil || head == nil {
		if err != nil {
			return err
		}
		return errors.New("automatic review ledger is empty")
	}
	if err := operation(store, head); err != nil {
		return err
	}
	return store.verify()
}

func readAutomaticReviewLedgerAuthority(rootPath, acceptedPath, acceptedDocumentSHA256 string,
	binding automaticReviewAuthorityBinding) (automaticReviewLedgerAuthority, error) {
	var result automaticReviewLedgerAuthority
	err := withAutomaticReviewLedgerReadLock(rootPath, func(store *automaticReviewLedgerStore,
		head *AutomaticReviewLedgerHead) error {
		verified, err := verifyAutomaticReviewLedgerAuthorityBound(store, head, acceptedPath,
			acceptedDocumentSHA256, binding)
		if err != nil {
			return err
		}
		result = verified
		return nil
	})
	return result, err
}

func verifyAutomaticReviewLedgerAuthorityBound(store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead, acceptedPath, acceptedDocumentSHA256 string,
	binding automaticReviewAuthorityBinding) (automaticReviewLedgerAuthority, error) {
	var zero automaticReviewLedgerAuthority
	if head == nil || !validDigest(acceptedDocumentSHA256) {
		return zero, errors.New("automatic review accepted decision pin is invalid")
	}
	accepted, acceptedBytes, err := readAutomaticReviewDecisionDocument(store, acceptedDocumentSHA256)
	if err != nil {
		return zero, err
	}
	acceptedRelative, _ := immutableObjectRelative("task-evidence-automatic-review-decisions",
		acceptedDocumentSHA256, ".json")
	acceptedExternalPath := filepath.Join(store.path, filepath.FromSlash(acceptedRelative))
	if acceptedPath != "" && filepath.Clean(acceptedPath) != filepath.Clean(acceptedExternalPath) {
		return zero, errors.New("automatic review accepted decision is not at its exact canonical ledger path")
	}
	ancestor, ancestorHash, _, found, err := findAutomaticReviewDecisionByID(store, head, accepted.DecisionID)
	if err != nil || !found || ancestorHash != acceptedDocumentSHA256 || !reflect.DeepEqual(ancestor, accepted) {
		return zero, errors.New("automatic review accepted decision is outside the current verified ledger ancestry")
	}
	if accepted.State != "accepted" || accepted.ReasonCode != "policy_and_signature_verified" ||
		accepted.ReceiptID != binding.Receipt.ReceiptID || accepted.ReviewPolicyID != binding.Policy.PolicyID ||
		accepted.SignerPrincipal != automaticReviewPrincipal || accepted.SignerKeySHA256 != binding.SignerKeySHA256 ||
		accepted.SignatureSHA256 != binding.SignatureSHA256 ||
		!sameAutomaticReviewAuthorityInputs(binding.Inputs, accepted.Inputs, binding.Policy) {
		return zero, errors.New("automatic review accepted decision does not bind every observed review input")
	}
	acceptedAt, err := parseCanonicalUTC(accepted.DecidedAt)
	if err != nil || validateAutomaticPolicyAtDecision(binding.Policy, binding.Receipt, acceptedAt) != nil {
		return zero, errors.New("automatic review accepted decision is outside its exact policy window")
	}
	intent, intentHash, intentPath, found, err := findAutomaticReviewDecisionByID(store, head,
		accepted.RelatedIntentID)
	if err != nil || !found || intent.State != "intent" || intent.ReasonCode != "validated_for_signing" ||
		accepted.PreviousDecisionID != intent.DecisionID || accepted.PreviousDocumentSHA256 != intentHash ||
		accepted.Sequence != intent.Sequence+1 || !sameAutomaticReviewAttempt(intent, accepted.AutomaticReviewDecisionCore) {
		return zero, errors.New("automatic review acceptance does not close its exact immediate intent")
	}
	intent, intentBytes, err := readAutomaticReviewDecisionDocument(store, intentHash)
	if err != nil {
		return zero, err
	}
	claim, err := readAutomaticReviewClaimBound(store, head, binding.Inputs.ReceiptDocumentSHA256)
	if err != nil || claim == nil || !reflect.DeepEqual(*claim, intent) {
		return zero, errors.New("automatic review acceptance lacks its exact hard-linked receipt claim")
	}
	if err := requireSoleAutomaticReviewTerminal(store, head, intent.DecisionID, accepted.DecisionID); err != nil {
		return zero, err
	}
	anchor, anchorBytes, err := readAutomaticReviewDecisionDocument(store, head.DecisionDocumentSHA256)
	if err != nil || digestBytes(anchorBytes) != head.DecisionDocumentSHA256 ||
		anchor.DecisionID != head.DecisionID || anchor.DecisionPayloadSHA256 != head.DecisionPayloadSHA256 ||
		anchor.Sequence != head.Sequence {
		return zero, errors.New("automatic review ledger head does not bind its exact anchor decision")
	}
	claimRelative, err := automaticReviewClaimRelative(binding.Inputs.ReceiptDocumentSHA256)
	if err != nil {
		return zero, err
	}
	return automaticReviewLedgerAuthority{
		rootInfo: store.info, Head: *head, AnchorDecision: anchor,
		Accepted: accepted, AcceptedBytes: acceptedBytes, AcceptedDocumentSHA256: acceptedDocumentSHA256,
		AcceptedExternalObjectPath: acceptedExternalPath,
		Intent:                     intent, IntentBytes: intentBytes, IntentDocumentSHA256: intentHash,
		IntentExternalObjectPath: intentPath, ClaimObjectPath: filepath.ToSlash(claimRelative),
	}, nil
}

func sameAutomaticReviewAuthorityInputs(expected, observed AutomaticReviewInputDigests,
	policy AutomaticReviewPolicy) bool {
	issuerDecision, issuerHead, issuerAnchor := observed.IssuerDecisionDocumentSHA256,
		observed.IssuerLedgerHeadDocumentSHA256, observed.IssuerLedgerAnchorSHA256
	observed.IssuerDecisionDocumentSHA256 = ""
	observed.IssuerLedgerHeadDocumentSHA256 = ""
	observed.IssuerLedgerAnchorSHA256 = ""
	expected.IssuerDecisionDocumentSHA256 = ""
	expected.IssuerLedgerHeadDocumentSHA256 = ""
	expected.IssuerLedgerAnchorSHA256 = ""
	if !reflect.DeepEqual(expected, observed) {
		return false
	}
	if policy.PolicyReviewerPrincipal == automaticReviewPolicyIssuerPrincipal {
		return validDigest(issuerDecision) && validDigest(issuerHead) && validDigest(issuerAnchor)
	}
	return issuerDecision == "" && issuerHead == "" && issuerAnchor == ""
}

func readAutomaticReviewDecisionDocument(store *automaticReviewLedgerStore,
	documentSHA256 string) (AutomaticReviewDecision, []byte, error) {
	var zero AutomaticReviewDecision
	relative, err := immutableObjectRelative("task-evidence-automatic-review-decisions", documentSHA256, ".json")
	if err != nil {
		return zero, nil, err
	}
	data, err := store.readImmutable(filepath.FromSlash(relative), "automatic review authority decision",
		maxAutomaticReviewDecisionBytes)
	if err != nil || digestBytes(data) != documentSHA256 {
		return zero, nil, errors.New("automatic review authority decision is missing or changed")
	}
	var decision AutomaticReviewDecision
	if err := decodeStrictCanonical(data, &decision); err != nil || validateAutomaticReviewDecision(decision) != nil {
		return zero, nil, errors.New("automatic review authority decision is invalid")
	}
	return decision, data, nil
}

func requireSoleAutomaticReviewTerminal(store *automaticReviewLedgerStore, head *AutomaticReviewLedgerHead,
	intentID, acceptedID string) error {
	documentHash := head.DecisionDocumentSHA256
	terminalCount := 0
	for depth := 0; depth < maxAutomaticReviewLedgerDepth; depth++ {
		decision, err := readAutomaticReviewDecision(store, documentHash)
		if err != nil {
			return err
		}
		if decision.RelatedIntentID == intentID {
			terminalCount++
			if decision.DecisionID != acceptedID || decision.State != "accepted" {
				return errors.New("automatic review intent has a conflicting terminal decision")
			}
		}
		if decision.Sequence == 1 {
			break
		}
		documentHash = decision.PreviousDocumentSHA256
	}
	if terminalCount != 1 {
		return errors.New("automatic review intent does not have exactly one accepted terminal")
	}
	return nil
}

func automaticReviewClaimRelative(receiptDocumentSHA256 string) (string, error) {
	if !validDigest(receiptDocumentSHA256) {
		return "", errors.New("automatic review claim receipt digest is invalid")
	}
	hexDigest := strings.TrimPrefix(receiptDocumentSHA256, "sha256:")
	return filepath.Join("task-evidence-automatic-review-claims", "sha256", hexDigest[:2],
		hexDigest+".json"), nil
}

func sameAutomaticReviewLedgerAuthority(first, second automaticReviewLedgerAuthority) bool {
	return first.rootInfo != nil && second.rootInfo != nil && os.SameFile(first.rootInfo, second.rootInfo) &&
		reflect.DeepEqual(first.Head, second.Head) && reflect.DeepEqual(first.AnchorDecision, second.AnchorDecision) &&
		reflect.DeepEqual(first.Accepted, second.Accepted) && bytes.Equal(first.AcceptedBytes, second.AcceptedBytes) &&
		first.AcceptedDocumentSHA256 == second.AcceptedDocumentSHA256 &&
		first.AcceptedExternalObjectPath == second.AcceptedExternalObjectPath &&
		reflect.DeepEqual(first.Intent, second.Intent) && bytes.Equal(first.IntentBytes, second.IntentBytes) &&
		first.IntentDocumentSHA256 == second.IntentDocumentSHA256 &&
		first.IntentExternalObjectPath == second.IntentExternalObjectPath && first.ClaimObjectPath == second.ClaimObjectPath
}

func verifyAutomaticReviewAdmissionAnchorBound(store *automaticReviewLedgerStore,
	head *AutomaticReviewLedgerHead, admission ReviewAdmission) error {
	anchor, documentSHA256, _, found, err := findAutomaticReviewDecisionByID(store, head,
		admission.AutomaticReviewLedgerAnchorDecisionID)
	if err != nil || !found || anchor.Sequence != admission.AutomaticReviewLedgerAnchorSequence ||
		anchor.DecisionPayloadSHA256 != admission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256 ||
		documentSHA256 != admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256 {
		return errors.New("automatic review ledger admission anchor is outside current verified ancestry")
	}
	core := AutomaticReviewLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewLedgerHeadKind,
		Sequence: anchor.Sequence, DecisionID: anchor.DecisionID,
		DecisionPayloadSHA256:  anchor.DecisionPayloadSHA256,
		DecisionDocumentSHA256: documentSHA256,
	}
	coreBytes, _ := json.Marshal(core)
	payloadSHA256 := digestBytes(coreBytes)
	headID := "task-evidence-automatic-review-head:" + strings.TrimPrefix(payloadSHA256, "sha256:")
	if admission.AutomaticReviewLedgerAnchorPayloadSHA256 != payloadSHA256 ||
		admission.AutomaticReviewLedgerAnchorHeadID != headID {
		return errors.New("automatic review ledger admission head anchor identity is invalid")
	}
	return nil
}

func validateAutomaticAuthorityFileSeparation(external, retained, label string) error {
	externalInfo, externalErr := os.Lstat(external)
	retainedInfo, retainedErr := os.Lstat(retained)
	if externalErr != nil || retainedErr != nil || !externalInfo.Mode().IsRegular() ||
		!retainedInfo.Mode().IsRegular() || externalInfo.Mode()&os.ModeSymlink != 0 ||
		retainedInfo.Mode()&os.ModeSymlink != 0 || os.SameFile(externalInfo, retainedInfo) {
		return fmt.Errorf("%s external ledger object and retained copy are not safely separated", label)
	}
	return nil
}

func validateRetainedAutomaticReviewAuthority(admission ReviewAdmission, acceptedBytes, intentBytes []byte,
	binding automaticReviewAuthorityBinding) error {
	var accepted AutomaticReviewDecision
	if err := decodeStrictCanonical(acceptedBytes, &accepted); err != nil ||
		validateAutomaticReviewDecision(accepted) != nil ||
		digestBytes(acceptedBytes) != admission.AutomaticReviewDecisionDocumentSHA256 ||
		accepted.DecisionID != admission.AutomaticReviewDecisionID ||
		accepted.DecisionPayloadSHA256 != admission.AutomaticReviewDecisionPayloadSHA256 ||
		accepted.Sequence != admission.AutomaticReviewDecisionSequence || accepted.State != "accepted" ||
		accepted.ReasonCode != "policy_and_signature_verified" || accepted.ReceiptID != binding.Receipt.ReceiptID ||
		accepted.ReviewPolicyID != binding.Policy.PolicyID || accepted.SignerPrincipal != automaticReviewPrincipal ||
		accepted.SignerKeySHA256 != binding.SignerKeySHA256 || accepted.SignatureSHA256 != binding.SignatureSHA256 ||
		!sameAutomaticReviewAuthorityInputs(binding.Inputs, accepted.Inputs, binding.Policy) {
		return errors.New("retained automatic review accepted decision binding is invalid")
	}
	var intent AutomaticReviewDecision
	if err := decodeStrictCanonical(intentBytes, &intent); err != nil ||
		validateAutomaticReviewDecision(intent) != nil ||
		digestBytes(intentBytes) != admission.AutomaticReviewIntentDocumentSHA256 ||
		intent.DecisionID != admission.AutomaticReviewIntentID ||
		intent.DecisionPayloadSHA256 != admission.AutomaticReviewIntentPayloadSHA256 ||
		intent.Sequence != admission.AutomaticReviewIntentSequence || intent.State != "intent" ||
		intent.ReasonCode != "validated_for_signing" || accepted.RelatedIntentID != intent.DecisionID ||
		accepted.PreviousDecisionID != intent.DecisionID ||
		accepted.PreviousDocumentSHA256 != admission.AutomaticReviewIntentDocumentSHA256 ||
		accepted.Sequence != intent.Sequence+1 || !sameAutomaticReviewAttempt(intent, accepted.AutomaticReviewDecisionCore) {
		return errors.New("retained automatic review intent binding is invalid")
	}
	claimRelative, err := automaticReviewClaimRelative(binding.Inputs.ReceiptDocumentSHA256)
	if err != nil || admission.AutomaticReviewClaimObjectPath != filepath.ToSlash(claimRelative) ||
		admission.AutomaticReviewClaimDocumentSHA256 != admission.AutomaticReviewIntentDocumentSHA256 ||
		admission.AutomaticReviewClaimReceiptSHA256 != binding.Inputs.ReceiptDocumentSHA256 {
		return errors.New("retained automatic review claim proof is invalid")
	}
	if admission.AutomaticReviewLedgerAnchorSequence < accepted.Sequence ||
		!validPrefixedHexDigest(admission.AutomaticReviewLedgerAnchorDecisionID,
			"task-evidence-automatic-review-decision:") ||
		!validDigest(admission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256) ||
		!validDigest(admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256) {
		return errors.New("retained automatic review ledger anchor is invalid")
	}
	anchorCore := AutomaticReviewLedgerHeadCore{
		SchemaVersion: schemaVersion, HeadKind: automaticReviewLedgerHeadKind,
		Sequence:               admission.AutomaticReviewLedgerAnchorSequence,
		DecisionID:             admission.AutomaticReviewLedgerAnchorDecisionID,
		DecisionPayloadSHA256:  admission.AutomaticReviewLedgerAnchorDecisionPayloadSHA256,
		DecisionDocumentSHA256: admission.AutomaticReviewLedgerAnchorDecisionDocumentSHA256,
	}
	anchorBytes, _ := json.Marshal(anchorCore)
	anchorPayload := digestBytes(anchorBytes)
	anchorID := "task-evidence-automatic-review-head:" + strings.TrimPrefix(anchorPayload, "sha256:")
	if admission.AutomaticReviewLedgerAnchorPayloadSHA256 != anchorPayload ||
		admission.AutomaticReviewLedgerAnchorHeadID != anchorID {
		return errors.New("retained automatic review ledger head anchor identity is invalid")
	}
	acceptedAt, err := parseCanonicalUTC(accepted.DecidedAt)
	if err != nil || validateAutomaticPolicyAtDecision(binding.Policy, binding.Receipt, acceptedAt) != nil {
		return errors.New("retained automatic review acceptance is outside its policy window")
	}
	return nil
}
