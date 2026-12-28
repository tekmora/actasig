package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const materializationQueryLimit = 100

func invokeGenerationStatus(ctx context.Context, config MaterializeConfig, asOf string) (EvidencePackGenerationStatus, error) {
	arguments := []string{
		"generation-status",
		"--store", config.RetrievalStoreRoot,
		"--state", config.RetrievalStateRoot,
		"--admission-policy", config.AdmissionPolicyPath,
		"--admission-policy-sha256", config.AdmissionPolicySHA256,
		"--as-of", asOf,
	}
	var response EvidencePackGenerationStatus
	if err := invokeMaterializationRetrieval(ctx, config, arguments, &response); err != nil {
		return EvidencePackGenerationStatus{}, err
	}
	if err := validateGenerationStatus(response); err != nil {
		return EvidencePackGenerationStatus{}, fmt.Errorf("generation-status response contract violation: %w", err)
	}
	return response, nil
}

func invokeCurrentRetrieval(ctx context.Context, config MaterializeConfig, materializedAt string, query EvidencePackSelectorQuery) (currentRetrievalResponse, error) {
	arguments := []string{
		"current-query",
		"--store", config.RetrievalStoreRoot,
		"--state", config.RetrievalStateRoot,
		"--evidence-store", config.EvidenceStoreRoot,
		"--admission-policy", config.AdmissionPolicyPath,
		"--admission-policy-sha256", config.AdmissionPolicySHA256,
		"--query", query.Query,
		"--principal-scope", "public",
		"--as-of", materializedAt,
		"--limit", strconv.Itoa(materializationQueryLimit),
		"--max-excerpt-bytes", "1",
	}
	var response currentRetrievalResponse
	if err := invokeMaterializationRetrieval(ctx, config, arguments, &response); err != nil {
		return currentRetrievalResponse{}, err
	}
	if err := validateCurrentRetrievalResponse(response, materializationQueryLimit); err != nil {
		return currentRetrievalResponse{}, fmt.Errorf("current-query response contract violation: %w", err)
	}
	return response, nil
}

func invokeMaterializationRetrieval(ctx context.Context, config MaterializeConfig, arguments []string, target any) error {
	// #nosec G204 -- validated retrieval executable path with fixed structured arguments; no shell runs.
	command := exec.CommandContext(ctx, config.RetrievalExecutablePath, arguments...)
	command.Dir = "/"
	// generation-status/current-query recursively verify SSHSIG chains through
	// the retrieval binary's pinned ssh-keygen verifier. Keep the search path
	// fixed and minimal instead of inheriting the caller's environment.
	command.Env = []string{"LANG=C", "LC_ALL=C", "TZ=UTC", "PATH=/usr/bin:/bin"}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = 100 * time.Millisecond
	stdout := &boundedCapture{maximum: maxRetrievalOutputBytes}
	stderr := &boundedCapture{maximum: maxRetrievalDiagnosticBytes}
	command.Stdout = stdout
	command.Stderr = stderr
	runErr := command.Run()
	if err := validateExecutable(config.RetrievalExecutablePath, config.RetrievalExecutableSHA256); err != nil {
		return fmt.Errorf("retrieval executable changed during materialization invocation: %w", err)
	}
	if ctx.Err() != nil {
		return errors.New("retrieval materialization deadline exceeded")
	}
	if stdout.overflow {
		return errors.New("retrieval materialization response exceeded its byte bound")
	}
	if runErr != nil {
		return fmt.Errorf("retrieval materialization command failed: %s", boundedDiagnostic(stderr))
	}
	if err := decodeStrict(stdout.buffer.Bytes(), target); err != nil {
		return fmt.Errorf("retrieval materialization response is invalid: %w", err)
	}
	return nil
}
