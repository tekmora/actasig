package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type boundedCapture struct {
	buffer   bytes.Buffer
	maximum  int64
	written  int64
	overflow bool
}

func (capture *boundedCapture) Write(value []byte) (int, error) {
	original := len(value)
	remaining := capture.maximum - capture.written
	if remaining > 0 {
		portion := value
		if int64(len(portion)) > remaining {
			portion = portion[:remaining]
		}
		_, _ = capture.buffer.Write(portion)
		capture.written += int64(len(portion))
	}
	if int64(original) > remaining {
		capture.overflow = true
	}
	return original, nil
}

func backendResponse(code string) retrievalResponse {
	return retrievalResponse{
		State:       "partial",
		ResultState: "backend_unavailable",
		Promotable:  false,
		Lexical:     true,
		Dense:       false,
		Results:     []retrievalHit{},
		ErrorCode:   code,
	}
}

func invokeRetrieval(ctx context.Context, config CompileConfig, request TaskEvidenceRequest, selector EvidenceSelector) (retrievalResponse, error) {
	arguments := []string{
		"query",
		"--candidate", config.RetrievalCandidatePath,
		"--candidate-sha256", config.RetrievalCandidateSHA256,
		"--store", config.RetrievalStoreRoot,
		"--evidence-store", config.EvidenceStoreRoot,
		"--admission-policy", config.AdmissionPolicyPath,
		"--admission-policy-sha256", config.AdmissionPolicySHA256,
		"--query", selector.Query,
		"--principal-scope", request.PrincipalScope,
		"--as-of", request.RequestedAsOf,
		"--limit", strconv.Itoa(request.Budgets.EvidencePerSelector),
		"--max-excerpt-bytes", "1",
	}
	// #nosec G204 -- validated retrieval executable path with fixed structured arguments; no shell runs.
	command := exec.CommandContext(ctx, config.RetrievalExecutablePath, arguments...)
	command.Dir = "/"
	command.Env = []string{"LANG=C", "LC_ALL=C", "TZ=UTC"}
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
		return retrievalResponse{}, fmt.Errorf("retrieval executable changed during invocation: %w", err)
	}
	if ctx.Err() != nil {
		return backendResponse("subprocess_timeout"), nil
	}
	if stdout.overflow {
		return backendResponse("subprocess_output_bound_exceeded"), nil
	}
	if runErr != nil {
		return backendResponse("subprocess_failed"), nil
	}
	var response retrievalResponse
	if err := decodeStrict(stdout.buffer.Bytes(), &response); err != nil {
		return backendResponse("subprocess_invalid_response"), nil
	}
	if err := validateRetrievalResponse(response, request.Budgets.EvidencePerSelector); err != nil {
		return retrievalResponse{}, fmt.Errorf("retrieval response contract violation: %w", err)
	}
	return response, nil
}

func boundedDiagnostic(capture *boundedCapture) string {
	value := strings.TrimSpace(capture.buffer.String())
	if capture.overflow {
		value += " [truncated]"
	}
	return value
}

var _ io.Writer = (*boundedCapture)(nil)
