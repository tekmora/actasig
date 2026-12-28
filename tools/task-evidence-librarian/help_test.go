package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestCommandHelp(t *testing.T) {
	if arg := os.Getenv("ACTASIG_HELP_TEST_ARG"); arg != "" {
		os.Args = []string{"actasig", "compile", arg}
		main()
		return
	}
	for _, arg := range []string{"-help", "-h", "--help", "-unknown-option", "unexpected"} {
		t.Run(arg, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCommandHelp$")
			cmd.Env = append(os.Environ(), "ACTASIG_HELP_TEST_ARG="+arg)
			out, err := cmd.CombinedOutput()
			if arg == "-unknown-option" || arg == "unexpected" {
				if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 {
					t.Fatalf("invalid argument must exit 2: %v, %s", err, out)
				}
			} else if err != nil || !strings.Contains(string(out), "Usage of compile:") {
				t.Fatalf("help must print usage and exit 0: %v, %s", err, out)
			}
		})
	}
}
