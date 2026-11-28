package sandbox

import (
	"context"
	"io"
	"os"
)

// checkChildEnv is the environment of a check child in a sandbox, besides what
// Start sets. A program leaves it nil. A test binary sets it from a
// package-level initializer, so that a child built with -race skips its exit
// sleep.
var checkChildEnv []string

// startInSandbox starts the check child inside a sandbox built from spec,
// and returns a function that waits for it. The child gets the results
// descriptor and the payload descriptor as 3 and 4, then spec's own Files.
// Its command is SelfPath, so the view needs no path to this binary on
// Linux, and the stage gives it roleCheck.
func startInSandbox(ctx context.Context, spec Spec, out, payload *os.File, stderr io.Writer) (func() error, error) {
	spec.Command = []string{SelfPath}
	spec.Files = append([]*os.File{out, payload}, spec.Files...)
	cmd, err := Command(ctx, spec)
	if err != nil {
		return nil, err
	}
	cmd.role = roleCheck
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	cmd.Env = checkChildEnv // Start sets HOME, TMPDIR and the rest
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd.Wait, nil
}
