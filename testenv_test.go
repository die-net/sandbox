//go:build linux || darwin

package sandbox

import (
	"os"
	"slices"
	"strings"
)

// noRaceExitSleep, in a sandbox's environment, stops a stage, reaper or
// command built with -race from sleeping a second as it exits (GORACE's
// atexit_sleep_ms, 1000 by default). The test binary is each of those, and Wait
// waits for their exits, so the sleep cost every sandbox a test started one
// second or more under -race, which the tests that bound how long Wait takes
// would also count as the teardown's. A race is still reported when it
// happens, and the exit status is still 66 without the sleep: only a race in
// code that runs in the last second before an exit would go unseen.
const noRaceExitSleep = "GORACE=atexit_sleep_ms=0"

// A check child in a sandbox gets no Env from its caller, so it gets
// noRaceExitSleep from checkChildEnv.
var _ = func() bool {
	checkChildEnv = []string{noRaceExitSleep}
	return true
}()

// testEnv returns env with noRaceExitSleep added, for the Env of a sandbox a
// test starts. A test that checks the exact environment a command sees sets
// Env itself.
func testEnv(env ...string) []string {
	return append(slices.Clone(env), noRaceExitSleep)
}

// noRaceExitSleepForChildren adds atexit_sleep_ms=0 to this process's GORACE,
// keeping whatever else it holds, for the runs of this binary that inherit the
// environment: what a test starts with exec.Command, Run's sandbox, and Check's
// child when it has no Spec. A process reads GORACE as it starts, so this one
// keeps its own exit sleep. TestMain calls it before it runs the tests, and not
// in a run of this binary as a command, whose environment some tests check.
func noRaceExitSleepForChildren() {
	_ = os.Setenv("GORACE", strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
}
