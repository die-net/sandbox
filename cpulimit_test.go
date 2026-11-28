//go:build linux || darwin

package sandbox

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cpuLimitCheck is the "rlimit-cpu" check: it spins on several processors
// until SIGXCPU comes, and prints how much CPU time it had used by then.
// RLIMIT_CPU counts the CPU time of all of a process's threads, so spinning on
// n of them reaches a limit of one second in 1/n of a second of wall time. It
// spins on at most cpuLimitSpinners, and leaves one processor for the goroutine
// that catches the signal and reports, so that between a soft limit and a hard
// one a second of CPU later there is at least a quarter of a second, on a host
// of any size, for the report to be written before the hard limit ends it. Go ignores SIGXCPU unless a program asks for it, so the check asks.
// With "stop" it returns then. Otherwise it spins on, for the hard limit to
// end it. It fails at once if it has no CPU limit, and if a limit has not
// acted 2 s of CPU after it should have.
func cpuLimitCheck(e *escT, args []string) {
	var lim syscall.Rlimit
	// None is RLIM_INFINITY, all ones on Linux and 2^63-1 on macOS.
	if err := syscall.Getrlimit(syscall.RLIMIT_CPU, &lim); err != nil || lim.Cur >= 1<<62 {
		e.failf("no CPU limit: %+v, %v", lim, err)
		return
	}
	late := func(limit uint64) bool {
		return cpuUsed().Seconds() > float64(limit)+2
	}
	xcpu := make(chan os.Signal, 1)
	signal.Notify(xcpu, syscall.SIGXCPU)
	for range max(1, min(runtime.GOMAXPROCS(0)-1, cpuLimitSpinners)) {
		go func() {
			for n := 0; ; n++ {
				if n < 0 {
					runtime.Gosched()
				}
			}
		}()
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for waiting := true; waiting; {
		select {
		case <-xcpu:
			waiting = false
		case <-tick.C:
			if late(lim.Cur) {
				e.failf("no SIGXCPU with %v of CPU used, under a soft limit of %d s", cpuUsed(), lim.Cur)
				return
			}
		}
	}
	fmt.Printf("SIGXCPU after %d ns of CPU\n", cpuUsed().Nanoseconds())
	if len(args) > 0 && args[0] == "stop" {
		return
	}
	for range tick.C {
		if late(lim.Max) {
			e.failf("the hard limit of %d s did not end it, with %v of CPU used", lim.Max, cpuUsed())
			return
		}
	}
}

// cpuLimitSpinners is the most goroutines cpuLimitCheck spins on (see there).
const cpuLimitSpinners = 4

// checkCPULimitOutput fails the test unless out is cpuLimitCheck's report of a
// SIGXCPU that came once it had used soft of CPU, by the count the kernel
// checks the limit against (cpuUsed), and not before.
func checkCPULimitOutput(t *testing.T, out string, soft time.Duration) {
	t.Helper()
	var ns int64
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "SIGXCPU after %d ns of CPU", &ns); err != nil {
		t.Fatalf("the check printed %q, want its SIGXCPU report: %v", out, err)
	}
	if used := time.Duration(ns); used < soft {
		t.Errorf("SIGXCPU came after %v of CPU, before the soft limit of %v", used, soft)
	}
}
