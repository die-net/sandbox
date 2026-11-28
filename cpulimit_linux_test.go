package sandbox

import (
	"time"

	"golang.org/x/sys/unix"
)

// profClock is this process's CPU clock of user and system time together,
// MAKE_PROCESS_CPUCLOCK(0, CPUCLOCK_PROF) in include/linux/posix-timers_types.h.
// RLIMIT_CPU is checked against the same count (check_process_timers in
// kernel/time/posix-cpu-timers.c), which is charged by ticks, and on a loaded
// machine runs ahead of the scheduler's own runtime that getrusage and
// CLOCK_PROCESS_CPUTIME_ID report: getrusage read 878 ms when the SIGXCPU of a
// one-second limit came, in a run of the whole suite.
// CPUCLOCK_PROF is 0, so it adds nothing to the pid's part, ^0<<3 for pid 0.
const profClock = ^0 << 3

// cpuUsed is the CPU time this process has used, its threads' together, as the
// kernel counts it for RLIMIT_CPU.
func cpuUsed() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(profClock, &ts); err != nil {
		return -1
	}
	return time.Duration(ts.Nano())
}
