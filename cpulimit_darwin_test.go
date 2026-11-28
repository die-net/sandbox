package sandbox

import (
	"syscall"
	"time"
)

// cpuUsed is the CPU time this process has used, its threads' together. XNU
// checks RLIMIT_CPU against its threads' user and system time (dosetrlimit and
// the task's TASK_VTIMER_RLIM in bsd/kern/kern_resource.c), which getrusage
// reports.
func cpuUsed() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return -1
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
