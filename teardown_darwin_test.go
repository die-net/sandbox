package sandbox

import (
	"errors"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The stage's teardown proves an empty sandbox empty in one scan, tells the
// caller, and the caller's Wait scans no more. How many scans a real teardown
// takes depends on the rest of the account: a process of it that exits between
// the list and its read makes a scan unclean, and with a few fork loops running
// most first scans are (docs/macos.md, "Process churn"). So the stage here lists
// only itself, its sandbox-exec and its other children (stageListOwnEnv). The
// command has exited and been reaped by the time the stage tears down, so the
// sandbox is empty and its scans have nothing to be unsure of, and a stage that
// scans once more after it has proved that, whose first scan is never clean, or
// that tears down before it has reaped the command, makes two. None of the runs may
// have the caller scan, since the stage has its whole budget.
func TestTeardownOneScanInTheStageAndNoneInTheCaller(t *testing.T) {
	t.Parallel()
	home := realTemp(t)
	for i := range 3 {
		c, err := Command(t.Context(), Spec{Home: home, Command: []string{"/usr/bin/true"}})
		if err != nil {
			t.Fatal(err)
		}
		c.Env = testEnv(stageListOwnEnv + "=1")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		if err := c.Wait(); err != nil {
			t.Fatal(err)
		}
		if n := c.run.stageScans; n != 1 {
			t.Errorf("run %d: the stage made %d scans of an empty sandbox, want 1", i, n)
		}
		if n := callerSideScans(c); n != 0 {
			t.Errorf("run %d: the caller made %d scans after the stage reported the sandbox empty", i, n)
		}
	}
}

// A zombie that nothing reaps, as a program might leave, makes the first scan
// unknown and no scan after it: the sandbox is still proved empty, the caller
// does not scan, and Wait neither fails nor stalls.
func TestTeardownLingeringZombie(t *testing.T) {
	t.Parallel()
	z := zombieChild(t)
	c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: []string{"/usr/bin/true"}})
	if err != nil {
		t.Fatal(err)
	}
	// The zombie is a child of this process, which is no member, so a scan would
	// excuse it at once (TestRealScanExcusesAZombieOfANonMember). Its parent is
	// hidden from the stage's scan, to leave what the scan remembers.
	c.Env = testEnv(shellPath, stageOrphanZombieEnv+"="+strconv.Itoa(z))
	start := time.Now()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	err = c.Wait()
	if errors.Is(err, ErrSurvivors) || err != nil {
		t.Errorf("Wait with the zombie %d lingering: %v", z, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Wait took %v with a zombie lingering", d)
	}
	if n := callerSideScans(c); n != 0 {
		t.Errorf("the caller made %d scans", n)
	}
	// The zombie is new to the first scan, and known to the second. Other
	// processes of the account starting and exiting can add scans, as many as the
	// load makes unclean, so only the least is checked, and the time above bounds
	// the rest.
	if n := c.run.stageScans; n < 2 {
		t.Errorf("the stage made %d scans, want at least 2", n)
	}
}

// A stage that is killed before it can say the sandbox is empty leaves the
// proof to the caller, which ends a chain of processes that is still forking,
// and Wait does not report survivors.
func TestTeardownStageKilledMidTeardown(t *testing.T) {
	t.Parallel()
	delay := 150 * time.Millisecond
	for range 5 {
		c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: reforkCommand("chain 10 200")})
		if err != nil {
			t.Fatal(err)
		}
		c.Env = testEnv(shellPath)
		c.Stdout = &syncBuffer{} // the chain holds it open, so Wait waits for the chain
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		endAtCleanup(t, c)
		// The chain's first process exits at once, which starts the stage's
		// teardown, and the chain keeps forking. The stage is this process's
		// child, so it is ours to kill.
		time.Sleep(delay)
		if err := syscall.Kill(c.Pid(), syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err = waitWithin(t, c, 9*time.Second)
		if errors.Is(err, ErrSurvivors) {
			t.Fatalf("Wait: %v", err)
		}
		if c.run.stageScans != 0 {
			// The stage had finished before it was killed.
			delay /= 2
			continue
		}
		if n := callerSideScans(c); n < 1 {
			t.Errorf("the caller made %d scans for a stage that never reported", n)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("Wait took %v, with the chain due to stop by itself at 10 s", d)
		}
		if got, err := c.run.mark.processes(); err != nil || len(got) != 0 {
			t.Errorf("processes of the sandbox after Wait: %v, %v", got, err)
		}
		return
	}
	t.Error("the stage always finished before it was killed")
}
