package sandbox

// The macOS test harness. Tests start real sandboxes with sandbox-exec, as the
// account's own uid, and run either /bin/sh or this test binary inside them.
// The test binary is the code that runs inside: it is its own stage, and its
// first argument names a mode in childModes. "esc" runs a check from escChecks
// and exits 1 with what went wrong on stderr when the sandbox lets something
// through that it should not have.
//
// Every path a test gives a Spec is a real one: t.TempDir() leads through /var,
// which is a link to /private/var, and Command refuses a link in the home.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// childModes are the modes the test binary runs as when a sandbox's command
// is this binary: the first argument names one.
var childModes = map[string]func(args []string) int{}

// stageUnprovableEnv, in the environment of a sandbox's stage, which is this
// test binary again, gives the stage a scan that is never clean and a short
// budget, so that it reports it could not prove the sandbox empty.
const stageUnprovableEnv = "SANDBOX_TEST_STAGE_UNPROVABLE"

// stageOrphanZombieEnv, in the same place, holds the pid of a zombie whose parent
// the stage's scan is not to see, so that it is not taken as a non-member's
// child and costs the scan that first sees it. Only that pid is changed: the
// account's other processes that exit while the scan runs keep their parents,
// as they do for a real teardown, or every scan on a busy machine would be
// unclean.
const stageOrphanZombieEnv = "SANDBOX_TEST_STAGE_ORPHAN_ZOMBIE"

// stageKillBeforeReplyEnv, in the same place, makes the stage write the pid of
// the sandbox-exec it started to its stderr, as "sandbox-exec <pid>", and then,
// after stageKillBeforeReplyDelay, end itself with SIGKILL, before it replied:
// a stage killed from outside after its fork. The test watches that
// sandbox-exec, which runs the command only if it was given its profile.
const stageKillBeforeReplyEnv = "SANDBOX_TEST_STAGE_KILL_BEFORE_REPLY"

// stageKillBeforeReplyDelay is how long the stage lives on after it starts
// sandbox-exec, under stageKillBeforeReplyEnv. A sandbox-exec that had been
// given its profile runs the command in that time, while the stage still
// lives. Once the stage is gone, Start's failure path ends what runs under the
// profile, which could end such a command before it did anything. sandbox-exec
// with a profile like the stage's runs /usr/bin/true in about 8 ms, and with
// the profile written before the fork, every delay from 10 to 300 ms ran the
// command in 20 runs of 20, on the Mac it was measured on.
const stageKillBeforeReplyDelay = 100 * time.Millisecond

// stageNoKillEnv, in the same place, makes the stage's scan signal nothing, so
// that a member it finds is there again at the next scan, as a process that
// keeps forking against the teardown is. The stage then gives up on members
// after stageNoKillGiveUp, not giveUpAfter, so that a test of the give-up
// waits a fraction of a second.
const stageNoKillEnv = "SANDBOX_TEST_STAGE_NO_KILL"

// stageNoKillGiveUp is the give-up (prober.giveUp) of the stage's teardown
// under stageNoKillEnv, and of a caller's teardown that a test makes signal
// nothing, in place of giveUpAfter. It leaves room for the ten scans or more
// that such a test wants. The give-up is measured in
// time, so every scan's own cost counts against it. Ten scans sleep 131 ms
// between them (backoffStart doubling to backoffMax: 1, 2, 4, 8, 16, then 25
// ms), which leaves 41 ms a scan for the scan itself and its sleep's
// overshoot. A stage built with -race, with all ten cores of the Mac it was
// measured on busy twice over and eight fork loops running, took about 1 ms a
// scan (16 scans in 300 ms, 10 runs of 10).
const stageNoKillGiveUp = 500 * time.Millisecond

// stageListOwnEnv, in the same place, makes the stage's scan list only the
// stage, its sandbox-exec and its other children, of the real list, so that
// how many scans its teardown makes does not depend on the account's other
// processes, which make a scan unclean when one exits between the list and its
// read. What the stage leaves of its own, such as a child it has not reaped,
// still counts.
const stageListOwnEnv = "SANDBOX_TEST_STAGE_LIST_OWN"

// stageFdDirEnv, in the same place, holds the directory the stage lists its
// descriptors from in place of /dev/fd, so that a test can make the listing
// fail.
const stageFdDirEnv = "SANDBOX_TEST_STAGE_FD_DIR"

// The stage's test options, from the variables above in its environment. A
// stage runs from the package's init and never reaches TestMain, so these are
// set by a package-level initializer, which Go runs before any init.
var _ = setStageOptions()

// setStageOptions sets stageOpts for a run of the test binary
// as a stage. It returns nothing of use, since it exists for its effects.
func setStageOptions() bool {
	var hooks []func(*prober)
	if v := os.Getenv(stageOrphanZombieEnv); v != "" {
		zombie, err := strconv.Atoi(v)
		if err != nil {
			// A test set it wrong. Nothing can return the error from here.
			panic(fmt.Sprintf("%s = %q: %v", stageOrphanZombieEnv, v, err))
		}
		hooks = append(hooks, func(p *prober) {
			stat := p.stat
			p.stat = func(pid int) (procStat, error) {
				st, err := stat(pid)
				if pid == zombie && (st.Zombie || st.Exiting) {
					st.PPid = 1
				}
				return st, err
			}
		})
	}
	if os.Getenv(stageNoKillEnv) != "" {
		hooks = append(hooks, func(p *prober) { p.kill, p.giveUp = func(int) {}, stageNoKillGiveUp })
	}
	if os.Getenv(stageListOwnEnv) != "" {
		hooks = append(hooks, func(p *prober) {
			list, self, execPid := p.list, os.Getpid(), p.execPid
			p.list = func() ([]int, error) {
				pids, err := list()
				return slices.DeleteFunc(pids, func(pid int) bool {
					if pid == self || pid == execPid {
						return false
					}
					b, err := readBSD(pid)
					return err != nil || int(b.PPid) != self
				}), err
			}
		})
	}
	if os.Getenv(stageUnprovableEnv) != "" {
		stageOpts.budget = 200 * time.Millisecond
		hooks = append(hooks, func(p *prober) {
			list := p.list
			p.list = func() ([]int, error) {
				pids, err := list()
				return append(pids, math.MaxInt32), err
			}
		})
	}
	if os.Getenv(stageKillBeforeReplyEnv) != "" {
		stageOpts.beforeReply = func(pid int) {
			// The stage's stderr is the command's, which the test reads.
			fmt.Fprintf(os.Stderr, "%s %d\n", sandboxExecName, pid)
			time.Sleep(stageKillBeforeReplyDelay)
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
	}
	stageOpts.fdDir = os.Getenv(stageFdDirEnv)
	if len(hooks) > 0 {
		stageOpts.proberHook = func(p *prober) {
			for _, h := range hooks {
				h(p)
			}
		}
	}
	return true
}

// TestMain lets the test binary be each part of a sandbox: the process that
// starts it, its stage, and the command inside it. The package's init plays
// the stage before TestMain runs.
func TestMain(m *testing.M) {
	registerAPIModes()
	registerAPIResourceChecks()
	registerEscapeChecks()
	registerDialInSession()
	registerDaemonChild()
	registerSignalsFromFile()
	registerEscParent()
	registerReviewChecks()
	registerServeChecks()
	registerProcargsParent()
	registerDevOK()
	registerInheritServe()
	registerRootsChecks()
	registerProbeMode()
	registerSleepForever()
	registerLeaver()
	registerLingerer()
	registerEscMode()
	registerOwnSession()
	registerFdsListed()
	if len(os.Args) >= 2 {
		if mode, ok := childModes[os.Args[1]]; ok {
			os.Exit(mode(os.Args[2:]))
		}
	}
	// Only for the tests' process: a child mode prints its own environment.
	noRaceExitSleepForChildren()
	os.Exit(m.Run())
}

// shellPath is what a shell script in a sandbox finds its tools by, since the
// sandbox's environment starts empty.
const shellPath = "PATH=/usr/bin:/bin:/usr/sbin:/sbin"

// realTemp returns a fresh directory with its links resolved.
func realTemp(t testing.TB) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// mkdirs makes the directory at the join of parts, and returns it.
func mkdirs(t testing.TB, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	if err := os.MkdirAll(p, 0o750); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeFile writes content to the join of parts, and returns the path.
func writeFile(t testing.TB, content string, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// result is how a sandbox ended.
type result struct {
	code           int
	stdout, stderr string
}

func (r result) String() string {
	return fmt.Sprintf("exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
}

// execute starts c, waits for it, and returns how it ended. The sandbox's
// environment is what the Cmd's Env holds, or the shell's PATH (testEnv) if it
// holds nothing.
func execute(t testing.TB, c *Cmd) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if c.Stdout == nil {
		c.Stdout = &stdout
	}
	if c.Stderr == nil {
		c.Stderr = &stderr
	}
	if c.Env == nil {
		c.Env = testEnv(shellPath)
	}
	if err := c.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	code, err := exitStatus(c.Wait())
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	return result{code, stdout.String(), stderr.String()}
}

// sh runs the script in /bin/sh in a sandbox from spec, whose Home is a fresh
// directory if it names none, with args as $1 and up.
func sh(t testing.TB, spec Spec, script string, args ...string) result {
	t.Helper()
	if spec.Home == "" {
		spec.Home = realTemp(t)
	}
	spec.Command = append([]string{"/bin/sh", "-c", script, "sh"}, args...)
	c, err := Command(context.Background(), spec)
	if err != nil {
		t.Fatalf("command: %v", err)
	}
	return execute(t, c)
}

// shOK is sh that fails the test unless the script exits 0, and returns its
// standard output.
func shOK(t testing.TB, spec Spec, script string) string {
	t.Helper()
	r := sh(t, spec, script)
	if r.code != 0 {
		t.Fatalf("script failed: %s", r)
	}
	return r.stdout
}

// hostSecret writes a file with content under a covered directory, a
// directory of its own in the test's temporary one, and returns its path.
// Temporary directories are under /private/var, which every sandbox covers.
func hostSecret(t testing.TB) string {
	t.Helper()
	dir := mkdirs(t, realTemp(t), "app")
	return writeFile(t, "top secret\n", dir, "secret")
}

// self returns this test binary's path.
func self(t testing.TB) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// escT collects what an in-sandbox check finds wrong.
type escT struct{ failed bool }

func (e *escT) failf(format string, a ...any) {
	e.failed = true
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

// is records a failure unless got matches one of want, or is nil when want
// is empty.
func (e *escT) is(name string, got error, want ...error) {
	if len(want) == 0 {
		if got != nil {
			e.failf("%s: %v, want success", name, got)
		}
		return
	}
	for _, w := range want {
		if errors.Is(got, w) {
			return
		}
	}
	e.failf("%s: %v, want one of %v", name, got, want)
}

// escChecks are the checks the test binary runs inside a sandbox.
var escChecks = map[string]func(e *escT, args []string){}

func registerEscMode() {
	childModes["esc"] = func(args []string) int {
		if len(args) == 0 || escChecks[args[0]] == nil {
			fmt.Fprintln(os.Stderr, "no such check", args)
			return 2
		}
		e := &escT{}
		escChecks[args[0]](e, args[1:])
		if e.failed {
			return 1
		}
		return 0
	}
}

// escCmd returns a Cmd, made by Command, that runs this binary in a sandbox
// from spec as `esc check args...`, with the shell's PATH (testEnv). An empty
// Home is a fresh directory.
func escCmd(ctx context.Context, t testing.TB, spec Spec, check string, args ...string) *Cmd {
	t.Helper()
	if spec.Home == "" {
		spec.Home = realTemp(t)
	}
	spec.Command = append([]string{self(t), "esc", check}, args...)
	c, err := Command(ctx, spec)
	if err != nil {
		t.Fatalf("command: %v", err)
	}
	c.Env = testEnv(shellPath)
	return c
}

// escRun runs the check in a sandbox from spec, fails the test unless it
// exits 0, and returns its standard output.
func escRun(t testing.TB, spec Spec, check string, args ...string) string {
	t.Helper()
	r := execute(t, escCmd(t.Context(), t, spec, check, args...))
	if r.code != 0 {
		t.Fatalf("%s: %s", check, r)
	}
	return r.stdout
}

// escResult is escRun that does not require success.
func escResult(t testing.TB, spec Spec, check string, args ...string) result {
	t.Helper()
	return execute(t, escCmd(t.Context(), t, spec, check, args...))
}

// eventually polls cond until it is true, and fails the test after d.
func eventually(t testing.TB, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("after %v: %s", d, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// alive reports whether a process with pid exists.
func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	return err == nil && p.Signal(syscall.Signal(0)) == nil
}

// pids returns the pids of every process whose command line holds substr,
// as ps lists them, not counting ps itself.
func pids(t testing.TB, substr string) []int {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "/bin/ps", "-axww", "-o", "pid=,command=").Output()
	if err != nil {
		t.Fatal(err)
	}
	var found []int
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		pidStr, cmdline, ok := strings.Cut(line, " ")
		if !ok || !strings.Contains(cmdline, substr) || strings.Contains(cmdline, "ps -axww") {
			continue
		}
		var pid int
		if _, err := fmt.Sscan(pidStr, &pid); err == nil && pid != os.Getpid() {
			found = append(found, pid)
		}
	}
	return found
}

// signalNotifyAll asks for every signal a canary records.
func signalNotifyAll(c chan<- os.Signal) {
	signal.Notify(c, syscall.SIGWINCH, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT)
}

// signalIgnore ignores sig.
func signalIgnore(sig os.Signal) { signal.Ignore(sig) }

// jsonArg returns v as the one JSON argument a mode takes.
func jsonArg(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

// newTestProcess starts a canary with env, which stays until the test ends,
// and returns its pid.
func newTestProcess(t *testing.T, dir string, env []string) int {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), self(t), "canary", dir) //nolint:gosec // G204: the test binary or a tool the test names, run as the test's own child.
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	eventually(t, 10*time.Second, "the canary did not start", func() bool { _, err := os.Stat(filepath.Join(dir, "ready")); return err == nil })
	return cmd.Process.Pid
}

// tree returns root and every process that descends from it, as the kernel
// lists them.
func tree(t testing.TB, root int) []int {
	t.Helper()
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		t.Fatal(err)
	}
	in := map[int]bool{root: true}
	for grew := true; grew; {
		grew = false
		for i := range procs {
			p := &procs[i]
			if pid, ppid := int(p.Proc.P_pid), int(p.Eproc.Ppid); !in[pid] && in[ppid] {
				in[pid], grew = true, true
			}
		}
	}
	out := make([]int, 0, len(in))
	for pid := range in {
		out = append(out, pid)
	}
	return out
}

// args returns the command line of each of pids that still exists.
func args(t testing.TB, pids []int) []string {
	t.Helper()
	var out []string
	for _, pid := range pids {
		b, err := exec.CommandContext(context.Background(), "/bin/ps", "-ww", "-o", "command=", "-p", fmt.Sprint(pid)).Output() //nolint:gosec // G204: the test binary or a tool the test names, run as the test's own child.
		if err == nil {
			out = append(out, strings.TrimSpace(string(b)))
		}
	}
	return out
}

// watchExit calls exited for a child that has exited, unreaped, which the
// registration doesn't find (ESRCH), and for one that exits after the watch is
// armed. Stopped while the child runs, it returns at once and calls nothing.
func TestWatchExitDarwin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// before is whether the child exits before the watch starts, and
		// stop whether the watch is stopped while the child still runs.
		before, stop bool
	}{
		{"exited before", true, false},
		{"exits after", false, false},
		{"stopped first", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), "/bin/sleep", "1000")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := cmd.Process.Pid
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			if tc.before {
				_ = cmd.Process.Kill()
				eventually(t, 10*time.Second, "the child did not become a zombie", func() bool {
					p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
					return err == nil && p.Proc.P_stat == stateZombie
				})
			}
			exited := make(chan struct{})
			stop, err := watchExit(pid, func() { close(exited) })
			if err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				stopped := make(chan struct{})
				go func() { stop(); close(stopped) }()
				select {
				case <-stopped:
				case <-time.After(10 * time.Second):
					t.Fatal("stop did not return while the child ran")
				}
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				select {
				case <-exited:
					t.Error("a watch that was stopped called exited")
				default:
				}
				return
			}
			if !tc.before {
				_ = cmd.Process.Kill()
			}
			select {
			case <-exited:
			case <-time.After(10 * time.Second):
				t.Fatal("the watch missed the exit")
			}
			stop()
		})
	}
}
