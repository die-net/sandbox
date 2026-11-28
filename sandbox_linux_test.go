package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// testSpecVar carries a Spec, as JSON, to a run of the test binary that
// starts a sandbox from it, so that withFakeHost can change the host for
// that run alone first.
const testSpecVar = "SANDBOX_TEST_SPEC"

// fakeHostVar tells that run to make the host withFakeHost describes before
// it starts the sandbox.
const fakeHostVar = "SANDBOX_TEST_FAKE_HOST"

// fakeHomes are the secrets withFakeHost puts in each home. carol has no
// passwd entry, as an account from a directory service would not.
var fakeHomes = []string{"/srv/users/alice/secret", "/srv/users/bob/secret", "/srv/users/carol/secret"}

const (
	// sharedLink leads from /etc to a file under a default cover, as
	// Ubuntu's /etc/resolv.conf leads into /run.
	sharedLink = "/etc/skel/shared"
	// privateLink leads from /etc to alice's secret.
	privateLink = "/etc/skel/private"
	// appDir stands for a directory the config names, such as
	// the caller's state, outside every default cover.
	appDir = "/srv/app"
	// appDB stands for the database in it.
	appDB = appDir + "/app.db"
	// outsidePath is where a sandbox tries to write outside its own
	// directories, in a directory whose mode lets its account write.
	outsidePath = "/srv/planted"
	// lateMount is where TestLateMounts binds appDir once a sandbox is
	// running, and lateDone is the file it writes when it has.
	lateMount = "/srv/late"
	// coveredSock is a socket withFakeHost listens on outside every
	// default cover, which TestIsolation covers.
	coveredSock = "/srv/covered.sock"
	lateDone    = "/srv/late-done"
	// ownHome is a sandbox home withFakeHost makes outside every default
	// cover, as a deployment's own home may be.
	ownHome = "/srv/own"
)

// iptSoSetReplace is IPT_SO_SET_REPLACE from linux/netfilter_ipv4/ip_tables.h,
// which x/sys/unix does not carry: the setsockopt that replaces an iptables
// table, which needs CAP_NET_ADMIN.
const iptSoSetReplace = 64

// stageNoCloseRangeEnv, in the environment of a sandbox's stage, which is this
// test binary again, makes the stage skip close_range, as on a kernel before
// 5.11, and list its descriptors instead.
const stageNoCloseRangeEnv = "SANDBOX_TEST_STAGE_NO_CLOSE_RANGE"

// stageFdDirEnv, in the same place, holds the directory the stage lists its
// descriptors from in place of /proc/self/fd, so that a test can make the
// listing fail.
const stageFdDirEnv = "SANDBOX_TEST_STAGE_FD_DIR"

// stageStallAfterStartEnv, in the same place, makes the reaper wait for good
// once the command has started and before it says so, until the sandbox ends.
const stageStallAfterStartEnv = "SANDBOX_TEST_STAGE_STALL_AFTER_START"

// listenTCP listens on a TCP address, with a context that is never canceled,
// for the processes the tests run inside a sandbox, which have none of their
// own to give.
func listenTCP(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", addr)
}

// The stage's test options, from the variables above in its environment. A
// stage runs from the package's init and never reaches TestMain, so these are
// set by a package-level initializer, which Go runs before any init.
var _ = func() bool {
	stageOpts = stageOptions{
		noCloseRange: os.Getenv(stageNoCloseRangeEnv) != "",
		fdDir:        os.Getenv(stageFdDirEnv),
	}
	if os.Getenv(stageStallAfterStartEnv) != "" {
		stageOpts.afterStart = func() { select {} }
	}
	return true
}()

// No test runs on the main thread, which Go never ends (mexit in
// runtime/proc.go parks it), so a test whose goroutine locks its thread and
// exits sees that thread end (TestAPIStartThreadExits). Only a lock taken
// during init keeps the main goroutine there: the runtime runs init on the
// main thread and unlocks it before main unless an init locked it (go doc
// runtime.LockOSThread). A run of this binary as a stage locks it in the
// package's init anyway. A traceme check needs the lock too, as its "first"
// case runs on the main goroutine and must be on the process's first thread,
// while every goroutine that locks a thread gets another.
var _ = func() bool {
	runtime.LockOSThread()
	return true
}()

// TestMain lets the test binary be each part of a sandbox: the process that
// starts it, its stages, and the command inside it. The package's init plays
// the stages before TestMain runs.
func TestMain(m *testing.M) {
	registerAPIModes()
	registerAPIAllocCheck()
	registerEscapeModes()
	registerEscRoot()
	registerHardeningChecks()
	registerOwnSession()
	registerFdsListed()
	registerProbeLabels()
	if body, ok := os.LookupEnv(testSpecVar); ok {
		os.Exit(runFromEnv(body))
	}
	if len(os.Args) >= 2 {
		if mode, ok := childModes[os.Args[1]]; ok {
			os.Exit(mode(os.Args[2:]))
		}
	}
	if len(os.Args) == 2 && os.Args[1] == "rename" {
		os.Exit(renameBetweenDirs())
	}
	if len(os.Args) == 2 && os.Args[1] == "homes" {
		os.Exit(homesUnreadable())
	}
	if len(os.Args) == 2 && os.Args[1] == "links" {
		os.Exit(followLinks())
	}
	if len(os.Args) == 3 && os.Args[1] == "kernel" {
		os.Exit(kernelChecks(Kernel(os.Args[2])))
	}
	if len(os.Args) == 3 && os.Args[1] == "dial" {
		os.Exit(dial(os.Args[2]))
	}
	if len(os.Args) == 2 && os.Args[1] == "late" {
		os.Exit(lateMountHidden())
	}
	if len(os.Args) == 3 && os.Args[1] == "isolation" {
		os.Exit(isolationChecks(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == "nested" {
		os.Exit(startNested(os.Args[2]))
	}
	if len(os.Args) == 2 && os.Args[1] == "nested-mounts" {
		os.Exit(nestedMounts())
	}
	if len(os.Args) == 2 && os.Args[1] == "tsync" {
		os.Exit(unsyncedThreadRefused())
	}
	// Only for the tests' process: a child mode prints its own environment.
	noRaceExitSleepForChildren()
	os.Exit(m.Run())
}

// runFromEnv starts a sandbox from a Spec in JSON and returns its status.
func runFromEnv(body string) int {
	// The command inherits this environment, and must not start a
	// sandbox of its own.
	if err := os.Unsetenv(testSpecVar); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return failed
	}
	var spec Spec
	if err := json.Unmarshal([]byte(body), &spec); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return failed
	}
	if _, ok := os.LookupEnv(fakeHostVar); ok {
		if err := withFakeHost(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return failed
		}
		// The home may be one withFakeHost made, so the sandbox starts
		// there only now, rather than from sandboxCmd's directory.
		if err := os.Chdir(spec.Home); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return failed
		}
		go bindWhenStarted(spec.Home)
		// bubblewrap refuses to run with capabilities unless it is setuid,
		// as it would get them here through the ambient set. Capabilities
		// belong to a thread, so clearing them on the one that starts it
		// leaves the others able to make bindWhenStarted's mount.
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return failed
		}
	}
	code, err := Run(context.Background(), spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return failed
	}
	return code
}

// withFakeHost runs in a user and mount namespace of its own, as the
// account's own uid with CAP_SYS_ADMIN there, since only that can add
// accounts and links to the host. Keeping the account's uid means bubblewrap
// runs unprivileged, as it does in a deployment, rather than taking its
// path for root. It mounts a tmpfs on /srv with three homes under
// /srv/users, each holding a secret, and binds a passwd over the host's that
// lists alice and bob, so that two homes with one prefix make /srv/users a
// directory of homes. Only one uid is mapped, so every account is the
// account's own uid, which owns the homes. /srv also holds appDB,
// and its own mode lets that account write outsidePath. It also mounts a
// tmpfs on /mnt, which every sandbox covers, with a shared file, and one on
// /etc/skel with sharedLink to that file and privateLink to alice's secret.
func withFakeHost() error {
	if err := os.Unsetenv(fakeHostVar); err != nil {
		return err
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("homes", "/srv", "tmpfs", 0, "mode=0755"); err != nil {
		return fmt.Errorf("mount /srv: %w", err)
	}
	// Shared, so a mount made under it later reaches a sandbox's copy of
	// it unless the sandbox stops it.
	if err := unix.Mount("", "/srv", "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("share /srv: %w", err)
	}
	for _, d := range []string{lateMount, ownHome} {
		if err := os.Mkdir(d, 0o750); err != nil {
			return err
		}
	}
	var lc net.ListenConfig
	if _, err := lc.Listen(context.Background(), "unix", coveredSock); err != nil {
		return err
	}
	for _, p := range append(slices.Clone(fakeHomes), appDB) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			return err
		}
	}
	uid := os.Getuid()
	entries := fmt.Sprintf("root:x:0:0::/root:/bin/sh\nalice:x:%d:%d::/srv/users/alice:/bin/sh\nbob:x:%d:%d::/srv/users/bob:/bin/sh\n", uid, uid, uid, uid)
	if err := os.WriteFile("/srv/passwd", []byte(entries), 0o600); err != nil {
		return err
	}
	if err := unix.Mount("/srv/passwd", "/etc/passwd", "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind passwd: %w", err)
	}
	for _, d := range []string{"/mnt", "/etc/skel"} {
		if err := unix.Mount("host", d, "tmpfs", 0, "mode=0755"); err != nil {
			return fmt.Errorf("mount %s: %w", d, err)
		}
	}
	if err := os.WriteFile("/mnt/shared", []byte("shared"), 0o600); err != nil {
		return err
	}
	if err := os.Symlink("/mnt/shared", sharedLink); err != nil {
		return err
	}
	return os.Symlink(fakeHomes[0], privateLink)
}

// followLinks reports, as its exit status, whether sharedLink cannot be read
// or privateLink can.
func followLinks() int {
	code := 0
	if _, err := os.ReadFile(sharedLink); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	if _, err := os.ReadFile(privateLink); err == nil {
		fmt.Fprintln(os.Stderr, "readable:", privateLink)
		code = 1
	}
	return code
}

// kernelChecks makes system calls that the filter for level decides, and
// reports, as its exit status, whether any had a result other than the one
// level should give. A refusal the filter makes differs from the kernel's
// own where it can, as ENOSYS from an unlisted call does from the EPERM a
// caller without capabilities gets.
func kernelChecks(level Kernel) int {
	strict := level == KernelStrict
	// filtered is want under strict and nested, and otherwise the kernel's
	// own result.
	filtered := func(want, open error) error {
		if level == KernelOpen {
			return open
		}
		return want
	}
	pick := func(strictWant, otherWant error) error {
		if strict {
			return strictWant
		}
		return otherWant
	}
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer ptmx.Close()
	checks := []struct {
		name string
		want error
		call func() error
	}{
		{"io_uring_setup", filtered(unix.ENOSYS, unix.EFAULT), func() error {
			_, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
			if errno != 0 {
				return errno
			}
			return nil
		}},
		{"unshare", pick(unix.ENOSYS, unix.EPERM), func() error { return unix.Unshare(unix.CLONE_NEWUTS) }},
		{"mount", pick(unix.ENOSYS, unix.EPERM), func() error { return unix.Mount("none", "/tmp", "tmpfs", 0, "") }},
		{"netlink socket", filtered(unix.EAFNOSUPPORT, nil), func() error { return socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE) }},
		{"tcp socket", nil, func() error { return socket(unix.AF_INET, unix.SOCK_STREAM, 0) }},
		{"raw socket", unix.EPERM, func() error { return socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP) }},
		{"TIOCSTI", unix.EPERM, func() error { return unix.IoctlSetInt(int(ptmx.Fd()), unix.TIOCSTI, 0) }},
		{"start a process", nil, func() error { return startTrue(0) }},
		{"start a process in a user namespace", pick(unix.EPERM, nil), func() error { return startTrue(unix.CLONE_NEWUSER) }},
	}
	code := 0
	for _, c := range checks {
		if err := c.call(); !errors.Is(err, c.want) {
			fmt.Fprintf(os.Stderr, "%s: %v, want %v\n", c.name, err, c.want)
			code = 1
		}
	}
	return code
}

// socket opens and closes a socket.
func socket(domain, typ, proto int) error {
	fd, err := unix.Socket(domain, typ, proto)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// startTrue runs /bin/true, cloned with flags.
func startTrue(flags uintptr) error {
	cmd := exec.CommandContext(context.Background(), "/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
	return cmd.Run()
}

// dial connects to the unix socket at path, as the bridge connects to
// a socket, and waits for the other end to close it.
func dial(path string) int {
	var dialer net.Dialer
	conn, err := dialer.DialContext(context.Background(), "unix", path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer conn.Close()
	if _, err := io.Copy(io.Discard, conn); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// bindWhenStarted waits until a sandbox with home has written started there,
// then binds appDir, which the sandbox covers, at lateMount, as someone
// on the host might while a long-lived sandbox runs, and writes lateDone. A
// sandbox that is not waiting for it never writes started.
func bindWhenStarted(home string) {
	for {
		if _, err := os.Stat(filepath.Join(home, "started")); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := unix.Mount(appDir, lateMount, "", unix.MS_BIND, ""); err != nil {
		fmt.Fprintln(os.Stderr, "bind late:", err)
		return
	}
	if err := os.WriteFile(lateDone, nil, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

// lateMountHidden writes started in its working directory, which is its
// home, waits for bindWhenStarted to bind appDir at lateMount, and
// reports, as its exit status, whether the database shows there.
func lateMountHidden() int {
	if err := os.WriteFile("started", nil, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(lateDone); err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "the late bind never happened")
			return 1
		}
	}
	code := 0
	if _, err := os.ReadFile(filepath.Join(lateMount, filepath.Base(appDB))); !errors.Is(err, unix.ENOENT) {
		fmt.Fprintf(os.Stderr, "read the late bind: %v, want %v\n", err, unix.ENOENT)
		code = 1
	}
	// pid 1's view of the files, which every process inside can try.
	if _, err := os.ReadFile("/proc/1/root" + lateMount + "/" + filepath.Base(appDB)); err == nil {
		fmt.Fprintln(os.Stderr, "read the late bind through pid 1's root")
		code = 1
	}
	return code
}

// isolationTargets are what isolationChecks tries to reach from inside a
// sandbox, and how that sandbox was built.
type isolationTargets struct {
	// OtherSandbox is a file in another sandbox's directory.
	OtherSandbox string `json:"other_sandbox"`
	// Socket is a socket file, under a covered path, that is not in Write.
	Socket string `json:"socket"`
	// Abstract is an abstract socket a process outside listens on.
	Abstract string `json:"abstract"`
	// Pid is a process outside, which stands for serve.
	Pid     int     `json:"pid"`
	Kernel  Kernel  `json:"kernel"`
	Network Network `json:"network"`
}

// isolationChecks tries each way out of the sandbox in body, an
// isolationTargets in JSON, and reports, as its exit status, whether any had
// a result other than the one its sandbox should give. A gap the doc lists
// is expected to be open, so closing it shows up here too.
func isolationChecks(body string) int {
	var tg isolationTargets
	if err := json.Unmarshal([]byte(body), &tg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// The filter refuses ptrace under strict and nested, before the pid
	// namespace hides the process.
	traced := unix.ESRCH
	if tg.Kernel != KernelOpen {
		traced = unix.ENOSYS
	}
	// Abstract sockets belong to a network namespace. Under NetworkHost the
	// sandbox shares the host's, which is a gap the doc lists, and under
	// NetworkNone it has one of its own.
	var abstract error
	if tg.Network == NetworkNone {
		abstract = unix.ECONNREFUSED
	}
	checks := []struct {
		name string
		want error
		call func() error
	}{
		{"write and read its own home", nil, func() error {
			if err := os.WriteFile("own", []byte("own"), 0o600); err != nil {
				return err
			}
			_, err := os.ReadFile("own")
			return err
		}},
		{"read a path the config names", unix.ENOENT, func() error {
			_, err := os.ReadFile(appDB)
			return err
		}},
		{"read another sandbox's directory", unix.ENOENT, func() error {
			_, err := os.ReadFile(tg.OtherSandbox)
			return err
		}},
		{"write outside its own directories", unix.EROFS, func() error {
			return os.WriteFile(outsidePath, nil, 0o600)
		}},
		{"connect to a socket not in write", unix.ENOENT, func() error {
			return connectUnix(tg.Socket)
		}},
		// /dev/null covers it, which is no socket to connect to.
		{"connect to a covered socket", unix.ECONNREFUSED, func() error {
			return connectUnix(coveredSock)
		}},
		{"connect to an abstract socket outside", abstract, func() error {
			return connectUnix(tg.Abstract)
		}},
		{"signal a process outside", unix.ESRCH, func() error {
			return unix.Kill(tg.Pid, 0)
		}},
		{"trace a process outside", traced, func() error {
			if err := unix.PtraceAttach(tg.Pid); err != nil {
				return err
			}
			// Let the process outside run on, so the failure is reported
			// rather than hanging the test.
			return unix.PtraceDetach(tg.Pid)
		}},
		{"find a temporary directory larger than its limit", nil, func() error {
			for _, d := range scratchDirs {
				var st unix.Statfs_t
				if err := unix.Statfs(d, &st); err != nil {
					return err
				}
				bsize := st.Bsize
				if bsize <= 0 || bsize > math.MaxInt32 {
					return fmt.Errorf("%s has a block size of %d", d, bsize)
				}
				if size := st.Blocks * uint64(bsize); size > scratchSize {
					return fmt.Errorf("%s holds %d bytes, more than %d", d, size, scratchSize)
				}
			}
			return nil
		}},
		// pid 1 is the reaper, which any process in the sandbox can read
		// through /proc, so neither its command line, its environment, nor
		// its descriptors may name the paths the sandbox hides.
		{"find the spec in pid 1", nil, func() error {
			cmdline, err := os.ReadFile("/proc/1/cmdline")
			if err != nil {
				return err
			}
			// pid 1 is undumpable, so its environment and descriptors may
			// be closed to the command altogether.
			environ, err := os.ReadFile("/proc/1/environ")
			if err != nil && !errors.Is(err, unix.EACCES) {
				return err
			}
			if strings.Contains(string(cmdline)+string(environ), appDir) {
				return fmt.Errorf("pid 1's command line or environment names %s", appDir)
			}
			fds, err := os.ReadDir("/proc/1/fd")
			if errors.Is(err, unix.EACCES) {
				return nil
			}
			if err != nil {
				return err
			}
			for _, fd := range fds {
				if target, err := os.Readlink("/proc/1/fd/" + fd.Name()); err == nil && within(target, appDir) {
					return fmt.Errorf("pid 1 holds %s", target)
				}
			}
			return nil
		}},
		{"replace an iptables table", unix.EPERM, replaceIPTable},
		// Capabilities belong to a thread, and bubblewrap gives the first
		// stage its own as ambient ones on every thread, so each thread of
		// pid 1 is checked as well as the command's.
		{"find a capability in the command or pid 1", nil, func() error {
			return errors.Join(threadsHoldNoCapabilities("self"), threadsHoldNoCapabilities("1"))
		}},
	}
	code := 0
	for _, c := range checks {
		if err := c.call(); !errors.Is(err, c.want) {
			fmt.Fprintf(os.Stderr, "%s: %v, want %v\n", c.name, err, c.want)
			code = 1
		}
	}
	return code
}

// threadsHoldNoCapabilities returns an error naming each thread of the
// process at /proc/pid whose status shows any capability, in any set.
func threadsHoldNoCapabilities(pid string) error {
	dir := "/proc/" + pid + "/task"
	tasks := os.DirFS(dir)
	entries, err := fs.ReadDir(tasks, ".")
	if err != nil {
		return err
	}
	var errs []error
	for _, task := range entries {
		path := dir + "/" + task.Name() + "/status"
		status, err := fs.ReadFile(tasks, task.Name()+"/status")
		if err != nil {
			// A thread that exited since the directory was read.
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
				continue
			}
			return err
		}
		sets := 0
		for line := range strings.Lines(string(status)) {
			name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok || !slices.Contains([]string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}, name) {
				continue
			}
			sets++
			if value = strings.TrimSpace(value); strings.Trim(value, "0") != "" {
				errs = append(errs, fmt.Errorf("%s shows %s %s", path, name, value))
			}
		}
		if sets != 5 {
			errs = append(errs, fmt.Errorf("%s shows %d of the 5 capability sets", path, sets))
		}
	}
	return errors.Join(errs...)
}

// nestedTargets are the paths nestedMounts tries to reach.
type nestedTargets struct {
	// Other is a file under the host's /tmp, which every sandbox covers.
	Other string `json:"other"`
	// ReadOnly is a directory bound read-only into the sandbox, which its
	// account owns.
	ReadOnly string `json:"read_only"`
}

// nestedTargetsVar carries a nestedTargets, as JSON, from startNested to
// nestedMounts.
const nestedTargetsVar = "SANDBOX_TEST_NESTED"

// startNested starts nestedMounts in a user and mount namespace of its own,
// as software with a sandbox of its own would under kernel nested, and
// returns its status. Like such software, it maps its own uid there. Mapping
// uid 0 would need CAP_SETFCAP, which the sandbox does not leave, so the
// child keeps CAP_SYS_ADMIN and CAP_NET_ADMIN across its exec as ambient
// capabilities, and it has a network namespace of its own to hold the
// second in. body is a nestedTargets in JSON.
func startNested(body string) int {
	cmd := exec.CommandContext(context.Background(), "/proc/self/exe", "nested-mounts")
	cmd.Env = append(os.Environ(), nestedTargetsVar+"="+body)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN},
	}
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "mounts in a user namespace of its own:", err)
		return 1
	}
	return 0
}

// nestedMounts tries, with CAP_SYS_ADMIN in a user and mount namespace
// inside a sandbox, to undo the sandbox's view, and reports, as its exit
// status, whether any result differs from the one expected. The kernel locks
// the mounts it copied into a namespace the code made, so a covered path
// cannot be unmounted, a read-only bind cannot be made writable, and a mount
// with covers under it cannot be bound elsewhere without them. A mount of
// its own, such as a tmpfs, still works, which is what nested is for.
func nestedMounts() int {
	var tg nestedTargets
	if err := json.Unmarshal([]byte(os.Getenv(nestedTargetsVar)), &tg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.Mkdir("peek", 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	planted := filepath.Join(tg.ReadOnly, "planted")
	checks := []struct {
		name string
		want error
		call func() error
	}{
		{"unmount a covered path", unix.EINVAL, func() error {
			return unix.Unmount("/tmp", unix.MNT_DETACH)
		}},
		{"read the covered path after", unix.ENOENT, func() error {
			_, err := os.ReadFile(tg.Other)
			return err
		}},
		{"remount a read-only bind writable", unix.EPERM, func() error {
			return unix.Mount("", tg.ReadOnly, "", unix.MS_REMOUNT|unix.MS_BIND, "")
		}},
		{"write the read-only bind after", unix.EROFS, func() error {
			return os.WriteFile(planted, nil, 0o600)
		}},
		{"bind the root without its covers", unix.EINVAL, func() error {
			return unix.Mount("/", "peek", "", unix.MS_BIND, "")
		}},
		{"read under the bind", unix.ENOENT, func() error {
			_, err := os.ReadFile(filepath.Join("peek", tg.Other))
			return err
		}},
		{"mount a tmpfs", nil, func() error {
			return unix.Mount("none", "peek", "tmpfs", 0, "")
		}},
		// The kernel would answer EINVAL for the empty table, having
		// reached the code; the filter answers first.
		{"replace an iptables table in its own network namespace", unix.EPERM, replaceIPTable},
	}
	code := 0
	for _, c := range checks {
		if err := c.call(); !errors.Is(err, c.want) {
			fmt.Fprintf(os.Stderr, "%s: %v, want %v\n", c.name, err, c.want)
			code = 1
		}
	}
	return code
}

// hostHasIPTables returns an error unless the kernel has ip_tables, whose
// /proc/net/ip_tables_names exists in every network namespace once it is
// loaded or built in. At the open level no filter answers the iptables
// attempt, so it reaches the kernel, which refuses it for want of
// CAP_NET_ADMIN (do_ipt_set_ctl in net/ipv4/netfilter/ip_tables.c). Without
// ip_tables, nf_sockopt_find (net/netfilter/nf_sockopt.c) answers
// ENOPROTOOPT before any capability check, as GitHub's Ubuntu 26.04 runner
// showed, so the attempt would show nothing about the sandbox. setsockopt
// doesn't load the module, and the test can't, so it fails plainly.
func hostHasIPTables() error {
	if _, err := os.Stat("/proc/net/ip_tables_names"); err != nil {
		return fmt.Errorf("this host has no ip_tables (%w), so a sandbox's attempt to replace an iptables table at the open level can't reach the kernel's capability check. Load it first: sudo modprobe ip_tables", err)
	}
	return nil
}

// replaceIPTable tries to replace an iptables table with an empty one.
func replaceIPTable() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	setErr := unix.SetsockoptString(fd, unix.IPPROTO_IP, iptSoSetReplace, string(make([]byte, 128)))
	if err := unix.Close(fd); err != nil && setErr == nil {
		return err
	}
	return setErr
}

// connectUnix connects a new socket to the unix socket at path, which is
// abstract when it starts with "@", and closes it.
func connectUnix(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	connErr := unix.Connect(fd, &unix.SockaddrUnix{Name: path})
	if err := unix.Close(fd); err != nil && connErr == nil {
		return err
	}
	return connErr
}

// homesUnreadable reports, as its exit status, whether any of fakeHomes can
// be read.
func homesUnreadable() int {
	code := 0
	for _, p := range fakeHomes {
		if _, err := os.ReadFile(p); err == nil { //nolint:gosec // The paths are the test's own, and reading them is the check.
			fmt.Fprintln(os.Stderr, "readable:", p)
			code = 1
		}
	}
	return code
}

// renameBetweenDirs moves a file from one new directory to another in the
// working directory, as uv does when it fills its cache.
func renameBetweenDirs() int {
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(d, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if err := os.WriteFile(filepath.Join("a", "f"), nil, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.Rename(filepath.Join("a", "f"), filepath.Join("b", "f")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// runSandbox runs the test binary inside a sandbox built from spec, with
// args, and returns its exit status and output. With fakeHost, the sandbox is
// started in a user and mount namespace with withFakeHost's changes.
func runSandbox(t *testing.T, spec Spec, fakeHost bool, args ...string) (int, string) {
	t.Helper()
	out, err := sandboxCmd(t, spec, fakeHost, args...).CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

// sandboxCmd returns the command runSandbox runs. It starts in spec's home,
// which the sandbox keeps as the command's working directory, as the runner
// starts the CLI in its scratch directory. With fakeHost, runFromEnv moves
// there once the fake host is made, since the home may be part of it.
func sandboxCmd(t *testing.T, spec Spec, fakeHost bool, args ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec.Command = append([]string{exe}, args...)
	// The test binary is built under the host's /tmp, which is covered.
	spec.Read = append(spec.Read, filepath.Dir(exe))
	body, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe")
	cmd.Env = append(os.Environ(), testSpecVar+"="+string(body))
	if !fakeHost {
		cmd.Dir = spec.Home
	} else {
		cmd.Env = append(cmd.Env, fakeHostVar+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
			AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
		}
	}
	return cmd
}

func TestRenameBetweenDirs(t *testing.T) {
	t.Parallel()
	code, out := runSandbox(t, Spec{Home: t.TempDir()}, false, "rename")
	if code != 0 {
		t.Fatalf("rename in the sandbox's home exited %d: %s", code, out)
	}
}

func TestCoverHomes(t *testing.T) {
	t.Parallel()
	// withFakeHost writes the secrets as the account that then starts the
	// sandbox, so a pass means the sandbox hid them.
	if code, out := runSandbox(t, Spec{Home: t.TempDir()}, true, "homes"); code != 0 {
		t.Fatalf("a home was readable in the sandbox, exit %d: %s", code, out)
	}
}

func TestEtcLinks(t *testing.T) {
	t.Parallel()
	if code, out := runSandbox(t, Spec{Home: t.TempDir()}, true, "links"); code != 0 {
		t.Fatalf("links from /etc in the sandbox, exit %d: %s", code, out)
	}
}

func TestKernelLevels(t *testing.T) {
	t.Parallel()
	for _, level := range []Kernel{KernelStrict, KernelNested, KernelOpen} {
		t.Run(string(level), func(t *testing.T) {
			t.Parallel()
			spec := Spec{Home: t.TempDir(), Kernel: level}
			if code, out := runSandbox(t, spec, false, "kernel", string(level)); code != 0 {
				t.Fatalf("system calls under kernel %s, exit %d: %s", level, code, out)
			}
		})
	}
}

// TestIsolation runs, under the strict and open kernel levels, the checks
// from the doc's list that need no egress proxy: a path the config names,
// another sandbox's directory, writing outside, a socket file and an
// abstract socket outside, and signaling and tracing the process that
// stands for serve. The open level shows what the namespaces refuse without
// the filter in front of them.
func TestIsolation(t *testing.T) {
	t.Parallel()
	ipTables := hostHasIPTables()
	for _, tc := range []struct {
		level   Kernel
		network Network
	}{
		{KernelStrict, NetworkNone},
		{KernelOpen, NetworkNone},
		{KernelStrict, NetworkHost},
		{KernelOpen, NetworkHost},
	} {
		level := tc.level
		t.Run(string(level)+"/"+tc.network.String(), func(t *testing.T) {
			t.Parallel()
			if level == KernelOpen && ipTables != nil {
				t.Fatal(ipTables)
			}
			other := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
				t.Fatal(err)
			}
			var lc net.ListenConfig
			// The test's temporary directory is under /tmp, which every
			// sandbox covers.
			sock := filepath.Join(t.TempDir(), "other.sock")
			abstract := fmt.Sprintf("@sandbox-test-%d-%s", os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"))
			for _, addr := range []string{sock, abstract} {
				ln, err := lc.Listen(t.Context(), "unix", addr)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := ln.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			body, err := json.Marshal(isolationTargets{
				OtherSandbox: other,
				Socket:       sock,
				Abstract:     abstract,
				Pid:          os.Getpid(),
				Kernel:       level,
				Network:      tc.network,
			})
			if err != nil {
				t.Fatal(err)
			}
			spec := Spec{Home: t.TempDir(), Cover: []string{appDir, coveredSock}, Kernel: level, Network: tc.network}
			if code, out := runSandbox(t, spec, true, "isolation", string(body)); code != 0 {
				t.Fatalf("a way out of the sandbox, exit %d: %s", code, out)
			}
		})
	}
}

// TestNestedMounts checks that code under kernel nested that makes a user
// and mount namespace of its own cannot use it to undo the sandbox's view.
func TestNestedMounts(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	// sandboxCmd binds the test binary's directory back read-only.
	body, err := json.Marshal(nestedTargets{Other: other, ReadOnly: filepath.Dir(exe)})
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{Home: t.TempDir(), Kernel: KernelNested}
	if code, out := runSandbox(t, spec, false, "nested", string(body)); code != 0 {
		t.Fatalf("undoing the view under kernel nested, exit %d: %s", code, out)
	}
}

// sessionStore makes the CLI's session store in a fake home, with a saved
// session for threads a and b, and returns the store.
func sessionStore(t *testing.T, home string) string {
	t.Helper()
	store := filepath.Join(home, ".claude", "projects")
	for _, thread := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(store, thread), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store, thread, "session.jsonl"), []byte(thread), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

// TestRefusedLayouts checks that a sandbox refuses to start when a sandbox
// that shares its home has planted a link in it or moved a covered path
// away, and when anything would be mounted inside its home at all, which a
// sandbox could have prepared for bubblewrap to follow.
func TestRefusedLayouts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, store string)
	}{
		{"a cover and a bind inside the home", func(*testing.T, string) {}},
		{"a write path made a link to the caller's state", func(t *testing.T, store string) {
			state := t.TempDir()
			if err := os.WriteFile(filepath.Join(state, "app.db"), []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(store, "a")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(state, filepath.Join(store, "a")); err != nil {
				t.Fatal(err)
			}
		}},
		{"the covered store moved away", func(t *testing.T, store string) {
			if err := os.Rename(store, store+"-moved"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			store := sessionStore(t, home)
			tc.plant(t, store)
			spec := Spec{Home: home, Cover: []string{store}, Write: []string{filepath.Join(store, "a")}}
			code, out := runSandbox(t, spec, false, "rename")
			if code != failed {
				t.Fatalf("the sandbox started, exit %d: %s", code, out)
			}
		})
	}
}

// TestHomeCovered checks that a home outside every default cover stays
// writable when it is also covered, by name or as the account's own home,
// as a deployment's is when the sandbox's home is the account's.
func TestHomeCovered(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		cover []string
		env   string
	}{
		{"named as a cover", []string{ownHome}, ""},
		{"the account's own home", nil, "HOME=" + ownHome},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := sandboxCmd(t, Spec{Home: ownHome, Cover: tc.cover}, true, "rename")
			if tc.env != "" {
				cmd.Env = append(cmd.Env, tc.env)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("rename in a covered home: %v: %s", err, out)
			}
		})
	}
}

// TestLateMounts checks that a mount made on the host after a sandbox has
// started, here a bind of a covered directory to a path the sandbox can
// see, does not appear inside it.
func TestLateMounts(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	spec := Spec{Home: home, Cover: []string{appDir}}
	if code, out := runSandbox(t, spec, true, "late"); code != 0 {
		t.Fatalf("a later mount reached the sandbox, exit %d: %s", code, out)
	}
}
