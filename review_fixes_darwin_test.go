package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Tests for the findings of the review of the teardown proof.

// denyProfile is a deny-default profile that lets /usr/bin/true run.
const denyProfile = `(version 1)(deny default)(allow process-exec*)(allow file-read*)`

// ------------------------------------------------ membership of gone pids

// A pid the kernel does not find answers sandbox_check as a denial, so member
// must say it does not know, whatever the profile: a gone pid, a zombie, and
// this process, which the kernel finds and which is not a member.
func TestMemberOfGonePids(t *testing.T) {
	t.Parallel()
	m, err := newMarker()
	if err != nil {
		t.Fatal(err)
	}
	if in, known := m.member(os.Getpid()); in || !known {
		t.Errorf("member(self) = %v, %v; want false, true", in, known)
	}
	if !kernelFinds(os.Getpid()) {
		t.Error("kernelFinds(self) = false")
	}
	z := zombieChild(t)
	if in, known := m.member(z); in || known {
		t.Errorf("member(zombie) = %v, %v; want false, false", in, known)
	}
	if kernelFinds(z) {
		t.Error("kernelFinds(zombie) = true")
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if in, known := m.member(cmd.Process.Pid); in || known {
		t.Errorf("member(reaped) = %v, %v; want false, false", in, known)
	}
	// A process under another deny-default profile is found, and known not to be
	// a member of this one.
	live := exec.CommandContext(t.Context(), "/usr/bin/sandbox-exec", "-p", denyProfile, "/bin/sleep", "2")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = live.Process.Kill(); _ = live.Wait() })
	eventually(t, 5*time.Second, "sandbox-exec has not applied the profile", func() bool {
		st, err := statPid(live.Process.Pid)
		return err == nil && st.Comm != sandboxExecName
	})
	if in, known := m.member(live.Process.Pid); in || !known {
		t.Errorf("member(under another profile) = %v, %v; want false, true", in, known)
	}
}

// The children of a sandboxed process are members from birth, so member never
// says that one is known not to be, however far into its exit it is. The kernel
// stops finding a process that exits at proc_refdrain, before it closes the
// process's files (proc_exit in XNU's bsd/kern/kern_exit.c), and from then until
// it is a zombie sandbox_check answers it as a denial, which is a non-member's
// answer. Before then it answers as before. A member held in its exit by a
// lingering socket, whose close is in that stretch, is in the one state where
// member could be wrong, so the test asks about it there, and first while it is
// alive, where the answer is a member.
func TestMemberNeverClearsAnExitingChild(t *testing.T) {
	t.Parallel()
	h := holdExitingMember(t)
	m := h.c.run.mark
	if in, known := m.member(h.member); !in || !known {
		t.Fatalf("member(%d) = %v, %v for a live member; want true, true", h.member, in, known)
	}
	h.exit()
	// The exit flag is set before proc_refdrain, which the lingering close
	// comes after, so the member is past it once the kernel stops finding it.
	eventually(t, 5*time.Second, "the kernel still finds the exiting member", func() bool { return !kernelFinds(h.member) })
	if in, known := m.member(h.member); in || known {
		t.Errorf("member(%d) = %v, %v for a member that is exiting; want false, false", h.member, in, known)
	}
	if !h.exiting() {
		t.Fatal("the member finished exiting during the checks, so they did not all see it exiting")
	}
	h.release()
	_ = h.conn.Close()
	if err := waitWithin(t, h.c, 5*time.Second); err != nil {
		t.Errorf("Wait: %v", err)
	}
}

// ------------------------------------------------------ the order of checks

// A process that is unsandboxed at the first check and under a deny-default
// profile at the second, which sandbox-exec is as it starts, must not look like
// a member of a profile that has nothing to do with it. Asked In then Out, about
// a third of the starts gave a false match; Out then In, none. The test makes
// that case every time: a sandbox-exec waits for its profile on a pipe, and the
// profile is written, and applied, between look's first call and its second.
func TestMemberNeverMatchesAProcessApplyingAProfile(t *testing.T) {
	t.Parallel()
	m, err := newMarker()
	if err != nil {
		t.Fatal(err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Close()
	// The command lives until the test ends it, so the process is there, under
	// the profile, for the second call.
	cmd := exec.CommandContext(t.Context(), "/usr/bin/sandbox-exec", "-f", "/dev/fd/3", "--", "/bin/sleep", "30")
	cmd.ExtraFiles = []*os.File{pr}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = pr.Close()
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid
	// It may not have started its read yet, but its name is sandbox-exec's until
	// it execs the command, which it cannot do without a profile.
	eventually(t, 5*time.Second, "sandbox-exec did not start", func() bool {
		st, err := statPid(pid)
		return err == nil && st.Comm == sandboxExecName
	})
	calls := 0
	l := m.lookWith(pid, func(pid int, name string) (bool, bool) {
		calls++
		allowed, ok := lookupAllowed(pid, name)
		if calls == 1 {
			// The profile, and sandbox-exec has applied it once it has exec'd the
			// command, whose name it then has.
			if _, err := pw.WriteString(denyProfile); err != nil {
				t.Fatal(err)
			}
			_ = pw.Close()
			eventually(t, 5*time.Second, "sandbox-exec did not apply the profile", func() bool {
				st, err := statPid(pid)
				return err == nil && st.Comm != sandboxExecName
			})
		}
		return allowed, ok
	})
	if l.In {
		t.Errorf("look = %+v, in %d calls, for a process that applied another profile after the first, want it not a member", l, calls)
	}
	// And under the profile, it is known not to be one.
	if in, known := m.member(pid); in || !known {
		t.Errorf("member = %v, %v under another profile, want false, true", in, known)
	}
}

// ------------------------------------------- a real scan and a member exiting

// lingerTicks is the SO_LINGER of the lingerer's socket. xnu counts it in
// ticks of 10 ms (soclose_locked in bsd/kern/uipc_socket.c sleeps so_linger
// ticks, which a test of 3 showed as 33 ms), so this is about two seconds,
// which the test cuts short by closing its end.
const lingerTicks = 200

// registerLingerer adds "lingerer", a member of a sandbox that stays exiting
// for as long as its test wants. It connects to the address in args[0] and
// waits for a byte, which the peer sends once it has fixed its receive buffer.
// Then it fills the connection until a write waits, and sets SO_LINGER on it
// in blocking mode, so that the close of the socket in its exit waits for the
// peer to read. It says "ready" once the connection is full, and exits when a
// second byte arrives, which leaves it exiting, under the flag the kernel sets
// at the start of exit, until the peer reads or resets the connection.
func registerLingerer() {
	childModes["lingerer"] = func(args []string) int {
		// A session of its own, so the stage's signal to the command's group,
		// which would cut its linger short, misses it.
		if _, err := syscall.Setsid(); err != nil {
			fmt.Fprintln(os.Stderr, "setsid:", err)
			return 1
		}
		c, err := dialTimeout("tcp", args[0], 3*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		buf := make([]byte, 1<<16)
		if _, err := c.Read(buf[:1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		tc := c.(*net.TCPConn)
		if err := tc.SetLinger(lingerTicks); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		// Full is when a write has waited 50 ms: the peer reads nothing, so its
		// window is shut and the rest stays in this socket, which is what the
		// close lingers on.
		for {
			_ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			if _, err := c.Write(buf); err != nil {
				break
			}
		}
		// A socket in non-blocking mode skips the linger, and Go's are. The
		// descriptor from File shares the socket, and so its mode.
		f, err := tc.File()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := syscall.SetNonblock(int(f.Fd()), false); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_, _ = os.Stdout.WriteString("ready\n")
		// Give up the command's output, so that the caller's Wait, which waits
		// for it to close, waits only for the teardown.
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, fd := range []int{1, 2} {
			if err := syscall.Dup2(int(null.Fd()), fd); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		_, _ = f.Read(buf[:1])
		return 0
	}
}

// exitingMember is a sandbox whose one member besides its shell is held in
// its exit by a lingering socket (registerLingerer): it has begun to exit, and
// is not yet a zombie, until conn closes. The member's parent, a subshell, has
// exited, as each process of a chain that re-forks has. The shell exits 0 when
// the pipe behind release closes, so that Wait's error is the teardown's.
type exitingMember struct {
	c      *Cmd
	member int
	// conn is the test's end of the lingerer's connection. Closing it resets
	// the connection, which ends the linger and so the exit.
	conn net.Conn
	// release ends the shell, and with it the command.
	release func()
	// exit starts the member's exit, which stops in the linger, and returns
	// once it has begun.
	exit func()
}

// holdExitingMember starts the sandbox of an exitingMember, and returns once
// the lingerer is a member that has filled its connection and not yet begun to
// exit. Call exit to start the exit.
func holdExitingMember(t *testing.T) *exitingMember {
	t.Helper()
	c, err := Command(t.Context(), Spec{Home: realTemp(t), Listen: 1, Command: []string{"/bin/sh", "-c", `( "$0" lingerer "$1" & ); read x; exit 0`, self(t)}})
	if err != nil {
		t.Fatal(err)
	}
	c.spec.Command = append(c.spec.Command, c.ListenAddrs()[0])
	stdin, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = w.Close() })
	c.Stdin = stdin
	out, errOut := &syncBuffer{}, &syncBuffer{}
	c.Stdout, c.Stderr = out, errOut
	c.Env = testEnv(shellPath)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	endAtCleanup(t, c)
	// The lingerer connects within a few milliseconds of its start. A deadline
	// turns one that never does, such as one that cannot start or dial, into
	// this test's failure, with what it said, instead of a hang.
	l := c.Listeners()[0]
	if err := l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatalf("the lingerer never connected: %v\n%s", err, errOut.String())
	}
	t.Cleanup(func() { _ = conn.Close() }) // resets the connection, which ends the linger
	// A receive buffer the test sets stops the kernel growing it as data comes
	// in (SB_USRSIZE in bsd/kern/uipc_socket2.c), which would open the window
	// again and let the lingerer's data drain, ending the linger early.
	if err := conn.(*net.TCPConn).SetReadBuffer(1 << 14); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("g")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the lingerer never filled its connection", func() bool { return strings.Contains(out.String(), "ready") })
	all, err := c.run.mark.processes()
	if err != nil {
		t.Fatal(err)
	}
	all = slices.DeleteFunc(all, func(pid int) bool { return pid == c.run.group })
	if len(all) != 1 {
		t.Fatalf("members besides the shell: %v, want the lingerer alone", all)
	}
	h := &exitingMember{c: c, member: all[0], conn: conn, release: func() { _ = w.Close() }}
	h.exit = func() {
		t.Helper()
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		eventually(t, 5*time.Second, "the lingerer never began to exit", h.exiting)
	}
	return h
}

// exiting reports whether the member has begun to exit and is not yet a
// zombie, by the kernel's own flag and state, read directly, since the scan's
// reading of them is part of what the tests check.
func (h *exitingMember) exiting() bool {
	b, err := readBSD(h.member)
	return err == nil && b.Flags&flagInExit != 0 && b.Status != stateZombie
}

// A scan never counts a sandbox clean while a member of it is exiting. Under
// load the scanner can be off the processor between its list and its check of
// a pid, and a member alive at the list has begun to exit by the check. The
// test arranges that case: a member held in its exit (holdExitingMember), and
// the scans run while it is there. The shell that keeps the stage from tearing
// down is left out of the membership, and a scan's kill is a count, so the
// member stays. Then the shell ends, and the stage's own teardown runs while
// the member is still exiting: Wait must not return then, and must return nil
// once the member has gone.
func TestRealScanIsNeverCleanWhileAMemberExits(t *testing.T) {
	t.Parallel()
	h := holdExitingMember(t)
	c, conn, exiting := h.c, h.conn, h.exiting
	h.exit()
	p := c.run.mark.prober(c.run.group)
	p.kill = func(int) {}
	look := p.look
	p.look = func(pid int) lookup {
		if pid == c.run.group {
			return lookup{Known: true}
		}
		return look(pid)
	}
	var mem memory
	for range 5 {
		ok, next, err := p.scan(mem)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Error("a scan was clean while a member of the sandbox was exiting")
		}
		mem = next
	}
	if !exiting() {
		t.Fatal("the lingerer finished exiting during the scans, so they did not all see it exiting")
	}
	// The shell ends, the stage reaps it and tears down, with the member still
	// exiting. Its first scan is at once, and in 200 ms it has made a dozen at
	// the backoff's pace, any of which would end the teardown if it counted the
	// sandbox empty. None may: Wait returns only once the member has gone.
	waited := make(chan error, 1)
	go func() { waited <- c.Wait() }()
	h.release()
	select {
	case err := <-waited:
		t.Fatalf("Wait returned while a member of the sandbox was still exiting: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if !exiting() {
		t.Fatal("the lingerer finished exiting before the teardown's scans, so they did not all see it exiting")
	}
	// The reset ends the linger, the member's exit finishes and launchd reaps
	// it, and the stage's next scan, at most backoffMax (25 ms) later, proves
	// the sandbox empty. A second is forty of those, for a loaded runner, and
	// well under the 5 s budget that a teardown that never proves it runs out.
	_ = conn.Close()
	select {
	case err := <-waited:
		if err != nil {
			t.Errorf("Wait after the member exited: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not return within 1 s of the member's exit")
	}
}

// ---------------------------------------------- a sandbox-exec not yet applied

// A sandbox-exec that has not read its profile is unsandboxed and about to be
// the sandbox. The test holds one there, blocked on reading its profile from a
// pipe it never writes to, and no scan is clean while it waits.
func TestRealScanIsNotCleanWhileSandboxExecWaitsForItsProfile(t *testing.T) {
	t.Parallel()
	m, err := newMarker()
	if err != nil {
		t.Fatal(err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/sandbox-exec", "-f", "/dev/fd/3", "--", "/usr/bin/true")
	cmd.ExtraFiles = []*os.File{pr}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = pr.Close()
	t.Cleanup(func() { _ = pw.Close(); _ = cmd.Wait() })
	pid := cmd.Process.Pid
	// It may not have started its read yet, but its name is the command's until
	// it execs, which it cannot do without a profile.
	eventually(t, 5*time.Second, "sandbox-exec did not start", func() bool {
		st, err := statPid(pid)
		return err == nil && st.Comm == sandboxExecName
	})
	p := m.prober(pid)
	var mem memory
	for i := range 20 {
		clean, next, err := p.scan(mem)
		if err != nil {
			t.Fatal(err)
		}
		if clean {
			t.Fatalf("scan %d was clean with an unsandboxed sandbox-exec (pid %d) waiting for its profile", i, pid)
		}
		mem = next
	}
}

// ----------------------------------------------------------- stage messages

func TestStageMessagesRefuseTheWrongKind(t *testing.T) {
	t.Parallel()
	enc := func(v any) *json.Decoder {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return json.NewDecoder(bytes.NewReader(b))
	}
	if r, err := readReply(enc(stageReply{Kind: kindReply, Group: 7})); err != nil || r.Group != 7 {
		t.Errorf("a reply: %+v, %v", r, err)
	}
	// The stage's last message where the first belongs: this is what a lifeline
	// that closes during Start can make the stage send first.
	if _, err := readReply(enc(stageDone{Kind: kindDone, Empty: true, Scans: 1})); err == nil {
		t.Error("a report was read as a reply")
	}
	if d, err := readDone(enc(stageDone{Kind: kindDone, Empty: true, Scans: 1})); err != nil || !d.Empty {
		t.Errorf("a report: %+v, %v", d, err)
	}
	if _, err := readDone(enc(stageReply{Kind: kindReply, Group: 7})); err == nil {
		t.Error("a reply was read as a report")
	}
	// A message that says nothing of its kind, as an older stage's would.
	if _, err := readDone(json.NewDecoder(strings.NewReader(`{"empty":true}`))); err == nil {
		t.Error("a message with no kind was read as a report")
	}
}

// ----------------------------------------------------------- the list's size

func TestListPidsAsksAgainWhenTheListMayBeCut(t *testing.T) {
	t.Parallel()
	// fake is the kernel, asked for the size, then the list, then the size
	// again, over and over. The list holds n pids, or as many as fit.
	fake := func(before, n, after int) listCall {
		calls := 0
		return func(buf []int32) (int, error) {
			calls++
			switch calls % 3 {
			case 1:
				return before * 4, nil
			case 0:
				return after * 4, nil
			}
			fit := min(n, len(buf))
			for j := range fit {
				buf[j] = int32(1000 + j)
			}
			return fit * 4, nil
		}
	}
	// Whole: shorter than both sizes.
	if pids, err := listPids(fake(100, 40, 100)); err != nil || len(pids) != 40 || pids[0] != 1000 {
		t.Errorf("whole: %d pids, %v", len(pids), err)
	}
	// As long as the size: the kernel stops there, so it may have stopped early.
	if _, err := listPids(fake(100, 100, 100)); err == nil {
		t.Error("a list as long as the size was taken as whole")
	}
	// nprocs fell between the first size and the list, so the kernel's cap was
	// the second size, and the list reached it.
	if _, err := listPids(fake(100, 60, 60)); err == nil {
		t.Error("a list as long as the second size, which is under the first, was taken as whole")
	}
	// Filling the buffer.
	if _, err := listPids(fake(100, 100000, 100000)); err == nil {
		t.Error("a list that filled the buffer was taken as whole")
	}
	// A call that fails ends it.
	if _, err := listPids(func([]int32) (int, error) { return 0, errors.New("boom") }); err == nil {
		t.Error("an error was lost")
	}
}

// ------------------------------------------------------ a cut-short profile

// sandbox-exec takes a profile cut between two rules as it is, with the rules
// after it missing. The profile is one form after its version, so that every
// prefix of it is a syntax error, and sandbox-exec exits without running the
// command, but for a cut right after the version, which is a profile that
// denies everything. The test shows the first by reading the profile's
// structure, for every prefix at once, and the second by running sandbox-exec
// on a cut of each kind the profile has: inside a symbol, a string, a regex and
// a comment, between two rules, and right after (begin and before the last
// parenthesis.
func TestProfileCutShortDoesNotRun(t *testing.T) {
	t.Parallel()
	m, err := newMarker()
	if err != nil {
		t.Fatal(err)
	}
	home := realTemp(t)
	prof, err := profile(profileInput{Home: home, Write: []string{home}, Self: "/usr/bin/true", Marker: m, Services: []Service{ServiceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	// The marker comes before every rule that allows anything but the basics.
	if i, j := strings.Index(prof, m.In), strings.Index(prof, "(allow file-read*"); i < 0 || j < 0 || i > j {
		t.Errorf("the marker (at %d) is not before the file rules (at %d)", i, j)
	}
	// Every profile, with every option, is two forms: the version, and one
	// (begin ...) that holds every rule. So a cut anywhere after the version and
	// before the end leaves a form open.
	for _, in := range []profileInput{
		{Home: home, Write: []string{home}, Self: "/usr/bin/true", Marker: m, Services: []Service{ServiceDirectory}},
		{Home: "/h", Network: NetworkHost, Services: allServices},
		{Home: "/h", BroadLoopback: true, Listen: []int{1, 2}, Loopback: []int{3}, Write: []string{"/w"}, Read: []string{"/r"}, Cover: []string{"/c"}, Sockets: []string{"/w/s"}, Marker: m},
	} {
		p, err := profile(in)
		if err != nil {
			t.Fatal(err)
		}
		ends, err := formEnds(p)
		if err != nil {
			t.Fatalf("%v, in:\n%s", err, p)
		}
		version := len("(version 1)")
		if !strings.HasPrefix(p, "(version 1)") || len(ends) != 2 || ends[0] != version || ends[1] != len(strings.TrimRight(p, " \n")) || !strings.HasPrefix(strings.TrimLeft(p[version:], " \n"), "(begin") {
			t.Errorf("the profile is not (version 1) and one (begin ...) form: its top-level forms end at %v, in:\n%s", ends, p)
		}
	}
	// The profile is read from a pipe by sandbox-exec, which a shell runs, so that
	// how sandbox-exec ended is reported even if it was killed by a signal. The
	// command it runs writes to a pipe of its own, which shows it started. A
	// failure then says which of three things happened: sandbox-exec refused the
	// profile, it died before it ran the command, or the command ran.
	if r := runCut(t, prof); r.rc != 0 || !r.ran {
		t.Fatalf("the whole profile does not run the command: %+v", r)
	}
	at := func(sub string, off int) int {
		i := strings.Index(prof, sub)
		if i < 0 {
			t.Fatalf("the profile has no %q", sub)
		}
		return i + off
	}
	begin := at("(begin", len("(begin"))
	for _, tc := range []struct {
		name string
		cut  int
		// 65 is a syntax error. 71 is a profile that denies everything, so the
		// command could not be started, and only the version alone is one.
		// Anything else, 0 included, means the command was started under a profile
		// that is not the one asked for, or that sandbox-exec did not end as it
		// should.
		want int
	}{
		{"after the version", len("(version 1)"), 71},
		{"after (begin", begin, 65},
		{"inside a symbol", at("(deny default)", len("(deny d")), 65},
		{"inside a comment", at("\n;", 4), 65},
		{"inside a string", at(`(global-name "`, len(`(global-name "`)+4), 65},
		{"inside a regex", at(`#"`, 4), 65},
		{"between two rules", at("\n(allow process-fork)", 1), 65},
		{"before the last parenthesis", len(strings.TrimRight(prof, " \n")) - 1, 65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if r := runCut(t, prof[:tc.cut]); r.ran || r.rc != tc.want {
				t.Errorf("a profile cut at byte %d of %d, after %q: want sandbox-exec to exit %d without running the command, got %s", tc.cut, len(prof), prof[max(0, tc.cut-40):tc.cut], tc.want, r)
			}
		})
	}
}

// formEnds reads p as the profile language reads it, and returns the byte
// offsets at which its top-level forms end. It knows the syntax the generated
// profile uses, which is symbols, parentheses, strings, #"..." regexes and ;
// comments, and refuses any other, so that a profile that starts to use more
// fails here until this reads it too.
func formEnds(p string) ([]int, error) {
	var ends []int
	depth := 0
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("a ) with nothing open, at byte %d", i)
			}
			if depth == 0 {
				ends = append(ends, i+1)
			}
		case c == ';':
			for i < len(p) && p[i] != '\n' {
				i++
			}
		case c == '"' || c == '#' && i+1 < len(p) && p[i+1] == '"':
			if c == '#' {
				i++
			}
			for i++; i < len(p) && p[i] != '"'; i++ {
				if p[i] == '\\' {
					i++
				}
			}
			if i >= len(p) {
				return nil, errors.New("a string that does not end")
			}
		case c == ' ' || c == '\n' || c == '\t' || c == '-' || c == '*' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
		default:
			return nil, fmt.Errorf("%q at byte %d is syntax formEnds does not read", c, i)
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("%d forms left open at the end", depth)
	}
	return ends, nil
}

// ------------------------------------------------------- the stage's report

// A stage whose scan cannot prove the sandbox empty says so, and the caller
// scans itself. The stage here is the test binary again, which TestMain gives a
// scan that is never clean and a short budget when its environment says so.
func TestTeardownStageThatCannotProveLeavesItToTheCaller(t *testing.T) {
	t.Parallel()
	c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: []string{"/usr/bin/true"}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv(shellPath, stageUnprovableEnv+"=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(); err != nil {
		t.Errorf("Wait: %v", err)
	}
	if c.run.stageScans < 2 {
		t.Errorf("the stage made %d scans, want its report of the scans of a budget it ran out of", c.run.stageScans)
	}
	if n := c.run.callerScans.Load(); n < 1 {
		t.Errorf("the caller made %d scans after a stage that could not prove the sandbox empty", n)
	}
}

// A stage that is killed sends nothing, and nothing holds the output open, so
// the stage's own watcher has no tick before Wait returns: Wait's scan alone
// ends what the stage left.
func TestWaitScansWhenTheStageWasKilledAndNothingHoldsTheOutput(t *testing.T) {
	t.Parallel()
	c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: []string{"/bin/sleep", "30"}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	endAtCleanup(t, c)
	// The sleep is running under the profile before the stage is killed.
	eventually(t, 5*time.Second, "the sleep did not start", func() bool {
		got, err := c.run.mark.processes()
		return err == nil && len(got) > 0
	})
	// The stage is this process's child, so it is ours to kill.
	if err := syscall.Kill(c.Pid(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = waitWithin(t, c, 9*time.Second)
	if errors.Is(err, ErrSurvivors) {
		t.Errorf("Wait: %v", err)
	}
	if n := c.run.callerScans.Load(); n < 1 {
		t.Errorf("the caller made %d scans for a stage that never reported", n)
	}
	if c.run.stageScans != 0 {
		t.Errorf("the killed stage reported %d scans", c.run.stageScans)
	}
	if got, err := c.run.mark.processes(); err != nil || len(got) != 0 {
		t.Errorf("processes of the sandbox after Wait (%v): %v, %v", time.Since(start), got, err)
	}
}

// The fields of a proc_bsdinfo that a scan reads.
func TestProcStatOfReadsTheFlagsAndTheName(t *testing.T) {
	t.Parallel()
	b := bsdInfo{Flags: flagInExit | 1, Status: 2, StartSec: 1700000000, StartUsec: 25}
	copy(b.Comm[:], "sandbox-exec")
	st := procStatOf(b)
	if !st.Exiting || st.Zombie || st.Forking || st.Start != 1700000000_000025 || st.Comm != "sandbox-exec" {
		t.Errorf("procStatOf = %+v", st)
	}
	if st := procStatOf(bsdInfo{Flags: 1, Status: stateZombie}); st.Exiting || !st.Zombie {
		t.Errorf("a zombie without the exit flag: %+v", st)
	}
	if st := procStatOf(bsdInfo{Status: stateForking}); !st.Forking {
		t.Errorf("a forking process: %+v", st)
	}
}

// ------------------------------------------- another sandbox's sandbox-exec

func registerSleepForever() {
	childModes["sleep-forever"] = func([]string) int { time.Sleep(time.Minute); return 0 }
}

// registerLeaver adds "leaver", a command that starts a member which leaves the
// command's group and session with setsid, and exits once the member has. The
// member is this binary again, as "leaver-member", which sleeps 30 seconds and
// ends by itself. With "keep" it holds the command's output open. With "close"
// it never has it, and the command writes "x" to its output before it exits. A
// fork and exec does here: what matters is where the member ends up, not how
// fast it gets there.
func registerLeaver() {
	childModes["leaver"] = func(args []string) int {
		if len(args) != 1 || (args[0] != "keep" && args[0] != "close") {
			fmt.Fprintln(os.Stderr, "leaver keep|close")
			return 2
		}
		r, w, err := os.Pipe()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		// The member outlives this process, so no context ends it.
		member := exec.CommandContext(context.Background(), self1(), "leaver-member") //nolint:gosec // G204: the test binary or a tool the test names, run as the test's own child.
		member.ExtraFiles = []*os.File{w}
		member.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if args[0] == "keep" {
			member.Stdout, member.Stderr = os.Stdout, os.Stderr
		}
		if err := member.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = w.Close()
		// The member writes once it runs, after its setsid.
		if _, err := r.Read(make([]byte, 1)); err != nil {
			fmt.Fprintln(os.Stderr, "the member never started:", err)
			return 1
		}
		if args[0] == "close" {
			_, _ = os.Stdout.WriteString("x")
		}
		return 0
	}
	childModes["leaver-member"] = func([]string) int {
		_, _ = os.NewFile(3, "ready").WriteString("x")
		time.Sleep(30 * time.Second)
		return 0
	}
}

// A process that runs under another sandbox's profile and is named sandbox-exec
// is not one that will apply this sandbox's profile, since a process under a
// profile cannot take another's name for this. It must not make the teardown of
// an unrelated sandbox wait for the whole budget, then report survivors.
func TestSandboxExecInAnotherSandboxDoesNotStallTeardown(t *testing.T) {
	t.Parallel()
	homeA := realTemp(t)
	body, err := os.ReadFile(self(t))
	if err != nil {
		t.Fatal(err)
	}
	named := homeA + "/" + sandboxExecName
	if err := os.WriteFile(named, body, 0o700); err != nil { //nolint:gosec // G306: the file is a program the test runs, which needs its owner to execute it.
		t.Fatal(err)
	}
	a, err := Command(t.Context(), Spec{Home: homeA, Command: []string{named, "sleep-forever"}})
	if err != nil {
		t.Fatal(err)
	}
	a.Env = testEnv()
	a.Stdout, a.Stderr = &syncBuffer{}, &syncBuffer{}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	endAtCleanup(t, a)
	// The real sandbox-exec has the name until it runs the command, which has it
	// from then on, and is under A's profile.
	eventually(t, 5*time.Second, "A's command did not start under A's profile", func() bool {
		in, _ := a.run.mark.member(a.run.group)
		return in
	})
	if st, err := statPid(a.run.group); err != nil || st.Comm != sandboxExecName {
		t.Fatalf("A's command: %+v, %v; want a process named %s", st, err, sandboxExecName)
	}
	b, err := Command(t.Context(), Spec{Home: realTemp(t), Command: []string{"/usr/bin/true"}})
	if err != nil {
		t.Fatal(err)
	}
	b.Env = testEnv()
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	if b.run.mark.look(a.run.group).In {
		t.Fatal("A's command is a member of B")
	}
	start := time.Now()
	err = b.Wait()
	if errors.Is(err, ErrSurvivors) || err != nil {
		t.Errorf("B's Wait: %v, with a process of A named %s", err, sandboxExecName)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("B's Wait took %v", d)
	}
	if n := callerSideScans(b); n != 0 {
		t.Errorf("B's caller made %d scans: the stage should have proved it empty", n)
	}
}

// ----------------------------------------- the marker with everything allowed

// The marker's rules come first in the profile, and a rule that allows more of
// mach-lookup further down would make the lookup of the name that the profile
// denies succeed, and every process of the sandbox read as not a member: every
// teardown would clear it and leave it running. The profile is built with every
// service and option on, as a rule added later would be, and a command started
// under it must still read as a member.
func TestMarkerSurvivesEveryServiceAndOption(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		spec func(t *testing.T) Spec
	}{
		{"no network", func(*testing.T) Spec {
			return Spec{Listen: 1, Loopback: 1}
		}},
		{"host network", func(*testing.T) Spec {
			return Spec{Network: NetworkHost}
		}},
		{"no network, files and covers", func(t *testing.T) Spec {
			dir := realTemp(t)
			return Spec{Write: []string{mkdirs(t, dir, "w")}, Read: []string{mkdirs(t, dir, "r")}, Cover: []string{mkdirs(t, dir, "c")}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := tc.spec(t)
			spec.Home = realTemp(t)
			spec.Command = []string{"/bin/sleep", "30"}
			spec.Services = allServices
			spec.BroadLoopback = true
			c, err := Command(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			c.Env = testEnv()
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			endAtCleanup(t, c)
			eventually(t, 5*time.Second, "the command did not start", func() bool {
				st, err := statPid(c.run.group)
				return err == nil && st.Comm == "sleep"
			})
			if l := c.run.mark.look(c.run.group); !l.In || !l.Known || l.Free {
				t.Errorf("look(the command) = %+v, want a member", l)
			}
			// And the other half of the marker: the name the profile denies is
			// denied to it.
			if out, ok := lookupAllowed(c.run.group, c.run.mark.Out); out || !ok {
				t.Errorf("the denied name is allowed to the command: %v, %v", out, ok)
			}
			c.stop()
			_ = c.Wait()
		})
	}
}

// ------------------------------------------- the stage's lifeline and settings

// The lifeline reaching EOF ends the sandbox, once. If the main path has
// already ended it, the command is reaped and its group number may be no one's
// or someone else's, so the watcher must not end the group again, and must not
// exit, which would take the command's status over with 137.
func TestLifelineClosedAfterTheStageFinished(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		finished bool
		group    int
		wantEnd  int  // how many times the sandbox is ended
		wantExit bool // whether the stage exits at once
	}{
		{"the main path finished", true, 7, 0, false},
		{"the main path has not finished", false, 7, 1, true},
		{"the command has not started", false, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// finish writes the report to this pipe and closes it.
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			s := &stageState{group: tc.group, finished: tc.finished, status: w}
			ended := 0
			exit := s.lifelineClosed(func(group int, _ marker) (int, endKind) {
				ended++
				if group != tc.group {
					t.Errorf("ended group %d, want %d", group, tc.group)
				}
				return 1, endEmpty
			})
			if ended != tc.wantEnd || exit != tc.wantExit {
				t.Errorf("ended %d times, exit = %v; want %d and %v", ended, exit, tc.wantEnd, tc.wantExit)
			}
			// The lock is held when the stage is to exit, so that nothing runs on and
			// changes its status, and free when it is not.
			if free := s.mu.TryLock(); free == tc.wantExit {
				t.Errorf("the lock is free = %v after the call, want %v", free, !tc.wantExit)
			}
		})
	}
}

// A stage given settings with no marker refuses them and starts nothing, since
// a teardown with no marker takes every pid for one outside the sandbox and
// would call the sandbox empty without looking. So does one given no command.
func TestStageRefusesSettingsWithoutAMarker(t *testing.T) {
	t.Parallel()
	both := marker{In: "in", Out: "out"}
	for _, tc := range []struct {
		name    string
		marker  marker
		command []string
		want    bool // whether the stage refuses
	}{
		{"no names", marker{}, []string{"/usr/bin/true"}, true},
		{"no name to look up", marker{Out: "out"}, []string{"/usr/bin/true"}, true},
		{"no name to refuse", marker{In: "in"}, []string{"/usr/bin/true"}, true},
		{"both names", both, []string{"/usr/bin/true"}, false},
		{"no command", both, nil, true},
		{"an empty command", both, []string{""}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := (stageSettings{Marker: tc.marker, Command: toByteArgs(tc.command)}).check(); (err != nil) != tc.want {
				t.Errorf("check = %v, want a refusal = %v", err, tc.want)
			}
		})
	}
	// The stage itself, run as the test binary does: it answers with the error
	// and does not start the command.
	lifeR, lifeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lifeW.Close() })
	setR, setW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	statR, statW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = statR.Close() })
	body, err := json.Marshal(stageSettings{Command: toByteArgs([]string{"/usr/bin/true"}), Profile: "(version 1)(allow default)"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setW.Write(body); err != nil {
		t.Fatal(err)
	}
	_ = setW.Close()
	cmd := exec.CommandContext(t.Context(), selfPath()) //nolint:gosec // G204: the stage is this test binary, which the package's init runs as one.
	cmd.Env = withRole(nil, roleStage)
	cmd.ExtraFiles = []*os.File{lifeR, setR, statW}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = lifeR.Close()
	_ = setR.Close()
	_ = statW.Close()
	reply, rerr := readReply(json.NewDecoder(statR))
	if err := cmd.Wait(); err == nil {
		t.Error("the stage exited 0 with settings that have no marker")
	}
	if rerr != nil || !strings.Contains(reply.Error, "marker") || reply.Group != 0 {
		t.Errorf("reply = %+v, %v; want an error that names the marker and no group", reply, rerr)
	}
}

// ------------------------------------------------------------- Wait's report

// Wait takes the stage's report only for what it says, and a report that says
// both that the sandbox is empty and that members are left is taken as the
// worse: the stage never sends one, so it is wrong, and wrong fails closed.
func TestJudgeReport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		done     stageDone
		reported bool
		want     reportVerdict
	}{
		{"no report", stageDone{}, false, reportNone},
		{"no report, though the message says empty", stageDone{Empty: true}, false, reportNone},
		{"neither", stageDone{Kind: kindDone}, true, reportNone},
		{"empty", stageDone{Empty: true}, true, reportEmpty},
		{"members", stageDone{Members: true}, true, reportGaveUp},
		{"both", stageDone{Empty: true, Members: true}, true, reportGaveUp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := judgeReport(tc.done, tc.reported); got != tc.want {
				t.Errorf("judgeReport = %v, want %v", got, tc.want)
			}
		})
	}
}

// A sandbox-exec that is missing or has no execute bit is an error that says
// which, and one that has no error behind it doesn't print a nil wrapped.
func TestCheckSandboxExec(t *testing.T) {
	t.Parallel()
	dir := realTemp(t)
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "exe")
	if err := os.WriteFile(exe, nil, 0o700); err != nil { //nolint:gosec // G306: the test needs an executable file.
		t.Fatal(err)
	}
	if err := checkSandboxExec(sandboxExec); err != nil {
		t.Errorf("the real %s: %v", sandboxExec, err)
	}
	if err := checkSandboxExec(exe); err != nil {
		t.Errorf("an executable file: %v", err)
	}
	if err := checkSandboxExec(filepath.Join(dir, "gone")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v, want one that wraps ErrNotExist", err)
	}
	err := checkSandboxExec(plain)
	if err == nil || !strings.Contains(err.Error(), "not executable") || strings.Contains(err.Error(), "%!") {
		t.Errorf("a file with no execute bit: %v, want an error that says it is not executable", err)
	}
}

// cutRun is how one run of sandbox-exec under runCut ended.
type cutRun struct {
	// rc is the status sandbox-exec ended with as the shell saw it, 128 plus the
	// signal if it was killed, or -1 if the shell reported nothing.
	rc int
	// ran is whether the command it was to run started.
	ran bool
	// shell is how the shell itself ended, which is an error only if the shell
	// was killed, and the crash reports that appeared during the run.
	shell   error
	reports string
}

func (r cutRun) String() string {
	return fmt.Sprintf("rc %d, command ran %v, shell %v%s", r.rc, r.ran, r.shell, r.reports)
}

// runCut runs sandbox-exec with profile p on its standard input, and a command
// that says it ran. A shell runs sandbox-exec and reports its status on
// descriptor 3, so a crash of sandbox-exec is told from a crash of whatever
// started it. The command reports on descriptor 4.
func runCut(t *testing.T, p string) cutRun {
	t.Helper()
	pipe := func() (r, w *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		return r, w
	}
	rcR, rcW := pipe()
	ranR, ranW := pipe()
	defer rcR.Close()
	defer ranR.Close()
	const script = `/usr/bin/sandbox-exec -f /dev/stdin -- /bin/sh -c 'echo ran >&4'; echo $? >&3`
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
	cmd.Stdin = strings.NewReader(p)
	cmd.ExtraFiles = []*os.File{rcW, ranW}
	start := time.Now()
	err := cmd.Run()
	_ = rcW.Close()
	_ = ranW.Close()
	r := cutRun{rc: -1, shell: err}
	if b, _ := io.ReadAll(rcR); len(b) > 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			r.rc = n
		}
	}
	b, _ := io.ReadAll(ranR)
	r.ran = strings.Contains(string(b), "ran")
	if r.rc > 128 || err != nil {
		r.reports = crashReports(start)
	}
	return r
}

// crashReports describes the crash reports macOS wrote since start, for a
// process that was killed by a signal, so that a failure says what crashed. It
// waits a little, since ReportCrash writes them after the process is gone.
func crashReports(start time.Time) string {
	dir := os.DirFS(filepath.Join(os.Getenv("HOME"), "Library", "Logs", "DiagnosticReports"))
	var out strings.Builder
	for range 20 {
		time.Sleep(250 * time.Millisecond)
		out.Reset()
		files, _ := fs.Glob(dir, "*.ips")
		for _, f := range files {
			if fi, err := fs.Stat(dir, f); err != nil || fi.ModTime().Before(start) {
				continue
			}
			b, err := fs.ReadFile(dir, f)
			if err != nil {
				continue
			}
			fmt.Fprintf(&out, "\ncrash report %s: %s", f, crashSummary(b))
		}
		if out.Len() > 0 {
			break
		}
	}
	if out.Len() == 0 {
		return "\nno crash report appeared"
	}
	return out.String()
}

// crashSummary pulls the process, the exception and the top of the faulting
// thread out of a crash report, which is a JSON header line and then a JSON body.
func crashSummary(b []byte) string {
	_, body, ok := bytes.Cut(b, []byte("\n"))
	if !ok {
		return "unreadable"
	}
	var r struct {
		ProcName  string          `json:"procName"`
		Exception json.RawMessage `json:"exception"`
		Faulting  int             `json:"faultingThread"`
		Threads   []struct {
			Frames []struct {
				Symbol     string `json:"symbol"`
				SymbolLoc  int    `json:"symbolLocation"`
				ImageIndex int    `json:"imageIndex"`
			} `json:"frames"`
		} `json:"threads"`
		UsedImages []struct {
			Name string `json:"name"`
		} `json:"usedImages"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "unreadable: " + err.Error()
	}
	var frames []string
	if r.Faulting >= 0 && r.Faulting < len(r.Threads) {
		for i, f := range r.Threads[r.Faulting].Frames {
			if i == 8 {
				break
			}
			img := ""
			if f.ImageIndex >= 0 && f.ImageIndex < len(r.UsedImages) {
				img = r.UsedImages[f.ImageIndex].Name + ":"
			}
			frames = append(frames, img+f.Symbol)
		}
	}
	return fmt.Sprintf("process %s, exception %s, top frames %v", r.ProcName, r.Exception, frames)
}

// -------------------------------------------- a stage that is gone and reported

// holdWriter is a command's output that blocks the first write until it is
// released, which keeps exec's Wait from returning, as a slow reader does, after
// the command and the stage are gone.
type holdWriter struct {
	got     chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *holdWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.got) })
	<-w.release
	return len(p), nil
}

// callerSideScans is how many scans the caller made after the stage, Wait's own
// and those of the watch of a stage that has gone.
func callerSideScans(c *Cmd) int64 {
	return c.run.callerScans.Load() + c.run.watchScans.Load()
}

// The stage reports before it exits, and Wait takes its word. While Wait is
// still reading the command's output, though, the stage is gone, and the watch
// that ends the sandbox of a stage that was killed sees that. It reads the
// report as Wait does, and a stage that proved the sandbox empty is left alone:
// a scan from the caller's side would only race Wait, which makes none, and
// failed TestTeardownOneScanInTheStageAndNoneInTheCaller on a loaded machine,
// when the stage's exit and the end of the output were far enough apart for a
// tick of the watch to land between them. A stage that gave up has left members,
// which the watch ends (TestWaitReturnsAfterAGiveUpWhileAMemberHoldsTheOutput),
// and Wait, which takes its word, makes no scan of its own.
func TestWatchStageDoesNotScanAfterTheStageReported(t *testing.T) {
	t.Parallel()
	// The member leaves the command's group, so the stage's signal to the group
	// misses it, and it closes its output, which would otherwise hold Wait.
	for _, tc := range []struct {
		name    string
		command []string
		env     []string
		survive bool // whether Wait returns ErrSurvivors
		timeout time.Duration
	}{
		{"empty", []string{"/bin/sh", "-c", "echo x"}, []string{shellPath}, false, 10 * time.Second},
		{"members", []string{self(t), "leaver", "close"}, []string{shellPath, stageNoKillEnv + "=1"}, true, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: tc.command})
			if err != nil {
				t.Fatal(err)
			}
			c.Env = testEnv(tc.env...)
			out := &holdWriter{got: make(chan struct{}), release: make(chan struct{})}
			c.Stdout = out
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			endAtCleanup(t, c)
			released := false
			release := func() {
				if !released {
					released = true
					close(out.release)
				}
			}
			t.Cleanup(release)
			waited := make(chan error, 1)
			go func() { waited <- c.Wait() }()
			// The command's output is in the copy that holds Wait.
			select {
			case <-out.got:
			case <-time.After(tc.timeout):
				t.Fatal("the command's output never reached the writer")
			}
			// The stage has exited and been reaped by exec: its pid is gone.
			eventually(t, tc.timeout, "the stage to exit", func() bool {
				return syscall.Kill(c.Pid(), 0) == syscall.ESRCH
			})
			// The watch's first tick after the stage went, at most 50 ms later, is
			// the one that would scan.
			eventually(t, tc.timeout, "the watch to act on the stage's exit", func() bool {
				return c.run.watchActed.Load() >= 1
			})
			if n := c.run.callerScans.Load(); n != 0 {
				t.Errorf("Wait made %d scans of its own for a stage that had reported", n)
			}
			if n := c.run.watchScans.Load(); n != 0 && !tc.survive {
				t.Errorf("the watch made %d scans for a stage that had proved the sandbox empty", n)
			}
			release()
			err = <-waited
			if got := errors.Is(err, ErrSurvivors); got != tc.survive || (err != nil) != tc.survive {
				t.Errorf("Wait: %v, want ErrSurvivors = %v", err, tc.survive)
			}
			if n := c.run.callerScans.Load(); n != 0 {
				t.Errorf("Wait made %d scans of its own in all", n)
			}
			if n := c.run.watchScans.Load(); n != 0 && !tc.survive {
				t.Errorf("the watch made %d scans in all for a stage that had proved the sandbox empty", n)
			}
			if c.run.stageScans < 1 {
				t.Errorf("the stage made %d scans, want at least 1", c.run.stageScans)
			}
		})
	}
}

// A stage that gave up on members has left them running, and one may hold the
// command's output open, as a process that the caller handed a buffer to would
// find itself doing: exec's Wait then waits for the copy of the output to end,
// which the member keeps from happening. Wait takes the stage's word and makes
// no scan of its own, so the watch of a stage that has gone must keep ending
// the sandbox's processes after a give-up, or Wait never returns. The member
// here is bounded: it sleeps 30 s and ends by itself, and the test ends it too.
func TestWaitReturnsAfterAGiveUpWhileAMemberHoldsTheOutput(t *testing.T) {
	t.Parallel()
	// The member leaves the command's group, so the stage's signal to the group
	// misses it, and it keeps the command's output open.
	c, err := Command(t.Context(), Spec{Home: realTemp(t), Command: []string{self(t), "leaver", "keep"}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv(shellPath, stageNoKillEnv+"=1")
	c.Stdout = &syncBuffer{}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	endAtCleanup(t, c)
	start := time.Now()
	err = waitWithin(t, c, 15*time.Second)
	if !errors.Is(err, ErrSurvivors) {
		t.Errorf("Wait: %v, want ErrSurvivors", err)
	}
	if d := time.Since(start); d > stageNoKillGiveUp+8*time.Second {
		t.Errorf("Wait took %v, with the member due to end by itself at 30 s", d)
	}
	if n := c.run.callerScans.Load(); n != 0 {
		t.Errorf("Wait made %d scans of its own after the stage said it gave up", n)
	}
	if n := c.run.watchScans.Load(); n < 1 {
		t.Errorf("the watch made %d scans, want it to end the member", n)
	}
	if got, err := c.run.mark.processes(); err != nil || len(got) != 0 {
		t.Errorf("processes of the sandbox after Wait: %v, %v", got, err)
	}
}

// ------------------------------------------ a stage killed after its fork

// The stage starts sandbox-exec and then replies, and the caller learns the
// command's pid from the reply. A stage killed in between leaves the child of
// its fork, which may not have run sandbox-exec yet and which the caller, with
// no pid, cannot tell from any other process of the account by its name. So
// sandbox-exec is given the profile only after the reply, and one that is not
// reads an empty profile and refuses it. A window of a few microseconds can't
// be hit on purpose, so the stage says its sandbox-exec's pid and ends itself
// stageKillBeforeReplyDelay after the fork, when a command that had its
// profile has run. The test waits for that sandbox-exec to end, and checks that
// the command did not run (Row: "Teardown ... on stage death").
func TestStageKilledAfterItsForkLeavesNoCommandRunning(t *testing.T) {
	t.Parallel()
	home := realTemp(t)
	ran := filepath.Join(home, "ran")
	c, err := Command(t.Context(), Spec{Home: home, Command: []string{"/usr/bin/touch", ran}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv(shellPath, stageKillBeforeReplyEnv+"=1")
	stderr := &syncBuffer{}
	c.Stderr = stderr
	if err := c.Start(); err == nil {
		endAtCleanup(t, c)
		t.Fatal("Start succeeded though the stage was killed before it replied")
	}
	// The orphan refuses its empty profile and exits, or, given one, runs the
	// command as itself, which exits too.
	var pid int
	if _, err := fmt.Sscanf(stderr.String(), sandboxExecName+" %d", &pid); err != nil || pid <= 0 {
		t.Fatalf("the stage did not say its sandbox-exec's pid: %q: %v", stderr.String(), err)
	}
	eventually(t, 5*time.Second, "the stage's sandbox-exec did not end", func() bool {
		_, err := statPid(pid)
		return err != nil
	})
	if _, err := os.Stat(ran); err == nil {
		t.Error("the command ran, though the stage that started it was killed before it replied")
	}
}

// Row: "Descriptors handed in". A stage that can't list its descriptors can't
// mark them close-on-exec, and the command would inherit the stage's own, the
// status pipe among them. So the stage starts nothing, and Start fails.
func TestStageThatCannotListDescriptorsStartsNothing(t *testing.T) {
	t.Parallel()
	home := realTemp(t)
	ran := filepath.Join(home, "ran")
	c, err := Command(t.Context(), Spec{Home: home, Command: []string{"/usr/bin/touch", ran}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv(shellPath, stageFdDirEnv+"="+filepath.Join(home, "missing"))
	err = c.Start()
	if err == nil {
		_ = c.Wait()
		t.Fatal("Start succeeded though the stage could not list its descriptors")
	}
	if !strings.Contains(err.Error(), "close-on-exec") {
		t.Errorf("Start = %v, want the stage's error", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the command ran, though the stage could not mark its descriptors close-on-exec")
	}
}
