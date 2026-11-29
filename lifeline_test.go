//go:build linux || darwin

package sandbox

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// collectGarbage runs a garbage collection and waits until every finalizer it
// queued has run. runtime.GC returns once the sweep, which queues them, is
// done. The runtime runs finalizers on one goroutine, which takes the whole
// queue at once, runs it newest first, and runs all of it before it takes the
// next (runFinalizers in runtime/mfinal.go). The goroutine can take a batch
// while a sweep is still queueing, since runtime.GC yields between spans
// (runtime/mgc.go). So a sentinel queued after the first collection runs in
// the batch that holds the finalizers it queued, or in a later one, and a
// second sentinel, queued once the first has run, runs only after that batch
// has run to the end.
func collectGarbage() {
	runtime.GC()
	for range 2 {
		done := make(chan struct{})
		queueSentinel(done)
		runtime.GC()
		<-done
	}
}

// sentinel is an object whose finalizer closes done. It holds a pointer, so
// it isn't put in a block of tiny objects, which may never be finalized
// (runtime.SetFinalizer).
type sentinel struct{ done chan struct{} }

// queueSentinel makes a sentinel that nothing refers to once it returns.
func queueSentinel(done chan struct{}) {
	runtime.SetFinalizer(&sentinel{done}, func(s *sentinel) { close(s.done) })
}

// startDropped starts /bin/cat in a sandbox with stdin and stdout as its
// streams, and returns the process Start started, bubblewrap or the stage, and
// the channel that closes with the lifeline. It returns neither the Cmd nor
// the lifeline, which nothing here then refers to, so that a collection could
// close what the library leaves unreachable. The context is never done, since
// os/exec watches a context that can be, and on macOS the watch refers to the
// Cmd through its Cancel.
func startDropped(t *testing.T, stdin, stdout *os.File) (*os.Process, <-chan struct{}) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir()) // Home may not contain a link.
	if err != nil {
		t.Fatal(err)
	}
	c, err := Command(context.Background(), Spec{Home: home, Command: []string{"/bin/cat"}})
	if err != nil {
		t.Fatal(err)
	}
	c.Env = testEnv()
	c.Stdin, c.Stdout = stdin, stdout
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	return c.run.cmd.Process, c.run.lifeline.closed
}

// Row: "Teardown": the sandbox ends when its command exits, when the caller
// closes the lifeline, or when the caller dies, and not when the caller drops
// the Cmd. A Cmd dropped after Start, without Wait, leaves its sandbox
// running, as os/exec leaves a dropped Cmd's process, whatever the garbage
// collector does. The lifeline was an *os.File, whose finalizer closed it, so
// the sandbox ended at the next collection, which on CI came before the
// command had written its first line (TestEscapeParentKilled). Once the
// sandbox has ended, the lifeline is closed, though nobody waits for the Cmd
// and the lifeline has no finalizer: the watch of the top process's exit
// closes it.
func TestAPIDroppedCmdKeepsRunning(t *testing.T) {
	t.Parallel()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	proc, lifelineClosed := startDropped(t, inR, outW)
	// The sandbox holds the only other ends now, so the output closes when
	// the sandbox ends.
	_ = inR.Close()
	_ = outW.Close()
	collectGarbage()
	const line = "still here\n"
	if _, err := inW.WriteString(line); err != nil {
		t.Fatalf("after a collection, write to the dropped Cmd's command: %v: its sandbox ended", err)
	}
	got, err := bufio.NewReader(outR).ReadString('\n')
	if got != line || err != nil {
		t.Errorf("after a collection, the dropped Cmd's command echoed %q, %v, want %q: its sandbox ended", got, err, line)
	}
	// cat exits once its input closes, and the sandbox with its status.
	_ = inW.Close()
	st, err := proc.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Success() {
		t.Errorf("the dropped Cmd's sandbox ended with %v, want its command's exit status 0", st)
	}
	// The watch closes it at the top process's exit, and this bound is
	// reached only when nothing does.
	select {
	case <-lifelineClosed:
	case <-time.After(10 * time.Second):
		t.Errorf("the dropped Cmd's lifeline is still open %v after its sandbox ended", 10*time.Second)
	}
}
