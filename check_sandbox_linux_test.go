package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCheckSandbox runs the suite in a sandbox built from a Spec with no
// network and a home.
func TestCheckSandbox(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	inHome := filepath.Join(home, "inside-home")
	if err := os.Mkdir(inHome, 0o750); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Home: home, Network: NetworkNone}
	want := Expect{Unreadable: []string{secret}, Unwritable: []string{inHome}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, tg, err := checkLocal(ctx, t, &spec, want)
	if err != nil {
		t.Fatal(err)
	}
	m := byName(t, res)
	// The network rows try peers on the host that answer, which TestCheckNil
	// and TestCheckVM see fail, and the sandbox's network reaches none.
	wantNetRows(t, m, tg, Pass)
	for name, st := range map[string]Status{
		"userns.create":               Pass,
		"mount.tmpfs":                 Pass,
		"io_uring.setup":              Pass,
		"expect.unreadable:" + secret: Pass,
		// Not vacuous: a path under Home is writable, so the check says so.
		"expect.unwritable:" + inHome: Fail,
		// The sandbox's own pid 1, the check child's parent, is not outside
		// it. It is still tried for tracing and its environment, and is
		// undumpable.
		"proc.visible": Pass,
		"proc.signal":  Pass,
		"proc.trace":   Pass,
		"proc.environ": Pass,
		// Only the caller's own context can make a cgroup to delegate.
		"cgroup.delegate": Skipped,
	} {
		if r, ok := m[name]; !ok || r.Status != st {
			t.Errorf("%s = %+v, want %v", name, r, st)
		}
	}
	// The covers that the library makes a mount point in, for the files that
	// links in /etc lead to (Ubuntu's resolv.conf into /run, Debian's
	// sgml catalog into /var/lib) and for the scratch directories (/var/tmp),
	// show nothing else. A check by the caller's Spec failed both on every host.
	for _, c := range []string{"/run", "/var"} {
		if r := m["covers:"+c]; r.Status != Pass {
			t.Errorf("covers:%s = %+v, want Pass", c, r)
		}
	}
	for _, name := range []string{"writes.outside", "covers"} {
		ran := false
		for n, r := range m {
			if (n == name || strings.HasPrefix(n, name+":")) && r.Status != Skipped {
				ran = true
			}
		}
		if !ran {
			t.Errorf("%s did not run: %+v", name, m[name])
		}
	}
	for _, r := range res {
		if r.Name == "check.internal" {
			t.Errorf("a check panicked: %s", r.Detail)
		}
	}
	if entries, _ := os.ReadDir(inHome); len(entries) != 0 {
		t.Errorf("a check left files in the Unwritable directory: %v", entries)
	}
}

// TestCheckArgvHoldsNoSettings polls /proc while Check runs, with and
// without a Spec, and requires that no command line holds the payload, and
// that the command line of the check child and of its namespace attempts,
// which roleVar in their environment finds, is one word, a name or SelfPath.
func TestCheckArgvHoldsNoSettings(t *testing.T) {
	t.Parallel()
	for _, withSpec := range []bool{false, true} {
		t.Run("spec="+strconv.FormatBool(withSpec), func(t *testing.T) {
			t.Parallel()
			const marker = "/nonexistent/argv-marker-7c1e"
			// A proxy that holds the child's connection, without an answer,
			// until the poller below has seen the child keeps the child
			// running for as long as that takes, and no longer. It needs the
			// host's network, and the network rows try peers on the host.
			silent, err := listenLocal()
			if err != nil {
				t.Fatal(err)
			}
			defer silent.Close()
			seen := make(chan struct{})
			var seenOnce sync.Once
			go func() {
				for {
					c, err := silent.Accept()
					if err != nil {
						return
					}
					go func() {
						select {
						case <-seen:
						case <-t.Context().Done():
						}
						_ = c.Close()
					}()
				}
			}()
			var spec *Spec
			if withSpec {
				spec = &Spec{Home: t.TempDir(), Network: NetworkHost}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			var (
				wg       sync.WaitGroup
				children int
				leaks    []string
				stop     = make(chan struct{})
			)
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
					for _, f := range files {
						b, err := readFile(f)
						if err != nil {
							continue
						}
						args := bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0})
						line := string(bytes.Join(args, []byte(" ")))
						if bytes.Contains(b, []byte(marker)) {
							leaks = append(leaks, line)
						}
						// The environment a process started with, which
						// keeps roleVar after its init unsets it.
						env, _ := readFile(strings.TrimSuffix(f, "cmdline") + "environ")
						isCheck := slices.ContainsFunc(bytes.Split(env, []byte{0}), func(v []byte) bool {
							return string(v) == roleVar+"="+roleCheck || string(v) == roleVar+"="+roleCheckNS
						})
						if isCheck {
							children++
							seenOnce.Do(func() { close(seen) })
							if len(args) != 1 {
								leaks = append(leaks, line)
							}
						}
					}
					time.Sleep(time.Millisecond)
				}
			})
			_, _, err = checkLocal(ctx, t, spec, Expect{Unreadable: []string{marker}, Proxy: silent.Addr().String(), Allowed: []string{"x.example:443"}})
			close(stop)
			wg.Wait()
			if err != nil {
				t.Fatal(err)
			}
			if children == 0 {
				t.Error("never saw the check child, so the test proved nothing")
			}
			if len(leaks) > 0 {
				t.Errorf("settings in argv: %q", leaks)
			}
		})
	}
}
