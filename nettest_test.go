package sandbox

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// The tests start listeners from helpers and from the processes they run
// inside a sandbox, none of which has a context of its own to give.

// listenLocal listens on a free TCP port of the loopback, with a context that
// is never canceled.
func listenLocal() (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

// heldLocalAddr returns a loopback TCP address that nothing listens on, which
// refuses a connection at once, and which no listener a test starts can be
// given until the test ends. A port freed by closing a listener can be handed
// at once to another test's listener, which then answers. Here the port is the
// local end of a connection to a listener of the helper's own, which it holds
// open. A listener that asks for port 0, as every listener of the tests and the
// library does, is never given a port in use (in_pcbbind in XNU's
// bsd/netinet/in_pcb.c: an implicit bind "always use[s] an unused port"), and no
// test names a port in the ephemeral range. One that named it, with
// SO_REUSEADDR as Go's listeners have, could take it. A socket that is only
// bound would keep even that one off, but XNU drops a SYN to it with no reset
// (tcp_input in bsd/netinet/tcp_input.c, for a socket in TCPS_CLOSED), so a
// connection to it waited out its whole timeout, 2 s in Check. The helper
// checks that a connection is refused.
func heldLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if s := <-accepted; s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	addr := c.LocalAddr().String()
	// A refusal comes as connect starts. The timeout bounds only a dial that
	// gets no answer, as one to a socket that is only bound does on macOS.
	check := net.Dialer{Timeout: time.Second}
	if r, err := check.DialContext(t.Context(), "tcp", addr); !errors.Is(err, syscall.ECONNREFUSED) {
		if err == nil {
			_ = r.Close()
		}
		t.Fatalf("a connection to the held address %s: %v, want it refused", addr, err)
	}
	return addr
}
