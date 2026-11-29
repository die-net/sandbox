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

// listen is net.Listen with a context that is never canceled.
func listen(network, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), network, addr)
}

// listenPacket is net.ListenPacket with a context that is never canceled.
func listenPacket(network, addr string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(context.Background(), network, addr)
}

// listenLocal listens on a free TCP port of the loopback, with a context that
// is never canceled.
func listenLocal() (net.Listener, error) {
	return listen("tcp", "127.0.0.1:0")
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

// lanIP returns an IPv4 address of this host that is neither loopback nor
// link-local, or "" if it has none.
func lanIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() && !ip.IP.IsLinkLocalUnicast() {
			return ip.IP.String()
		}
	}
	return ""
}

// lanAddr returns lanIP, and fails the test if the host has no such address.
// The tests use it as an address of the host's own that is not loopback, and
// as a target outside the sandbox that needs no internet. A host without one
// can't run them, and the test says so rather than pass without them.
func lanAddr(t testing.TB) string {
	t.Helper()
	ip := lanIP()
	if ip == "" {
		t.Fatal("this host has no IPv4 address but loopback and link-local ones, and the test needs one as a target outside the sandbox")
	}
	return ip
}

// udpResponder starts a UDP server on the host's LAN address that answers each
// datagram with 12 bytes, the size of a DNS header, and returns its address. A
// sandbox that gets an answer reached it.
func udpResponder(t testing.TB) string {
	t.Helper()
	c, err := listenPacket("udp4", net.JoinHostPort(lanAddr(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		var buf [512]byte
		for {
			_, from, err := c.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = c.WriteTo(make([]byte, 12), from)
		}
	}()
	return c.LocalAddr().String()
}

// listenAny starts a TCP listener on all addresses of the host, which a
// connection to 127.0.0.1, ::1 and the LAN address each reach, that accepts
// and closes. It returns the port.
func listenAny(t testing.TB) int {
	t.Helper()
	l, err := listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}
