package tlsrouter

import (
	"context"
	"net"
	"testing"
	"time"
)

// Address class sets the budget, not Config.Networks - that list says what the router
// may route to, not what is nearby.
func TestBackendDialTimeout(t *testing.T) {
	cases := []struct {
		addr string
		want time.Duration
		why  string
	}{
		{"127.0.0.1:44322", localBackendDialTimeout, "loopback"},
		{"10.11.4.135:22", localBackendDialTimeout, "RFC 1918"},
		{"172.16.0.1:443", localBackendDialTimeout, "RFC 1918"},
		{"169.254.1.1:22", localBackendDialTimeout, "link-local"},
		{"203.0.113.7:22", remoteBackendDialTimeout, "global unicast"},
		{"ssh.example.com:22", remoteBackendDialTimeout, "a name"},
		{"", remoteBackendDialTimeout, "nothing"},
	}
	for _, c := range cases {
		got := backendDialTimeout(c.addr)
		if got != c.want {
			t.Errorf("backendDialTimeout(%q) = %s, want %s (%s)", c.addr, got, c.want, c.why)
		}
	}
}

// A dead local backend is refused within its dial timeout.
func TestGetBackendConnRefusesDeadLocalBackendFast(t *testing.T) {
	start := time.Now()
	conn, err := getBackendConn(context.Background(), "10.255.255.255:22") // unrouted
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial to an unrouted private address succeeded")
	}
	// The dial timeout, plus slack for resolution and the test harness.
	limit := localBackendDialTimeout + 50*time.Millisecond
	if elapsed := time.Since(start); elapsed > limit {
		t.Errorf("dead local backend dial took %s, want under %s", elapsed, limit)
	}
}

// The tight budget must not refuse a live backend.
func TestGetBackendConnReachesLiveBackend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	answered := make(chan string, 1)
	go func() {
		be, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 32)
		n, _ := be.Read(buf)
		_ = be.Close()
		answered <- string(buf[:n])
	}()

	conn, err := getBackendConn(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("dial to a listening backend: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("SSH-2.0-Test\r\n")); err != nil {
		t.Fatalf("write to the backend: %v", err)
	}

	select {
	case got := <-answered:
		if got != "SSH-2.0-Test\r\n" {
			t.Errorf("backend read %q, want the version string", got)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("the live backend never saw the connection")
	}
}
