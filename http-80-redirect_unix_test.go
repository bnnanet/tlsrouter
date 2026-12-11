//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd

package tlsrouter

import (
	"net"
	"testing"
	"time"
)

func TestPlainHTTPListenerSharesPort(t *testing.T) {
	// Grab a free port, then release it for the listeners under test.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	firstErr := make(chan error, 1)
	go func() { firstErr <- ListenAndRedirectPlainHTTP(addr) }()
	time.Sleep(100 * time.Millisecond)

	// Bind failed → the listener returns immediately; success → it blocks.
	secondErr := make(chan error, 1)
	go func() { secondErr <- ListenAndRedirectPlainHTTP(addr) }()
	select {
	case err := <-secondErr:
		t.Fatalf("second listener on shared port failed: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	select {
	case err := <-firstErr:
		t.Fatalf("first listener died: %v", err)
	default:
	}
}
