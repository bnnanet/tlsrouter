package tlsrouter

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/bnnanet/tlsrouter/dnsresolver"
	"github.com/miekg/dns"
)

// startShorthandDNSServer starts a local UDP DNS server that answers only the
// _http._tcp SRV query for site.example.com, pointing at the tls- IP pattern.
// Everything else is NXDOMAIN, so resolution must fall back through the
// versioned-ALPN miss (http/1.1 -> _http_1-1._tcp: no records) to the
// shorthand service (_http._tcp).
func startShorthandDNSServer(t *testing.T) string {
	t.Helper()

	handler := func(dw dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		q := req.Question[0]
		if q.Qtype == dns.TypeSRV && q.Name == "_http._tcp.site.example.com." {
			resp.Answer = []dns.RR{
				&dns.SRV{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 300},
					Priority: 10,
					Weight:   0,
					Port:     3080,
					Target:   "tls-10-0-0-1.site.example.com.",
				},
			}
		} else {
			resp.SetRcode(req, dns.RcodeNameError)
		}
		_ = dw.WriteMsg(resp)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(handler)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// TestFindSrvForALPNShorthandPreservesOriginal is the regression test for the
// http-ALPN-shorthand fix: when the versioned ALPN (http/1.1) misses the SRV
// lookup and the shorthand (http) hits, the returned route must keep the
// client's real ALPN. Before the fix the route came back with ALPN "http",
// which is not a wire ALPN and made the TLS handshake advertise
// NextProtos: ["http"] — clients offering [h2, http/1.1] were rejected with
// "tls: client requested unsupported application protocols".
func TestFindSrvForALPNShorthandPreservesOriginal(t *testing.T) {
	addr := startShorthandDNSServer(t)
	r := &dnsresolver.Resolver{
		Servers: []string{addr},
		Timeout: 500 * time.Millisecond,
	}

	_, network, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	conf := Config{
		IPDomains: []string{"site.example.com"},
		Networks:  []net.IPNet{*network},
	}

	route, err := findSrvForALPN(context.Background(), r, &conf, "site.example.com", "http/1.1")
	if err != nil {
		t.Fatalf("findSrvForALPN = %v, want route", err)
	}
	if route.ALPN != "http/1.1" {
		t.Fatalf("route.ALPN = %q, want %q (shorthand must not overwrite the client ALPN)", route.ALPN, "http/1.1")
	}
	if route.Port != 3080 {
		t.Fatalf("route.Port = %d, want 3080", route.Port)
	}
	if got := route.IP.String(); got != "10.0.0.1" {
		t.Fatalf("route.IP = %q, want 10.0.0.1", got)
	}
	if !route.Terminate {
		t.Fatal("route.Terminate = false, want true (tls- prefix)")
	}
}
