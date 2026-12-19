package dnsresolver

import (
	"context"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestExchangeNoServers(t *testing.T) {
	r := &Resolver{}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("example.test"), dns.TypeA)
	if _, _, err := r.Exchange(context.Background(), m); !errors.Is(err, ErrNoServers) {
		t.Fatalf("Exchange: got err %v, want ErrNoServers", err)
	}
}

func TestLookupIPNoServers(t *testing.T) {
	r := &Resolver{}
	if _, _, err := r.LookupIP(context.Background(), "example.test"); !errors.Is(err, ErrNoServers) {
		t.Fatalf("LookupIP: got err %v, want ErrNoServers", err)
	}
}
