package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/therootcompany/golib/net/iplist"
	"github.com/therootcompany/golib/net/ippolicy"
)

type logBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b = append(b.b, p...)
	return len(p), nil
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.b)
}

func (b *logBuffer) count(substr string) int {
	return strings.Count(b.String(), substr)
}

// newTestPolicy builds a Policy whose blacklist remote is unreachable, so
// every refresh fails. The policy needs a whitelist source to refresh at all
// (Policy.update returns early without one).
func newTestPolicy(t *testing.T) *ippolicy.Policy {
	t.Helper()
	dir := t.TempDir()
	white := filepath.Join(dir, "allowed.tsv")
	if err := os.WriteFile(white, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(context.Background(), iplist.IPListConfig{Source: white, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	bdir := filepath.Join(dir, "bl")
	if err := os.MkdirAll(filepath.Join(bdir, "tables", "inbound"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"networks.txt", "single_ips.txt"} {
		p := filepath.Join(bdir, "tables", "inbound", f)
		if err := os.WriteFile(p, []byte("192.0.2.0/24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Age the tables so the blacklist is due and refreshes are attempted.
		if err := os.Chtimes(p, time.Unix(0, 0), time.Unix(0, 0)); err != nil {
			t.Fatal(err)
		}
	}
	blacklist, err := ippolicy.NewIPPrefixSet(context.Background(),
		"http://127.0.0.1:1/nope.git", bdir,
		[]string{"tables/inbound/networks.txt", "tables/inbound/single_ips.txt"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	policy := ippolicy.New(context.Background(), ippolicy.Config{Whitelist: whitelist, Blacklist: blacklist})
	if _, err := policy.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return policy
}

// TestWatchPolicyRefreshLogsFailure checks the watcher logs a refresh
// failure when the remote is unreachable, and does not spin.
func TestWatchPolicyRefreshLogsFailure(t *testing.T) {
	policy := newTestPolicy(t)

	var buf logBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchPolicyRefresh(ctx, policy, 100*time.Millisecond)
		close(done)
	}()

	deadline := time.After(10 * time.Second)
	for buf.count("refresh failed") == 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("no refresh-failure log within 10s")
		case <-time.After(50 * time.Millisecond):
		}
	}
	cancel()
	<-done

	if n := buf.count("refresh failed"); n > 2 {
		t.Fatalf("watcher spam: %d failure logs", n)
	}
	t.Logf("failure logs=%d", buf.count("refresh failed"))
}
