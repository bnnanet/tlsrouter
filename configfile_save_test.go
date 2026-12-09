package tlsrouter

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfigSaveAtomicNoTailCorruption reproduces the bug where an in-place
// rewrite (O_WRONLY without O_TRUNC) left the tail of a longer previous file
// when the new serialization was shorter, mixing two versions into one
// unreadable CSV. Save must now produce exactly the new content.
func TestConfigSaveAtomicNoTailCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backends.csv")

	// A long previous file: a service row with a long backend address so the
	// serialization is longer than what we will save next.
	long := strings.Repeat("x", 200)
	longCSV := "app_slug,domain,alpn,backend_address,backend_port\n" +
		"app,example.com,h2," + long + ",443\n"
	if err := os.WriteFile(path, []byte(longCSV), 0o640); err != nil {
		t.Fatal(err)
	}

	// Save a config that serializes to something much shorter.
	c := &Config{
		FilePath: path,
		Apps: []ConfigApp{{
			Slug: "app",
			Services: []ConfigService{{
				Slug:     "example-com-h2",
				Domains:  []string{"example.com"},
				ALPNs:    []string{"h2"},
				Backends: []Backend{{Slug: "b", Address: "127.0.0.1", Port: 443}},
			}},
		}},
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if strings.Contains(s, strings.Repeat("x", 50)) {
		t.Fatal("tail of the previous longer file survived: not truncated")
	}
	// The result must parse back to exactly what we saved.
	f, oerr := os.Open(path)
	if oerr != nil {
		t.Fatal(oerr)
	}
	back, rerr := ReadCSVToConfig(csv.NewReader(f))
	f.Close()
	if rerr != nil {
		t.Fatalf("saved config does not re-parse: %v\ncontent: %q", rerr, s)
	}
	if len(back.Apps) != 1 || len(back.Apps[0].Services) != 1 {
		t.Fatalf("round-trip mismatch: %+v", back.Apps)
	}
	// No temp files left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp.csv") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}
