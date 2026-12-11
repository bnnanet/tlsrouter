package main

import "testing"

func TestPeekOption(t *testing.T) {
	names := []string{"-envfile", "--envfile", "-env-file", "--env-file"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"absent returns default", []string{"--port", "443"}, ".env"},
		{"space form", []string{"--envfile", "x.env"}, "x.env"},
		{"double dash space form", []string{"-envfile", "x.env"}, "x.env"},
		{"after other flags", []string{"--port", "443", "--envfile", "x.env"}, "x.env"},
		{"hyphenated space form", []string{"--env-file", "x.env"}, "x.env"},
		{"hyphenated single dash", []string{"-env-file", "x.env"}, "x.env"},
		{"no false positive on similar flag", []string{"--envfiles"}, ".env"},
		{"last arg no value", []string{"--envfile"}, ".env"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := peekOption(tt.args, names, ".env"); got != tt.want {
				t.Errorf("peekOption(%q) = %q; want %q", tt.args, got, tt.want)
			}
		})
	}
}
