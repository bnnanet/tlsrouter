package tlsrouter

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
)

// fakeStorage is an in-memory certmagic.Storage for testing onCertFailed.
type fakeStorage struct {
	keys map[string][]byte
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{keys: map[string][]byte{}}
}

func (s *fakeStorage) Store(_ context.Context, key string, value []byte) error {
	s.keys[key] = value
	return nil
}

func (s *fakeStorage) Load(_ context.Context, key string) ([]byte, error) {
	v, ok := s.keys[key]
	if !ok {
		return nil, fmt.Errorf("not found: %s", key)
	}
	return v, nil
}

func (s *fakeStorage) Delete(_ context.Context, key string) error {
	delete(s.keys, key)
	return nil
}

func (s *fakeStorage) Exists(_ context.Context, key string) bool {
	_, ok := s.keys[key]
	return ok
}

func (s *fakeStorage) List(_ context.Context, _ string, _ bool) ([]string, error) {
	return nil, nil
}

func (s *fakeStorage) Stat(_ context.Context, _ string) (certmagic.KeyInfo, error) {
	return certmagic.KeyInfo{}, fmt.Errorf("not found")
}

func (s *fakeStorage) Lock(_ context.Context, _ string) error   { return nil }
func (s *fakeStorage) Unlock(_ context.Context, _ string) error { return nil }

const testIssuerKey = "acme-v02.api.letsencrypt.org-directory"

// seedStoredCert populates storage with the three keys certmagic keeps for a
// certificate, and returns the identifier they were stored under.
func seedStoredCert(s *fakeStorage, identifier string) []string {
	keys := []string{
		certmagic.StorageKeys.SiteCert(testIssuerKey, identifier),
		certmagic.StorageKeys.SitePrivateKey(testIssuerKey, identifier),
		certmagic.StorageKeys.SiteMeta(testIssuerKey, identifier),
	}
	for _, key := range keys {
		s.keys[key] = []byte("stale")
	}
	return keys
}

func TestARIReplacesInvalid(t *testing.T) {
	tests := []struct {
		name    string
		problem acme.Problem
		want    bool
	}{
		{
			name:    "alreadyReplaced",
			problem: acme.Problem{Type: "urn:ietf:params:acme:error:alreadyReplaced", Status: 409},
			want:    true,
		},
		{
			name: "malformed rejects replaces serial",
			problem: acme.Problem{
				Type:   "urn:ietf:params:acme:error:malformed",
				Status: 404,
				Detail: "Could not validate ARI 'replaces' field :: request included `replaces` field, but no current certificate with serial \"0123456789abcdef\" exists",
			},
			want: true,
		},
		{
			name: "malformed unrelated",
			problem: acme.Problem{
				Type:   "urn:ietf:params:acme:error:malformed",
				Status: 400,
				Detail: "Contact URL must be a URL",
			},
			want: false,
		},
		{
			name:    "other problem type",
			problem: acme.Problem{Type: "urn:ietf:params:acme:error:rateLimited", Status: 429},
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ariReplacesInvalid(&tt.problem); got != tt.want {
				t.Fatalf("ariReplacesInvalid(%+v) = %v, want %v", tt.problem, got, tt.want)
			}
		})
	}
}

func TestOnCertFailedDeletesStaleCert(t *testing.T) {
	identifier := "guest.example.net"

	certErr := fmt.Errorf("Renew: %w", acme.Problem{
		Type:   "urn:ietf:params:acme:error:malformed",
		Status: 404,
		Detail: "Could not validate ARI 'replaces' field :: request included `replaces` field, but no current certificate with serial \"0123456789abcdef\" exists",
	})

	lc := &ListenConfig{certmagicStorage: newFakeStorage()}
	storage := lc.certmagicStorage.(*fakeStorage)
	stored := seedStoredCert(storage, identifier)

	lc.onCertFailed(context.Background(), map[string]any{
		"renewal":    true,
		"identifier": identifier,
		"issuers":    []string{testIssuerKey},
		"error":      certErr,
	})

	for _, key := range stored {
		if storage.Exists(context.Background(), key) {
			t.Fatalf("stale cert key still present: %s", key)
		}
	}
}

func TestOnCertFailedLeavesOtherFailuresAlone(t *testing.T) {
	identifier := "guest.example.net"

	tests := []struct {
		name string
		data map[string]any
	}{
		{
			name: "first issuance failure is not wedged",
			data: map[string]any{
				"renewal":    false,
				"identifier": identifier,
				"issuers":    []string{testIssuerKey},
				"error":      acme.Problem{Type: "urn:ietf:params:acme:error:malformed", Detail: "replaces is bad"},
			},
		},
		{
			name: "unrelated renewal failure retries on its own",
			data: map[string]any{
				"renewal":    true,
				"identifier": identifier,
				"issuers":    []string{testIssuerKey},
				"error":      errors.New("connection reset by peer"),
			},
		},
		{
			name: "malformed renewal failure without replaces",
			data: map[string]any{
				"renewal":    true,
				"identifier": identifier,
				"issuers":    []string{testIssuerKey},
				"error":      acme.Problem{Type: "urn:ietf:params:acme:error:malformed", Detail: "Contact URL must be a URL"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &ListenConfig{certmagicStorage: newFakeStorage()}
			storage := lc.certmagicStorage.(*fakeStorage)
			stored := seedStoredCert(storage, identifier)

			lc.onCertFailed(context.Background(), tt.data)

			for _, key := range stored {
				if !storage.Exists(context.Background(), key) {
					t.Fatalf("cert key deleted but should have been left alone: %s", key)
				}
			}
		})
	}
}

func TestOnCertFailedAlreadyReplaced(t *testing.T) {
	identifier := "guest.example.net"
	lc := &ListenConfig{certmagicStorage: newFakeStorage()}
	storage := lc.certmagicStorage.(*fakeStorage)
	stored := seedStoredCert(storage, identifier)

	lc.onCertFailed(context.Background(), map[string]any{
		"renewal":    true,
		"identifier": identifier,
		"issuers":    []string{testIssuerKey},
		"error":      acme.Problem{Type: "urn:ietf:params:acme:error:alreadyReplaced", Status: 409},
	})

	for _, key := range stored {
		if storage.Exists(context.Background(), key) {
			t.Fatalf("stale cert key still present: %s", key)
		}
	}
}
