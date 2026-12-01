package tlsrouter

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"testing"
	"uuid"
)

func TestRequestIDMintsUUIDv7(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)

	id := requestID(req)
	if id == "" {
		t.Fatal("requestID returned an empty ID")
	}
	if got := req.Header.Get(RequestIDHeader); got != id {
		t.Errorf("header %q = %q, want %q", RequestIDHeader, got, id)
	}

	u, err := uuid.Parse(id)
	if err != nil {
		t.Fatalf("minted ID %q is not a UUID: %v", id, err)
	}
	if version := u[6] >> 4; version != 7 {
		t.Errorf("UUID version = %d, want 7", version)
	}
	if variant := u[8] >> 6; variant != 2 {
		t.Errorf("UUID variant = %d, want 2 (RFC 9562)", variant)
	}
}

func TestRequestIDIgnoresInboundID(t *testing.T) {
	for _, name := range []string{"X-Request-Id", "x-request-id", "X-REQUEST-ID"} {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Header.Set(name, "forged-by-the-client")

		got := requestID(req)
		if got == "forged-by-the-client" {
			t.Errorf("inbound %q was trusted as the trace ID", name)
		}
		if len(req.Header.Values(RequestIDHeader)) != 1 {
			t.Errorf("header %q has %d values, want exactly 1", RequestIDHeader, len(req.Header.Values(RequestIDHeader)))
		}
		if _, err := uuid.Parse(got); err != nil {
			t.Errorf("trace ID %q is not a UUID: %v", got, err)
		}
	}
}

func TestRequestIDIsUniquePerRequest(t *testing.T) {
	ids := make([]string, 0, 512)
	for range 512 {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		ids = append(ids, requestID(req))
	}
	if !slices.IsSorted(ids) {
		t.Error("UUIDv7 IDs do not sort in creation order")
	}
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		t.Error("UUIDv7 IDs are not unique")
	}
}

func TestWithRequestIDRunsBeforeTheHandler(t *testing.T) {
	seen := ""
	handler := withRequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(RequestIDHeader)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set(RequestIDHeader, "forged-by-the-client")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if seen == "" || seen == "forged-by-the-client" {
		t.Errorf("handler saw %q, want a freshly minted ID", seen)
	}
	if req.Header.Get(RequestIDHeader) != seen {
		t.Errorf("request header = %q, handler saw %q", req.Header.Get(RequestIDHeader), seen)
	}
}

func TestWithRequestIDThroughReverseProxy(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(r.Header.Get(RequestIDHeader)))
	})
	upServer := httptest.NewServer(upstream)
	defer upServer.Close()

	target, err := url.Parse(upServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
			r.Out.Header["X-Forwarded-Proto"] = []string{"https"}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	front := httptest.NewServer(withRequestID(proxy))
	defer front.Close()

	// a client-supplied ID never reaches the backend
	got := fetch(front.URL, map[string]string{RequestIDHeader: "forged-by-the-client"})
	if got == "forged-by-the-client" {
		t.Errorf("backend saw the client's ID %q", got)
	}
	u, err := uuid.Parse(got)
	if err != nil || u[6]>>4 != 7 {
		t.Errorf("backend saw %q, want a UUIDv7", got)
	}

	// each request gets its own ID
	first := fetch(front.URL, nil)
	second := fetch(front.URL, nil)
	if first == second {
		t.Errorf("two requests shared ID %q", first)
	}
}

func fetch(url string, headers map[string]string) string {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		panic(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()

	buf := make([]byte, 64)
	n, _ := res.Body.Read(buf)
	return string(buf[:n])
}
