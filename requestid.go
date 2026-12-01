package tlsrouter

import (
	"net/http"
	"uuid"
)

// RequestIDHeader is the trace ID tlsrouter attaches to every HTTP request it
// terminates, so the backend, the auth gate, and the proxy error log all agree
// on one ID for one request.
const RequestIDHeader = "X-Request-Id"

// requestID stamps r with a fresh UUIDv7 (RFC 9562) trace ID and returns it.
//
// Any inbound X-Request-Id is discarded. tlsrouter is the trust boundary for
// these requests, so it is the only authority on request IDs: a client cannot
// forge, collide, or reuse an ID to make a request look like something else in
// a backend's logs.
//
// UUIDv7 keeps a big-endian Unix millisecond timestamp in the most significant
// 48 bits, so IDs sort in creation order and correlate across the fleet's logs
// with no extra bookkeeping. It comes from Go's stdlib uuid package.
func requestID(r *http.Request) string {
	id := uuid.NewV7().String()
	r.Header.Set(RequestIDHeader, id)
	return id
}

// withRequestID stamps every request with a trace ID before any handler runs,
// including auth failures and reverse-proxy errors.
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID(r)
		next.ServeHTTP(w, r)
	})
}
