package tlsrouter

import (
	"net/http"
	"uuid"
)

// RequestIDHeader is the trace ID attached to every terminated request.
const RequestIDHeader = "X-Request-Id"

// requestID stamps r with a fresh UUIDv7 and returns it. Any inbound
// X-Request-Id is discarded: tlsrouter is the trust boundary and the only
// authority on request IDs.
func requestID(r *http.Request) string {
	id := uuid.NewV7().String()
	r.Header.Set(RequestIDHeader, id)
	return id
}

// withRequestID stamps every request before any handler runs.
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID(r)
		next.ServeHTTP(w, r)
	})
}
