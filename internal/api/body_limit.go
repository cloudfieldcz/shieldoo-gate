package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
)

// maxAdminBodyBytes caps the request body of every admin API route under
// /api/v1 (1 MiB). Admin requests are small JSON documents; routes that need
// a tighter cap (the override endpoints, 64 KiB) keep their own on top.
// The SBOM upload is mounted outside /api/v1's admin group and keeps its own,
// larger vuln_scan.max_sbom_bytes cap.
const maxAdminBodyBytes = 1 << 20

// limitAdminBody rejects a request whose body is over limit with 413. A body
// with a declared Content-Length over the limit is refused without reading it.
// Otherwise the body (chunked included) is read up to the limit and handed to
// the handler from memory, so every handler sees the same 413 instead of its
// own decode error.
func limitAdminBody(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > limit {
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
					return
				}
				writeError(w, http.StatusBadRequest, "reading request body failed")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
		})
	}
}
