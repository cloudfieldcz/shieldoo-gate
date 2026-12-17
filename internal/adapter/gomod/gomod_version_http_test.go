package gomod_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
)

// An invalid version is answered 404 (GOPROXY protocol: the version does not
// exist) before any upstream request, at every versioned entry point (#423).
func TestGoModAdapter_InvalidVersion_Returns404WithoutUpstreamCall(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	a := newMultiIndexGoMod(t, upstream.URL, nil)

	for _, p := range []string{
		"/github.com/user/repo/@v/b/v1.zip",
		"/github.com/user/repo/@v/b:v1.zip",
		"/github.com/user/repo/@v/b/v1.mod",
		"/github.com/user/repo/@v/b:v1.info",
		"/github.com/user/repo/@v/v1.6.0+incompatible.zip",
	} {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, p)
		assert.Contains(t, rec.Body.String(), "invalid version", p)
	}
	assert.Zero(t, hits.Load(), "no upstream request for an invalid version")
}

// Valid !-escaped uppercase paths and +incompatible versions still reach the
// upstream (list, @latest, .info, .mod).
func TestGoModAdapter_EscapedAndIncompatible_PassThrough(t *testing.T) {
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		_, _ = w.Write([]byte(`{"Version":"v68.0.0+incompatible"}`))
	}))
	t.Cleanup(upstream.Close)
	a := newMultiIndexGoMod(t, upstream.URL, nil)

	paths := []string{
		"/github.com/!azure/azure-sdk-for-go/@v/list",
		"/github.com/!azure/azure-sdk-for-go/@latest",
		"/github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.info",
		"/github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.mod",
		"/github.com/!azure/azure-sdk-for-go/@v/master.info",
	}
	for _, p := range paths {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		assert.Equal(t, http.StatusOK, rec.Code, p)
	}
	assert.Equal(t, paths, seen)
}
