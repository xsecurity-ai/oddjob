package tasks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestABareTargetGetsAScheme(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	for _, srv := range []*httptest.Server{httptest.NewServer(ok), httptest.NewTLSServer(ok)} {
		defer srv.Close()
		bare := srv.URL[strings.Index(srv.URL, "://")+3:]
		if got := withScheme(context.Background(), bare); got != srv.URL {
			t.Errorf("withScheme(%q) = %q, want %q", bare, got, srv.URL)
		}
	}
}
