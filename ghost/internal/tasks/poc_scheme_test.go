package tasks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestABareIPv6TargetIsBracketed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no probe answers, so this stays off the network
	for in, want := range map[string]string{
		"2001:db8::10":       "http://[2001:db8::10]",
		"2001:db8::10/login": "http://[2001:db8::10]/login",
	} {
		if got := withScheme(ctx, in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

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
