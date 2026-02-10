package scanner

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"gscan/internal/fingerprint"
)

func TestScanDetectsWordPressAndServer(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte(`<html><head><title>Demo Site</title></head><body>wp-content theme</body></html>`))
	}))
	defer ts.Close()

	fps := []fingerprint.Fingerprint{{
		Name:  "WordPress",
		Rules: mustRules(t, []string{`body="wp-content"`}),
	}, {
		Name:  "Nginx",
		Rules: mustRules(t, []string{`server="nginx"`}),
	}}

	e := NewEngine(fps, 3)
	res := e.Scan(ts.URL)

	if res.Error != nil {
		t.Fatalf("unexpected scan error: %v", res.Error)
	}
	if res.Title != "Demo Site" {
		t.Fatalf("unexpected title: %q", res.Title)
	}
	if res.StatusCode != 200 {
		t.Fatalf("unexpected status code: %d", res.StatusCode)
	}
	if !reflect.DeepEqual(res.Technologies, []string{"Nginx", "WordPress"}) {
		t.Fatalf("unexpected technologies: %#v", res.Technologies)
	}
}

func TestExtractTitle(t *testing.T) {
	title := extractTitle("<title>  Hello   World </title>")
	if title != "Hello World" {
		t.Fatalf("got %q", title)
	}
}

func mustRules(t *testing.T, exprs []string) []fingerprint.Rule {
	t.Helper()
	out := make([]fingerprint.Rule, 0, len(exprs))
	for _, expr := range exprs {
		r, err := fingerprint.ParseRule(expr)
		if err != nil {
			t.Fatalf("parse rule %q: %v", expr, err)
		}
		out = append(out, r)
	}
	return out
}
