package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"myapp/internal/traffic"
)

func TestLandingPageShowsMascotAndProjectName(t *testing.T) {
	setupRootTest(t)

	w := httptest.NewRecorder()
	HomeHandler(nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`src="/assets/oidc-gopher.png"`,
		"OIDC Anatomy",
		`id="signin-btn"`,
		`id="flow-url-preview"`,
		"Modify the OAuth flow",
		"Break the flow",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("landing page missing %q", want)
		}
	}
}

func TestStaticMascotAssetRoute(t *testing.T) {
	mux := newServerMux(nil, traffic.NewTrafficRecorder(5))

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/assets/oidc-gopher.png", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for mascot asset, got %d", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "image/png" {
		t.Errorf("expected image/png, got %q", got)
	}
	if w.Body.Len() == 0 {
		t.Error("expected mascot image body")
	}
}
