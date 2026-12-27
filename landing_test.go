package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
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
		`href="/assets/favicon.ico"`,
		`href="/assets/favicon-32.png"`,
		`href="/assets/favicon-64.png"`,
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

func TestStaticFaviconAssets(t *testing.T) {
	mux := newServerMux(nil, traffic.NewTrafficRecorder(5))

	for _, tc := range []struct {
		path        string
		contentType string
	}{
		{"/assets/oidc-gopher.png", "image/png"},
		{"/assets/favicon-32.png", "image/png"},
		{"/assets/favicon-64.png", "image/png"},
		{"/assets/favicon.ico", ""},
		{"/favicon.ico", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			if tc.contentType != "" {
				if got := w.Header().Get("Content-Type"); got != tc.contentType {
					t.Errorf("expected %s, got %q", tc.contentType, got)
				}
			}
			if w.Body.Len() == 0 {
				t.Error("expected non-empty body")
			}
		})
	}
}

func TestAllClientTemplatesUseMascotFavicon(t *testing.T) {
	entries, err := os.ReadDir("templates")
	if err != nil {
		t.Fatalf("read templates dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("templates", entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		body := string(data)
		if !strings.Contains(body, `href="/assets/favicon-32.png"`) {
			t.Errorf("%s is missing the mascot favicon link", entry.Name())
		}
		if strings.Contains(body, "&#129414;") {
			t.Errorf("%s still uses the old emoji favicon", entry.Name())
		}
	}
}
