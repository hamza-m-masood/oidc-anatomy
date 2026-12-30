package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func TestEmbeddedClientTemplatesLoad(t *testing.T) {
	tmpl, err := loadClientTemplates()
	if err != nil {
		t.Fatalf("load embedded templates: %v", err)
	}
	for _, name := range []string{"home.html", "user.html", "lab.html", "callback_error.html"} {
		if tmpl.Lookup(name) == nil {
			t.Errorf("embedded templates missing %s", name)
		}
	}
}

func TestEmbeddedClientAssetsServed(t *testing.T) {
	mux := newServerMux(nil, traffic.NewTrafficRecorder(5))
	for _, path := range []string{
		"/assets/oidc-gopher.png",
		"/assets/favicon.ico",
		"/assets/favicon-32.png",
		"/favicon.ico",
	} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			if w.Body.Len() == 0 {
				t.Fatal("expected embedded asset bytes")
			}
		})
	}
}

func TestEmbeddedTemplatesMatchOnDiskFiles(t *testing.T) {
	onDisk, err := loadClientTemplates()
	if err != nil {
		t.Fatal(err)
	}
	// Ensure the embed directive picked up the same template set as the disk.
	entries, err := embeddedFiles.ReadDir("templates")
	if err != nil {
		t.Fatalf("read embedded templates: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected embedded templates")
	}
	for _, entry := range entries {
		name := entry.Name()
		if onDisk.Lookup(name) == nil {
			t.Errorf("embedded template %s did not parse", name)
		}
	}
	body, err := embeddedFiles.ReadFile("templates/home.html")
	if err != nil {
		t.Fatalf("read embedded home.html: %v", err)
	}
	if !strings.Contains(string(body), "OIDC Anatomy") {
		t.Error("embedded home.html is missing project name")
	}
}
