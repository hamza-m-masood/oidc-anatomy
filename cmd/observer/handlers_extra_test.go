package main

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func TestEnvOr(t *testing.T) {
	t.Setenv("OBSERVER_TEST_VALUE", "custom")
	if got := envOr("OBSERVER_TEST_VALUE", "fallback"); got != "custom" {
		t.Errorf("expected custom value, got %q", got)
	}
	t.Setenv("OBSERVER_TEST_VALUE", "")
	if got := envOr("OBSERVER_TEST_VALUE", "fallback"); got != "fallback" {
		t.Errorf("expected fallback value, got %q", got)
	}
}

func TestUIHandler(t *testing.T) {
	tmpl, err := template.ParseFS(embeddedTemplates, "templates/*.html")
	if err != nil {
		t.Fatalf("parse embedded templates: %v", err)
	}
	handler := uiHandler(tmpl, "http://localhost:3000")

	t.Run("root renders the observer page", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
			t.Errorf("unexpected content type %q", got)
		}
		if !strings.Contains(w.Body.String(), "http://localhost:3000") {
			t.Error("observer page should include the client base URL")
		}
	})

	t.Run("non-root paths 404", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", w.Code)
		}
	})
}

func TestIngestHandlerRejectsBadRequests(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	handler := IngestHandler(recorder)

	t.Run("non-POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, traffic.IngestPath, nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
		var payload map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload["error"] != "method_not_allowed" {
			t.Errorf("unexpected error payload: %v", payload)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader("{")))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
		var payload map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload["error"] != "invalid_json" {
			t.Errorf("unexpected error payload: %v", payload)
		}
	})

	t.Run("empty batch", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader(`{"entries":[]}`)))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload["stored"] != float64(0) {
			t.Errorf("unexpected stored count: %v", payload["stored"])
		}
	})
}

func TestJWTVerifyProxyRejectsNonPOST(t *testing.T) {
	handler := JWTVerifyProxy("http://localhost:3000", &http.Client{})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/jwt/verify", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if payload["error"] != "method_not_allowed" {
		t.Errorf("unexpected error payload: %v", payload)
	}
}
