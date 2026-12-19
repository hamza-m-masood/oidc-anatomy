package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

func newAuthenticatedRequest(t *testing.T, method, targetURL, accessToken string) *http.Request {
	t.Helper()

	rec := httptest.NewRecorder()
	seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
	session, _ := store.Get(seedReq, "hamza-session")
	session.Values["profile"] = map[string]interface{}{"name": "Demo User"}
	if accessToken != "" {
		session.Values["access_token"] = accessToken
	}
	if err := session.Save(seedReq, rec); err != nil {
		t.Fatalf("save session: %v", err)
	}

	req := httptest.NewRequest(method, targetURL, nil)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	return req
}

func TestCallAPIHandler(t *testing.T) {
	store = sessions.NewCookieStore([]byte("test-session-secret-32-bytes-long!"))

	var gotPath, gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"message":"ok"}`))
	}))
	defer upstream.Close()

	handler := NewCallAPIHandler(upstream.URL, upstream.Client())

	t.Run("rejects unauthenticated requests", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/call-api?target=private", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("rejects unsupported target", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=../../etc/passwd", "secret-jwt")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
	})

	t.Run("forwards session access token without leaking it in response", func(t *testing.T) {
		const secretToken = "super-secret-session-jwt"
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=private", secretToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
		if gotPath != "/api/private" {
			t.Errorf("expected upstream path /api/private, got %q", gotPath)
		}
		if gotAuth != "Bearer "+secretToken {
			t.Errorf("expected Bearer token header, got %q", gotAuth)
		}
		if strings.Contains(w.Body.String(), secretToken) {
			t.Error("response body must not leak the raw access token")
		}

		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("invalid JSON response: %v", err)
		}
		if payload["status_code"] != float64(http.StatusOK) {
			t.Errorf("expected proxied status_code 200, got %v", payload["status_code"])
		}
	})

	t.Run("supports no-token and tampered-token demo targets", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=private-no-token", "secret-jwt")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if gotAuth != "" {
			t.Errorf("expected empty Authorization header for no-token target, got %q", gotAuth)
		}

		req = newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=private-tampered", "secret-jwt")
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if gotAuth != "Bearer tampered-token" {
			t.Errorf("expected tampered Authorization header, got %q", gotAuth)
		}
	})
}
