package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer   = "https://example.auth0.com/"
	testAudience = "https://myapp-api"
	testScope    = "read:messages"
)

func setupTestAPI(t *testing.T) (http.Handler, *rsa.PrivateKey) {
	t.Helper()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	mw, err := NewJWTMiddlewareFromKeyFunc(
		testIssuer,
		testAudience,
		func(ctx context.Context) (any, error) {
			return &privKey.PublicKey, nil
		},
	)
	if err != nil {
		t.Fatalf("failed to create JWT middleware: %v", err)
	}

	handler := NewHandler(mw, Config{
		RequiredScope:     testScope,
		CORSAllowedOrigin: "http://localhost:3000",
	})
	return handler, privKey
}

func signRS256JWT(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	headerJSON, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func baseClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":   testIssuer,
		"sub":   "auth0|student-123",
		"aud":   []string{testAudience},
		"iat":   now.Add(-time.Minute).Unix(),
		"exp":   now.Add(10 * time.Minute).Unix(),
		"scope": "openid profile email",
	}
}

func TestPublicAndHealthEndpoints(t *testing.T) {
	handler, _ := setupTestAPI(t)

	for _, path := range []string{"/health", "/api/public"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("GET %s: expected 200, got %d", path, w.Code)
		}
	}
}

func TestCORSPreflightBeforeAuth(t *testing.T) {
	handler, _ := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodOptions, "/api/private", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS /api/private: expected 204, got %d", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("expected CORS origin http://localhost:3000, got %q", got)
	}
}

func TestPrivateEndpointRejectsInvalidTokens(t *testing.T) {
	handler, privKey := setupTestAPI(t)
	now := time.Now()

	expiredClaims := baseClaims(now)
	expiredClaims["exp"] = now.Add(-5 * time.Minute).Unix()

	wrongAudClaims := baseClaims(now)
	wrongAudClaims["aud"] = []string{"https://other-api"}

	validToken := signRS256JWT(t, privKey, baseClaims(now))
	parts := strings.Split(validToken, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","iss":"https://example.auth0.com/","aud":["https://myapp-api"]}`))
	payloadTamperedToken := parts[0] + "." + tamperedPayload + "." + parts[2]

	tests := []struct {
		name      string
		authHdr   string
		wantError string
	}{
		{"missing token", "", "missing_token"},
		{"tampered string", "Bearer tampered-token", "invalid_token"},
		{"tampered payload signature mismatch", "Bearer " + payloadTamperedToken, "invalid_token"},
		{"expired token", "Bearer " + signRS256JWT(t, privKey, expiredClaims), "invalid_token"},
		{"wrong audience", "Bearer " + signRS256JWT(t, privKey, wrongAudClaims), "invalid_token"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/private", nil)
			if tc.authHdr != "" {
				req.Header.Set("Authorization", tc.authHdr)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d (body: %s)", w.Code, w.Body.String())
			}

			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid JSON response: %v", err)
			}
			if body["error"] != tc.wantError {
				t.Errorf("expected error=%q, got %q", tc.wantError, body["error"])
			}
		})
	}
}

func TestPrivateEndpointAcceptsValidToken(t *testing.T) {
	handler, privKey := setupTestAPI(t)
	claims := baseClaims(time.Now())
	claims["scope"] = "openid profile email " + testScope
	token := signRS256JWT(t, privKey, claims)

	req := httptest.NewRequest(http.MethodGet, "/api/private", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
	}

	var resp struct {
		Protected bool          `json:"protected"`
		Claims    claimsSummary `json:"claims"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Protected || resp.Claims.Subject != "auth0|student-123" {
		t.Errorf("unexpected response: %+v", resp)
	}
	if resp.Claims.Issuer != testIssuer {
		t.Errorf("expected issuer %q, got %q", testIssuer, resp.Claims.Issuer)
	}
}

func TestPrivateScopedEndpointEnforcesScopeOrPermission(t *testing.T) {
	handler, privKey := setupTestAPI(t)
	now := time.Now()

	t.Run("rejects token missing scope with 403", func(t *testing.T) {
		token := signRS256JWT(t, privKey, baseClaims(now))
		req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d (body: %s)", w.Code, w.Body.String())
		}
	})

	t.Run("allows token with required scope", func(t *testing.T) {
		claims := baseClaims(now)
		claims["scope"] = "openid " + testScope
		token := signRS256JWT(t, privKey, claims)

		req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
	})

	t.Run("allows token with RBAC permission", func(t *testing.T) {
		claims := baseClaims(now)
		claims["permissions"] = []string{testScope}
		token := signRS256JWT(t, privKey, claims)

		req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
	})
}

func TestNewJWTMiddlewareValidatesConfig(t *testing.T) {
	if _, err := NewJWTMiddleware("", testAudience); err == nil {
		t.Error("expected error for empty domain")
	}
	if _, err := NewJWTMiddleware("https://example.auth0.com", testAudience); err == nil {
		t.Error("expected error for domain with scheme")
	}
	if _, err := NewJWTMiddleware("example.auth0.com", ""); err == nil {
		t.Error("expected error for empty audience")
	}
}
