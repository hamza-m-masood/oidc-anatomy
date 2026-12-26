package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer   = "https://idp.example.com/realms/demo"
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
		"sub":   "oidc|student-123",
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
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","iss":"https://idp.example.com/realms/demo","aud":["https://myapp-api"]}`))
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
	if !resp.Protected || resp.Claims.Subject != "oidc|student-123" {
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

	t.Run("allows token with scp array claim (Okta/Cognito)", func(t *testing.T) {
		claims := baseClaims(now)
		delete(claims, "scope")
		claims["scp"] = []string{"openid", testScope}
		token := signRS256JWT(t, privKey, claims)

		req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
	})

	t.Run("allows token with scp string claim (Entra ID)", func(t *testing.T) {
		claims := baseClaims(now)
		delete(claims, "scope")
		claims["scp"] = "openid " + testScope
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
		t.Error("expected error for empty issuer")
	}
	if _, err := NewJWTMiddleware("example.auth0.com", testAudience); err == nil {
		t.Error("expected error for issuer missing http(s) scheme")
	}
	if _, err := NewJWTMiddleware("https://idp.example.com/realms/demo", ""); err == nil {
		t.Error("expected error for empty audience")
	}
	if _, err := NewJWTMiddleware("http://localhost:8081/realms/demo", testAudience); err != nil {
		t.Errorf("expected local http issuer URL to be accepted, got %v", err)
	}
	if _, err := NewJWTMiddleware("https://example.auth0.com/", testAudience); err != nil {
		t.Errorf("expected https issuer URL with trailing slash to be accepted, got %v", err)
	}
}

func TestOIDCDiscoveryMultiAlgorithmJWKS(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := srv.URL + "/realms/demo"
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/demo/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuer,
				"jwks_uri": issuer + "/protocol/openid-connect/certs",
			})
		case "/realms/demo/protocol/openid-connect/certs":
			pad32 := func(b []byte) []byte {
				out := make([]byte, 32)
				copy(out[32-len(b):], b)
				return out
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA",
						"kid": "rsa-1",
						"use": "sig",
						"alg": "RS256",
						"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
						"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
					},
					{
						"kty": "EC",
						"kid": "ec-1",
						"use": "sig",
						"alg": "ES256",
						"crv": "P-256",
						"x":   base64.RawURLEncoding.EncodeToString(pad32(ecKey.PublicKey.X.Bytes())),
						"y":   base64.RawURLEncoding.EncodeToString(pad32(ecKey.PublicKey.Y.Bytes())),
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	issuer := srv.URL + "/realms/demo"
	mw, err := NewJWTMiddleware(issuer, testAudience)
	if err != nil {
		t.Fatalf("NewJWTMiddleware failed: %v", err)
	}
	handler := NewHandler(mw, Config{RequiredScope: testScope})

	now := time.Now()
	// Verify RS256 token against discovered non-Auth0 JWKS URI
	rsaHdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "rsa-1"})
	rsaClaims, _ := json.Marshal(map[string]any{
		"iss":   issuer,
		"sub":   "kc-user-1",
		"aud":   []string{testAudience},
		"iat":   now.Add(-time.Minute).Unix(),
		"exp":   now.Add(10 * time.Minute).Unix(),
		"scope": "openid " + testScope,
	})
	rsaInput := base64.RawURLEncoding.EncodeToString(rsaHdr) + "." + base64.RawURLEncoding.EncodeToString(rsaClaims)
	rsaDigest := sha256.Sum256([]byte(rsaInput))
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, rsaDigest[:])
	if err != nil {
		t.Fatalf("sign rsa: %v", err)
	}
	rsaTok := rsaInput + "." + base64.RawURLEncoding.EncodeToString(rsaSig)

	req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
	req.Header.Set("Authorization", "Bearer "+rsaTok)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for discovered RS256 token, got %d: %s", w.Code, w.Body.String())
	}

	// Verify ES256 token against the same discovered JWKS URI
	ecHdr, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": "ec-1"})
	ecClaims, _ := json.Marshal(map[string]any{
		"iss": issuer,
		"sub": "kc-user-2",
		"aud": []string{testAudience},
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
		"scp": []string{"openid", testScope},
	})
	ecInput := base64.RawURLEncoding.EncodeToString(ecHdr) + "." + base64.RawURLEncoding.EncodeToString(ecClaims)
	ecDigest := sha256.Sum256([]byte(ecInput))
	rVal, sVal, err := ecdsa.Sign(rand.Reader, ecKey, ecDigest[:])
	if err != nil {
		t.Fatalf("sign ecdsa: %v", err)
	}
	ecSig := make([]byte, 64)
	rBytes, sBytes := rVal.Bytes(), sVal.Bytes()
	copy(ecSig[32-len(rBytes):32], rBytes)
	copy(ecSig[64-len(sBytes):64], sBytes)
	ecTok := ecInput + "." + base64.RawURLEncoding.EncodeToString(ecSig)

	req2 := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
	req2.Header.Set("Authorization", "Bearer "+ecTok)
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for discovered ES256 token, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestNewJWTMiddlewareWithAlgorithmsAndClient(t *testing.T) {
	// Constructing the middleware must not dial the issuer: discovery and
	// JWKS are fetched lazily on first validation, through the supplied
	// client (which the observer wiring replaces with a recording client).
	mw, err := NewJWTMiddlewareWithAlgorithmsAndClient(
		"http://localhost:9/",
		"https://api.example.com",
		defaultAsymmetricAlgorithms,
		&http.Client{Timeout: time.Second},
	)
	if err != nil {
		t.Fatalf("expected middleware construction to succeed offline, got: %v", err)
	}
	if mw == nil {
		t.Fatal("expected non-nil middleware")
	}
}
