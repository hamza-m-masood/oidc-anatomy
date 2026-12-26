package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/validator"
)

func TestScopeListUnmarshalJSON(t *testing.T) {
	t.Run("array of strings", func(t *testing.T) {
		var scopes ScopeList
		if err := json.Unmarshal([]byte(`["openid","profile"]`), &scopes); err != nil {
			t.Fatalf("unmarshal array: %v", err)
		}
		if !reflect.DeepEqual([]string(scopes), []string{"openid", "profile"}) {
			t.Errorf("unexpected scopes: %v", scopes)
		}
	})

	t.Run("space-delimited string", func(t *testing.T) {
		var scopes ScopeList
		if err := json.Unmarshal([]byte(`"openid read:messages"`), &scopes); err != nil {
			t.Fatalf("unmarshal string: %v", err)
		}
		if !reflect.DeepEqual([]string(scopes), []string{"openid", "read:messages"}) {
			t.Errorf("unexpected scopes: %v", scopes)
		}
	})

	t.Run("invalid shape is ignored without error", func(t *testing.T) {
		var scopes ScopeList
		if err := json.Unmarshal([]byte(`123`), &scopes); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(scopes) != 0 {
			t.Errorf("expected zero value, got %v", scopes)
		}
	})
}

func TestCustomClaimsScopesAndLookups(t *testing.T) {
	claims := &CustomClaims{
		Scope:       "openid  read:messages openid",
		Scp:         ScopeList{"read:messages", "extra:scope"},
		Permissions: []string{"read:messages"},
	}
	if got := claims.Scopes(); !reflect.DeepEqual(got, []string{"openid", "read:messages", "extra:scope"}) {
		t.Errorf("unexpected deduped scopes: %v", got)
	}
	if !claims.HasScope("openid") || claims.HasScope("missing") {
		t.Errorf("HasScope mismatch")
	}
	if !claims.HasPermission("read:messages") || claims.HasPermission("missing") {
		t.Errorf("HasPermission mismatch")
	}
	if !claims.HasScopeOrPermission("extra:scope") || !claims.HasScopeOrPermission("read:messages") || claims.HasScopeOrPermission("missing") {
		t.Errorf("HasScopeOrPermission mismatch")
	}
	if err := claims.Validate(context.Background()); err != nil {
		t.Errorf("Validate should accept all claims, got %v", err)
	}

	empty := &CustomClaims{}
	if got := empty.Scopes(); got != nil {
		t.Errorf("expected nil scopes for empty claims, got %v", got)
	}
	if empty.HasScope("openid") || empty.HasScopeOrPermission("read:messages") {
		t.Errorf("empty claims should not match any scope")
	}

	t.Run("JSON tags decode provider claim shapes", func(t *testing.T) {
		var decoded CustomClaims
		raw := `{"scope":"openid","scp":"read:messages extra","permissions":["perm"],"gty":"client-credentials"}`
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal CustomClaims: %v", err)
		}
		if decoded.GrantType != "client-credentials" || !decoded.HasScope("read:messages") || !decoded.HasScope("extra") || !decoded.HasPermission("perm") {
			t.Errorf("unexpected decoded claims: %+v", decoded)
		}

		var arrayScp CustomClaims
		if err := json.Unmarshal([]byte(`{"scp":["openid","read:messages"]}`), &arrayScp); err != nil {
			t.Fatalf("unmarshal array scp: %v", err)
		}
		if !arrayScp.HasScope("read:messages") {
			t.Errorf("array scp not decoded: %+v", arrayScp)
		}
	})
}

func TestParseAlgorithms(t *testing.T) {
	if got := parseAlgorithms(""); !reflect.DeepEqual(got, defaultAsymmetricAlgorithms) {
		t.Errorf("expected default algorithms for empty input, got %v", got)
	}
	if got := parseAlgorithms("   "); !reflect.DeepEqual(got, defaultAsymmetricAlgorithms) {
		t.Errorf("expected default algorithms for blank input, got %v", got)
	}
	if got := parseAlgorithms(" , , "); !reflect.DeepEqual(got, defaultAsymmetricAlgorithms) {
		t.Errorf("expected default algorithms when no alg names given, got %v", got)
	}
	want := []validator.SignatureAlgorithm{validator.RS256, validator.ES256}
	if got := parseAlgorithms(" RS256 , ES256 ,, "); !reflect.DeepEqual(got, want) {
		t.Errorf("unexpected parsed algorithms: %v", got)
	}
}

func TestAPIEnvHelpers(t *testing.T) {
	t.Run("envOrFallback", func(t *testing.T) {
		t.Setenv("API_TEST_PRIMARY", " primary ")
		t.Setenv("API_TEST_FALLBACK", "fallback")
		if got := envOrFallback("API_TEST_PRIMARY", "API_TEST_FALLBACK"); got != "primary" {
			t.Errorf("expected primary, got %q", got)
		}
		t.Setenv("API_TEST_PRIMARY", "")
		if got := envOrFallback("API_TEST_PRIMARY", "API_TEST_FALLBACK"); got != "fallback" {
			t.Errorf("expected fallback, got %q", got)
		}
	})

	t.Run("resolveIssuerURL", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "https://issuer.example.com")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com")
		if got := resolveIssuerURL(); got != "https://issuer.example.com" {
			t.Errorf("expected OIDC_ISSUER_URL, got %q", got)
		}
		t.Setenv("OIDC_ISSUER_URL", "")
		if got := resolveIssuerURL(); got != "https://legacy.auth0.com/" {
			t.Errorf("expected legacy issuer URL, got %q", got)
		}
		t.Setenv("AUTH0_DOMAIN", "")
		if got := resolveIssuerURL(); got != "" {
			t.Errorf("expected empty issuer URL, got %q", got)
		}
	})
}

func TestNewHandlerDefaultConfig(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	mw, err := NewJWTMiddlewareFromKeyFunc(testIssuer, testAudience, func(context.Context) (any, error) {
		return &privKey.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("NewJWTMiddlewareFromKeyFunc: %v", err)
	}
	handler := NewHandler(mw, Config{})

	t.Run("default CORS origin", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodOptions, "/api/private", nil))
		if w.Code != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", w.Code)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
			t.Errorf("expected default CORS origin, got %q", got)
		}
	})

	t.Run("default required scope and forbidden payload", func(t *testing.T) {
		token := signRS256JWT(t, privKey, baseClaims(time.Now()))
		req := httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d (body: %s)", w.Code, w.Body.String())
		}
		var payload struct {
			Error         string   `json:"error"`
			RequiredScope string   `json:"required_scope"`
			GrantedScopes []string `json:"granted_scopes"`
			GrantedPerms  []string `json:"granted_permissions"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode 403 payload: %v", err)
		}
		if payload.Error != "insufficient_scope" || payload.RequiredScope != "read:messages" {
			t.Errorf("unexpected payload: %+v", payload)
		}
		if len(payload.GrantedScopes) != 3 || payload.GrantedPerms == nil || len(payload.GrantedPerms) != 0 {
			t.Errorf("expected granted scopes/permissions arrays, got %+v", payload)
		}
	})
}

func TestHandlersWithoutClaimsReturn500(t *testing.T) {
	t.Run("privateHandler", func(t *testing.T) {
		w := httptest.NewRecorder()
		privateHandler(w, httptest.NewRequest(http.MethodGet, "/api/private", nil))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", w.Code)
		}
		var payload map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload["error"] != "claims_unavailable" {
			t.Errorf("unexpected error %v", payload)
		}
	})

	t.Run("privateScopedHandler", func(t *testing.T) {
		w := httptest.NewRecorder()
		privateScopedHandler(testScope)(w, httptest.NewRequest(http.MethodGet, "/api/private-scoped", nil))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", w.Code)
		}
		var payload map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload["error"] != "claims_unavailable" {
			t.Errorf("unexpected error %v", payload)
		}
	})
}
