package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type authRoundTripFunc func(*http.Request) (*http.Response, error)

func (f authRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// discoveryTestServer serves /.well-known/openid-configuration pointing at
// itself. serverURL is assigned after httptest has chosen the port.
func discoveryTestServer(t *testing.T) (*httptest.Server, *string, *int) {
	t.Helper()
	var requests int
	var serverURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(OIDCDiscovery{
			Issuer:                serverURL,
			AuthorizationEndpoint: serverURL + "/authorize",
			TokenEndpoint:         serverURL + "/token",
			UserInfoEndpoint:      serverURL + "/userinfo",
			JWKSURI:               serverURL + "/jwks",
			EndSessionEndpoint:    serverURL + "/logout",
		})
	}))
	t.Cleanup(srv.Close)
	serverURL = srv.URL
	return srv, &serverURL, &requests
}

func setAllOIDCEnv(t *testing.T, overrides map[string]string) {
	t.Helper()
	vars := []string{
		"OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_CALLBACK_URL",
		"OIDC_AUDIENCE", "OIDC_AUDIENCE_PARAM", "OIDC_SCOPES", "API_REQUIRED_SCOPE",
		"OIDC_LOGOUT_URL", "AUTH0_DOMAIN", "AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET",
		"AUTH0_CALLBACK_URL", "AUTH0_AUDIENCE",
	}
	for _, name := range vars {
		t.Setenv(name, overrides[name])
	}
}

func TestNewAuthenticatorFromEnv(t *testing.T) {
	srv, serverURL, requests := discoveryTestServer(t)

	t.Run("OIDC variables configure the authenticator and discovery is cached", func(t *testing.T) {
		*requests = 0
		setAllOIDCEnv(t, map[string]string{
			"OIDC_ISSUER_URL":     srv.URL,
			"OIDC_CLIENT_ID":      "client-123",
			"OIDC_CLIENT_SECRET":  "secret-123",
			"OIDC_CALLBACK_URL":   "http://localhost:3000/custom-callback",
			"OIDC_AUDIENCE":       "https://api.example.com",
			"OIDC_AUDIENCE_PARAM": "resource",
			"OIDC_SCOPES":         "openid email",
			"API_REQUIRED_SCOPE":  "custom:scope",
			"OIDC_LOGOUT_URL":     "https://idp.example.com/logout",
			// Legacy names must lose to the OIDC_* variables.
			"AUTH0_DOMAIN":        "legacy.auth0.com",
			"AUTH0_CLIENT_ID":     "legacy-client",
			"AUTH0_CLIENT_SECRET": "legacy-secret",
			"AUTH0_CALLBACK_URL":  "http://localhost:3000/legacy",
			"AUTH0_AUDIENCE":      "https://legacy-api",
		})

		auth, err := NewAuthenticator(context.Background(), srv.Client())
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}
		if auth.IssuerURL != srv.URL || auth.ClientID != "client-123" || auth.ClientSecret != "secret-123" {
			t.Errorf("unexpected client settings: %+v", auth)
		}
		if auth.CallbackURL != "http://localhost:3000/custom-callback" || auth.Audience != "https://api.example.com" {
			t.Errorf("unexpected callback/audience: %+v", auth)
		}
		if auth.AudienceParam != "resource" || auth.BaseScopes != "openid email" || auth.RequiredScope != "custom:scope" {
			t.Errorf("unexpected flow settings: %+v", auth)
		}
		if auth.LogoutEndpoint != "https://idp.example.com/logout" {
			t.Errorf("unexpected logout endpoint %q", auth.LogoutEndpoint)
		}
		if *requests != 1 {
			t.Fatalf("expected 1 discovery request, got %d", *requests)
		}
		if auth.DiscoveryURL() != srv.URL+"/.well-known/openid-configuration" {
			t.Errorf("unexpected DiscoveryURL %q", auth.DiscoveryURL())
		}
		if auth.ProviderHost() != strings.TrimPrefix(srv.URL, "http://") {
			t.Errorf("unexpected ProviderHost %q", auth.ProviderHost())
		}

		// EnsureDiscovery must reuse the document fetched during construction.
		doc, err := auth.EnsureDiscovery(context.Background())
		if err != nil {
			t.Fatalf("EnsureDiscovery: %v", err)
		}
		if doc.JWKSURI != *serverURL+"/jwks" || auth.JWKSURI() != *serverURL+"/jwks" {
			t.Errorf("unexpected discovered jwks_uri %q", auth.JWKSURI())
		}
		if *requests != 1 {
			t.Errorf("EnsureDiscovery re-fetched discovery: %d requests", *requests)
		}
	})

	t.Run("optional settings fall back to defaults", func(t *testing.T) {
		*requests = 0
		setAllOIDCEnv(t, map[string]string{
			"OIDC_ISSUER_URL": srv.URL,
			"OIDC_CLIENT_ID":  "client-123",
		})

		auth, err := NewAuthenticator(context.Background(), srv.Client())
		if err != nil {
			t.Fatalf("NewAuthenticator: %v", err)
		}
		if auth.CallbackURL != "http://localhost:3000/callback" {
			t.Errorf("unexpected default callback URL %q", auth.CallbackURL)
		}
		if auth.AudienceParam != "audience" || auth.BaseScopes != "openid profile email" || auth.RequiredScope != "read:messages" {
			t.Errorf("unexpected defaults: %+v", auth)
		}
		if auth.ClientSecret != "" || auth.Audience != "" || auth.LogoutEndpoint != "" {
			t.Errorf("expected empty optional settings, got %+v", auth)
		}
	})

	t.Run("legacy AUTH0_* variables are fallbacks", func(t *testing.T) {
		setAllOIDCEnv(t, map[string]string{
			"AUTH0_DOMAIN":        "legacy.auth0.com",
			"AUTH0_CLIENT_ID":     "legacy-client",
			"AUTH0_CLIENT_SECRET": "legacy-secret",
			"AUTH0_CALLBACK_URL":  "http://localhost:3000/legacy-callback",
			"AUTH0_AUDIENCE":      "https://legacy-api",
		})
		client := &http.Client{Transport: authRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			want := "https://legacy.auth0.com/.well-known/openid-configuration"
			if r.URL.String() != want {
				return nil, fmt.Errorf("unexpected discovery URL %s", r.URL)
			}
			body := `{"issuer":"https://legacy.auth0.com/","authorization_endpoint":"https://legacy.auth0.com/authorize","token_endpoint":"https://legacy.auth0.com/oauth/token","jwks_uri":"https://legacy.auth0.com/.well-known/jwks.json"}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})}

		auth, err := NewAuthenticator(context.Background(), client)
		if err != nil {
			t.Fatalf("NewAuthenticator with legacy env: %v", err)
		}
		if auth.IssuerURL != "https://legacy.auth0.com/" {
			t.Errorf("expected legacy issuer URL, got %q", auth.IssuerURL)
		}
		if auth.ClientID != "legacy-client" || auth.ClientSecret != "legacy-secret" {
			t.Errorf("expected legacy client credentials, got %+v", auth)
		}
		if auth.CallbackURL != "http://localhost:3000/legacy-callback" || auth.Audience != "https://legacy-api" {
			t.Errorf("expected legacy callback/audience, got %+v", auth)
		}
	})

	t.Run("missing issuer is an error", func(t *testing.T) {
		setAllOIDCEnv(t, nil)
		_, err := NewAuthenticator(context.Background(), srv.Client())
		if err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER_URL") {
			t.Fatalf("expected missing issuer error, got %v", err)
		}
	})

	t.Run("missing client id is an error", func(t *testing.T) {
		setAllOIDCEnv(t, map[string]string{"OIDC_ISSUER_URL": srv.URL})
		_, err := NewAuthenticator(context.Background(), srv.Client())
		if err == nil || !strings.Contains(err.Error(), "OIDC_CLIENT_ID") {
			t.Fatalf("expected missing client id error, got %v", err)
		}
	})
}

func TestDiscoverErrorsAndNilHandling(t *testing.T) {
	if _, err := (&Authenticator{}).Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "issuer URL is not configured") {
		t.Fatalf("expected issuer URL error, got %v", err)
	}
	if _, err := (&Authenticator{}).EnsureDiscovery(context.Background()); err == nil {
		t.Fatal("expected EnsureDiscovery to fail without an issuer")
	}
	if got := (*Authenticator)(nil).JWKSURI(); got != "" {
		t.Errorf("expected empty JWKSURI for nil authenticator, got %q", got)
	}
	if got := (&Authenticator{}).JWKSURI(); got != "" {
		t.Errorf("expected empty JWKSURI before discovery, got %q", got)
	}

	tests := []struct {
		name        string
		status      int
		body        string
		wantErrPart string
	}{
		{
			name:        "non-200 status",
			status:      http.StatusInternalServerError,
			body:        "boom",
			wantErrPart: "discovery endpoint returned HTTP 500: boom",
		},
		{
			name:        "invalid JSON",
			status:      http.StatusOK,
			body:        "{not-json",
			wantErrPart: "invalid OIDC discovery JSON",
		},
		{
			name:        "missing required endpoints",
			status:      http.StatusOK,
			body:        `{"issuer":"https://idp.example.com","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token"}`,
			wantErrPart: "missing required endpoints",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			auth := &Authenticator{IssuerURL: srv.URL, HTTPClient: srv.Client()}
			if _, err := auth.Discover(context.Background()); err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrPart, err)
			}
		})
	}

	t.Run("network error", func(t *testing.T) {
		auth := &Authenticator{
			IssuerURL: "https://idp.example.com",
			HTTPClient: &http.Client{Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial failed")
			})},
		}
		if _, err := auth.Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "dial failed") {
			t.Fatalf("expected transport error, got %v", err)
		}
	})
}

func TestAuthorizationURLFallbacks(t *testing.T) {
	t.Run("falls back to issuer/authorize without discovery", func(t *testing.T) {
		auth := &Authenticator{
			IssuerURL:     "https://idp.example.com/realms/demo/",
			ClientID:      "cid",
			CallbackURL:   "http://localhost:3000/callback",
			Audience:      "https://api.example.com",
			RequiredScope: "read:messages",
		}
		raw := auth.AuthorizationURL("state-1")
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse URL: %v", err)
		}
		if u.Host != "idp.example.com" || u.Path != "/realms/demo/authorize" {
			t.Errorf("unexpected endpoint %q", raw)
		}
		q := u.Query()
		if q.Get("response_type") != "code" || q.Get("client_id") != "cid" || q.Get("state") != "state-1" {
			t.Errorf("unexpected basic params: %v", q)
		}
		if q.Get("redirect_uri") != "http://localhost:3000/callback" {
			t.Errorf("unexpected redirect_uri %q", q.Get("redirect_uri"))
		}
		if q.Get("scope") != "openid profile email read:messages" {
			t.Errorf("unexpected scope %q", q.Get("scope"))
		}
		if q.Get("audience") != "https://api.example.com" {
			t.Errorf("unexpected audience %q", q.Get("audience"))
		}
		if q.Get("nonce") != "" || q.Get("code_challenge") != "" || q.Get("code_challenge_method") != "" {
			t.Errorf("expected no nonce/PKCE params from AuthorizationURL, got %v", q)
		}
	})

	t.Run("preserves existing authorization endpoint query params", func(t *testing.T) {
		auth := &Authenticator{
			IssuerURL: "https://idp.example.com",
			ClientID:  "cid",
			Discovery: &OIDCDiscovery{AuthorizationEndpoint: "https://idp.example.com/authorize?tenant=abc"},
		}
		u, err := url.Parse(auth.AuthorizationURLWithOptions("s", "", LoginFlowOptions{}, ""))
		if err != nil {
			t.Fatalf("parse URL: %v", err)
		}
		if u.Query().Get("tenant") != "abc" || u.Query().Get("state") != "s" {
			t.Errorf("existing query params lost: %v", u.Query())
		}
	})

	t.Run("malformed discovered endpoint is returned unchanged", func(t *testing.T) {
		auth := &Authenticator{Discovery: &OIDCDiscovery{AuthorizationEndpoint: "://bad"}}
		if got := auth.AuthorizationURL("state"); got != "://bad" {
			t.Fatalf("expected malformed endpoint unchanged, got %q", got)
		}
	})

	t.Run("audience param none is case-insensitive", func(t *testing.T) {
		auth := &Authenticator{
			IssuerURL:     "https://idp.example.com",
			ClientID:      "cid",
			Audience:      "https://api.example.com",
			AudienceParam: "None",
		}
		u, _ := url.Parse(auth.AuthorizationURLWithOptions("s", "", LoginFlowOptions{}, ""))
		if u.Query().Get("audience") != "" {
			t.Errorf("expected no audience param when AudienceParam=None, got %v", u.Query())
		}
	})
}

func TestExchangeAndRefreshTokenRequests(t *testing.T) {
	var forms []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		forms = append(forms, r.PostForm)
		w.Header().Set("Content-Type", "application/json")
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken: "at-1", IDToken: "id-1", RefreshToken: "rt-1",
				TokenType: "Bearer", Scope: "openid", ExpiresIn: 3600,
			})
		case "refresh_token":
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken: "at-2", RefreshToken: "rt-2", ExpiresIn: 7200,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	newAuth := func() *Authenticator {
		return &Authenticator{
			IssuerURL:    srv.URL,
			ClientID:     "cid",
			ClientSecret: "csecret",
			CallbackURL:  "http://localhost:3000/callback",
			HTTPClient:   srv.Client(),
			Discovery:    &OIDCDiscovery{Issuer: srv.URL, TokenEndpoint: srv.URL + "/token"},
		}
	}

	t.Run("authorization_code exchange sends all required form fields", func(t *testing.T) {
		forms = nil
		tok, err := newAuth().ExchangeCode(context.Background(), "auth-code", "verifier-1")
		if err != nil {
			t.Fatalf("ExchangeCode: %v", err)
		}
		if tok.AccessToken != "at-1" || tok.IDToken != "id-1" || tok.RefreshToken != "rt-1" || tok.ExpiresIn != 3600 {
			t.Errorf("unexpected token response: %+v", tok)
		}
		if len(forms) != 1 {
			t.Fatalf("expected 1 token request, got %d", len(forms))
		}
		form := forms[0]
		if form.Get("grant_type") != "authorization_code" || form.Get("client_id") != "cid" ||
			form.Get("client_secret") != "csecret" || form.Get("code") != "auth-code" ||
			form.Get("redirect_uri") != "http://localhost:3000/callback" || form.Get("code_verifier") != "verifier-1" {
			t.Errorf("unexpected authorization_code form: %v", form)
		}
	})

	t.Run("refresh_token grant sends refresh token and optional scope", func(t *testing.T) {
		forms = nil
		tok, err := newAuth().RefreshTokens(context.Background(), "rt-old", "openid email")
		if err != nil {
			t.Fatalf("RefreshTokens: %v", err)
		}
		if tok.AccessToken != "at-2" || tok.RefreshToken != "rt-2" || tok.ExpiresIn != 7200 {
			t.Errorf("unexpected refresh token response: %+v", tok)
		}
		form := forms[0]
		if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "rt-old" ||
			form.Get("scope") != "openid email" || form.Get("client_id") != "cid" || form.Get("client_secret") != "csecret" {
			t.Errorf("unexpected refresh_token form: %v", form)
		}
	})

	t.Run("public client omits client_secret and optional scope", func(t *testing.T) {
		forms = nil
		auth := newAuth()
		auth.ClientSecret = ""
		auth.CallbackURL = ""
		if _, err := auth.RefreshTokens(context.Background(), "rt-old", ""); err != nil {
			t.Fatalf("RefreshTokens: %v", err)
		}
		form := forms[0]
		if _, ok := form["client_secret"]; ok {
			t.Errorf("client_secret must be omitted for public clients: %v", form)
		}
		if _, ok := form["scope"]; ok {
			t.Errorf("empty scope must be omitted: %v", form)
		}
	})
}

func TestTokenEndpointErrorHandling(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		body        string
		wantErrPart string
		wantOAuth   bool
	}{
		{
			name:        "OAuth error JSON with description",
			status:      http.StatusBadRequest,
			body:        `{"error":"invalid_grant","error_description":"Invalid authorization code"}`,
			wantErrPart: "invalid_grant: Invalid authorization code",
			wantOAuth:   true,
		},
		{
			name:        "OAuth error JSON without description",
			status:      http.StatusUnauthorized,
			body:        `{"error":"invalid_client"}`,
			wantErrPart: "invalid_client",
			wantOAuth:   true,
		},
		{
			name:        "non-JSON error response",
			status:      http.StatusInternalServerError,
			body:        "server exploded",
			wantErrPart: "token endpoint returned HTTP 500: server exploded",
		},
		{
			name:        "invalid success JSON",
			status:      http.StatusOK,
			body:        "{not-json",
			wantErrPart: "failed to parse token response JSON",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			auth := &Authenticator{
				ClientID:   "cid",
				HTTPClient: srv.Client(),
				Discovery:  &OIDCDiscovery{Issuer: srv.URL, TokenEndpoint: srv.URL + "/token"},
			}
			_, err := auth.ExchangeCode(context.Background(), "code", "")
			if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrPart, err)
			}
			var oauthErr *OAuthErrorResponse
			if gotOAuth := errors.As(err, &oauthErr); gotOAuth != tc.wantOAuth {
				t.Errorf("OAuthErrorResponse match = %v, want %v", gotOAuth, tc.wantOAuth)
			}
		})
	}

	t.Run("OAuthErrorResponse.Error formats missing fields", func(t *testing.T) {
		if got := (&OAuthErrorResponse{}).Error(); got != "oauth error" {
			t.Errorf("expected oauth error, got %q", got)
		}
		if got := (&OAuthErrorResponse{Code: "invalid_request"}).Error(); got != "invalid_request" {
			t.Errorf("expected code only, got %q", got)
		}
	})

	t.Run("transport error is returned", func(t *testing.T) {
		auth := &Authenticator{
			ClientID: "cid",
			HTTPClient: &http.Client{Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("network down")
			})},
			Discovery: &OIDCDiscovery{Issuer: "https://idp.example.com", TokenEndpoint: "https://idp.example.com/token"},
		}
		if _, err := auth.ExchangeCode(context.Background(), "code", ""); err == nil || !strings.Contains(err.Error(), "network down") {
			t.Fatalf("expected transport error, got %v", err)
		}
	})
}

func TestValidateIDTokenCases(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate second RSA key: %v", err)
	}
	const kid = "test-kid-1"
	const clientID = "client-123"

	jwksFail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		if jwksFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{rsaPublicToJWK(&rsaKey.PublicKey, kid)}})
	}))
	defer srv.Close()

	auth := &Authenticator{
		IssuerURL:  srv.URL,
		ClientID:   clientID,
		HTTPClient: srv.Client(),
		Discovery:  &OIDCDiscovery{Issuer: srv.URL, JWKSURI: srv.URL + "/jwks"},
	}

	now := time.Now()
	validClaims := func() map[string]any {
		return map[string]any{
			"iss": srv.URL,
			"sub": "user-1",
			"aud": clientID,
			"exp": now.Add(time.Hour).Unix(),
		}
	}

	if _, err := auth.ValidateIDToken(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "missing id_token") {
		t.Fatalf("expected missing id_token error, got %v", err)
	}

	t.Run("valid token returns claims", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, kid, validClaims())
		claims, err := auth.ValidateIDToken(context.Background(), tok)
		if err != nil {
			t.Fatalf("ValidateIDToken: %v", err)
		}
		if claims["sub"] != "user-1" {
			t.Errorf("unexpected claims: %v", claims)
		}
	})

	t.Run("audience array containing client id is accepted", func(t *testing.T) {
		claims := validClaims()
		claims["aud"] = []string{"https://other", clientID}
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err != nil {
			t.Fatalf("expected array audience to be accepted: %v", err)
		}
	})

	t.Run("issuer mismatch is rejected", func(t *testing.T) {
		claims := validClaims()
		claims["iss"] = "https://other-issuer.example.com"
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "id_token iss mismatch") {
			t.Fatalf("expected iss mismatch, got %v", err)
		}
	})

	t.Run("audience mismatch is rejected", func(t *testing.T) {
		claims := validClaims()
		claims["aud"] = "some-other-client"
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "id_token aud does not include client_id") {
			t.Fatalf("expected aud mismatch, got %v", err)
		}
	})

	t.Run("expired token is rejected", func(t *testing.T) {
		claims := validClaims()
		claims["exp"] = now.Add(-5 * time.Minute).Unix()
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "id_token is expired") {
			t.Fatalf("expected expired token error, got %v", err)
		}
	})

	t.Run("one minute clock skew is tolerated", func(t *testing.T) {
		claims := validClaims()
		claims["exp"] = now.Add(-30 * time.Second).Unix()
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err != nil {
			t.Fatalf("expected 30s-expired token to pass skew allowance: %v", err)
		}
	})

	t.Run("missing exp claim is accepted", func(t *testing.T) {
		claims := validClaims()
		delete(claims, "exp")
		tok := signTestRS256JWT(t, rsaKey, kid, claims)
		if _, err := auth.ValidateIDToken(context.Background(), tok); err != nil {
			t.Fatalf("expected token without exp to be accepted: %v", err)
		}
	})

	t.Run("invalid signature is rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, otherKey, kid, validClaims())
		if _, err := auth.ValidateIDToken(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "invalid id_token signature") {
			t.Fatalf("expected invalid signature error, got %v", err)
		}
	})

	t.Run("JWKS fetch failure is reported", func(t *testing.T) {
		jwksFail = true
		defer func() { jwksFail = false }()
		tok := signTestRS256JWT(t, rsaKey, kid, validClaims())
		if _, err := auth.ValidateIDToken(context.Background(), tok); err == nil || !strings.Contains(err.Error(), "fetch JWKS for ID token verification") {
			t.Fatalf("expected JWKS fetch error, got %v", err)
		}
	})
}

func TestFetchUserInfoCases(t *testing.T) {
	mode := "ok"
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/userinfo" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("denied"))
			return
		}
		switch mode {
		case "invalid":
			_, _ = w.Write([]byte("not-json"))
		case "error":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("denied"))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"u1","name":"Ada"}`))
		}
	}))
	defer srv.Close()

	auth := &Authenticator{
		IssuerURL:  srv.URL,
		HTTPClient: srv.Client(),
		Discovery:  &OIDCDiscovery{Issuer: srv.URL, UserInfoEndpoint: srv.URL + "/userinfo"},
	}

	t.Run("successful lookup", func(t *testing.T) {
		mode = "ok"
		claims, err := auth.FetchUserInfo(context.Background(), "good-token")
		if err != nil {
			t.Fatalf("FetchUserInfo: %v", err)
		}
		if claims["name"] != "Ada" {
			t.Errorf("unexpected claims: %v", claims)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		mode = "invalid"
		if _, err := auth.FetchUserInfo(context.Background(), "good-token"); err == nil || !strings.Contains(err.Error(), "failed to parse userinfo JSON") {
			t.Fatalf("expected invalid JSON error, got %v", err)
		}
	})

	t.Run("non-200 status", func(t *testing.T) {
		mode = "ok"
		if _, err := auth.FetchUserInfo(context.Background(), "bad-token"); err == nil || !strings.Contains(err.Error(), "userinfo endpoint returned HTTP 401") {
			t.Fatalf("expected 401 error, got %v", err)
		}
	})

	t.Run("provider without userinfo endpoint returns nil", func(t *testing.T) {
		requests = 0
		noUserInfo := &Authenticator{
			IssuerURL:  srv.URL,
			HTTPClient: srv.Client(),
			Discovery:  &OIDCDiscovery{Issuer: srv.URL},
		}
		claims, err := noUserInfo.FetchUserInfo(context.Background(), "good-token")
		if err != nil || claims != nil {
			t.Fatalf("expected (nil, nil), got (%v, %v)", claims, err)
		}
		if requests != 0 {
			t.Errorf("expected no HTTP request without userinfo_endpoint, got %d", requests)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		broken := &Authenticator{
			HTTPClient: &http.Client{Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("connection reset")
			})},
			Discovery: &OIDCDiscovery{Issuer: srv.URL, UserInfoEndpoint: srv.URL + "/userinfo"},
		}
		if _, err := broken.FetchUserInfo(context.Background(), "good-token"); err == nil || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("expected transport error, got %v", err)
		}
	})
}

func TestLogoutURLCases(t *testing.T) {
	t.Run("discovered end_session_endpoint with existing query params", func(t *testing.T) {
		auth := &Authenticator{
			ClientID:  "client-123",
			Discovery: &OIDCDiscovery{EndSessionEndpoint: "https://idp.example.com/logout?tenant=abc"},
		}
		raw := auth.LogoutURL("http://localhost:3000/", "id-token-1")
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse logout URL: %v", err)
		}
		if u.Host != "idp.example.com" || u.Path != "/logout" {
			t.Errorf("unexpected logout endpoint %q", raw)
		}
		q := u.Query()
		if q.Get("tenant") != "abc" || q.Get("post_logout_redirect_uri") != "http://localhost:3000/" ||
			q.Get("client_id") != "client-123" || q.Get("id_token_hint") != "id-token-1" {
			t.Errorf("unexpected logout params: %v", q)
		}
	})

	t.Run("override beats discovered endpoint", func(t *testing.T) {
		auth := &Authenticator{
			ClientID:       "client-123",
			LogoutEndpoint: "https://override.example.com/bye",
			Discovery:      &OIDCDiscovery{EndSessionEndpoint: "https://idp.example.com/logout"},
		}
		raw := auth.LogoutURL("http://localhost:3000/", "")
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse logout URL: %v", err)
		}
		if u.Host != "override.example.com" || u.Path != "/bye" {
			t.Errorf("expected override endpoint, got %q", raw)
		}
		if u.Query().Get("id_token_hint") != "" {
			t.Errorf("expected no id_token_hint when empty, got %q", u.Query().Get("id_token_hint"))
		}
	})

	t.Run("Auth0 v2/logout fallback", func(t *testing.T) {
		auth := &Authenticator{IssuerURL: "https://tenant.auth0.com/", ClientID: "client-123"}
		raw := auth.LogoutURL("http://localhost:3000/", "id-token-1")
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse logout URL: %v", err)
		}
		if u.Host != "tenant.auth0.com" || u.Path != "/v2/logout" {
			t.Errorf("expected Auth0 /v2/logout, got %q", raw)
		}
		if u.Query().Get("returnTo") != "http://localhost:3000/" || u.Query().Get("client_id") != "client-123" {
			t.Errorf("unexpected Auth0 logout params: %v", u.Query())
		}
	})

	t.Run("no endpoint and non-Auth0 host returns returnTo", func(t *testing.T) {
		auth := &Authenticator{IssuerURL: "https://idp.example.com/", ClientID: "client-123"}
		if got := auth.LogoutURL("http://localhost:3000/", "id-token-1"); got != "http://localhost:3000/" {
			t.Fatalf("expected returnTo unchanged, got %q", got)
		}
	})

	t.Run("malformed endpoint returns returnTo", func(t *testing.T) {
		auth := &Authenticator{LogoutEndpoint: "://bad", ClientID: "client-123"}
		if got := auth.LogoutURL("http://localhost:3000/", ""); got != "http://localhost:3000/" {
			t.Fatalf("expected returnTo unchanged for malformed endpoint, got %q", got)
		}
	})
}

func TestProviderHostCases(t *testing.T) {
	if got := (*Authenticator)(nil).ProviderHost(); got != "" {
		t.Errorf("nil authenticator should have empty host, got %q", got)
	}
	if got := (&Authenticator{}).ProviderHost(); got != "" {
		t.Errorf("empty issuer should have empty host, got %q", got)
	}
	if got := (&Authenticator{IssuerURL: "https://idp.example.com:8443/realms/demo"}).ProviderHost(); got != "idp.example.com:8443" {
		t.Errorf("unexpected host %q", got)
	}
	if got := (&Authenticator{IssuerURL: "://bad"}).ProviderHost(); got != "://bad" {
		t.Errorf("expected unparsable issuer returned as-is, got %q", got)
	}
}

func TestTokenResponseExpiresAt(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := (&TokenResponse{ExpiresIn: 3600}).ExpiresAt(now); !got.Equal(now.Add(time.Hour)) {
		t.Errorf("unexpected expiry %v", got)
	}
	if got := (&TokenResponse{}).ExpiresAt(now); !got.IsZero() {
		t.Errorf("expected zero time for missing expires_in, got %v", got)
	}
	if got := (&TokenResponse{ExpiresIn: -10}).ExpiresAt(now); !got.IsZero() {
		t.Errorf("expected zero time for negative expires_in, got %v", got)
	}
	if got := (*TokenResponse)(nil).ExpiresAt(now); !got.IsZero() {
		t.Errorf("expected zero time for nil response, got %v", got)
	}
}
