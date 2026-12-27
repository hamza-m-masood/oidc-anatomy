package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func setupRootTest(t *testing.T) {
	t.Helper()
	store = sessions.NewCookieStore([]byte("test-session-secret-32-bytes-long!"))
	sessionVault = NewSessionVault()
	var err error
	templates, err = template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
}

func newRequestWithSessionValues(t *testing.T, method, target string, values map[interface{}]interface{}) *http.Request {
	t.Helper()
	rec := httptest.NewRecorder()
	seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
	session, err := store.Get(seedReq, sessionCookieName)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	for k, v := range values {
		session.Values[k] = v
	}
	if err := session.Save(seedReq, rec); err != nil {
		t.Fatalf("save session: %v", err)
	}
	req := httptest.NewRequest(method, target, nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

func authenticatedRequestWithVault(t *testing.T, method, target string, sd *SessionData) (*http.Request, string) {
	t.Helper()
	sid, err := sessionVault.PutSession(sd)
	if err != nil {
		t.Fatalf("PutSession: %v", err)
	}
	req := newRequestWithSessionValues(t, method, target, map[interface{}]interface{}{
		"profile": map[string]interface{}{"name": "Ada"},
		"sid":     sid,
	})
	return req, sid
}

func decodeJSONBody(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("invalid JSON response %q: %v", string(body), err)
	}
	return payload
}

func TestHomeHandlerExtras(t *testing.T) {
	setupRootTest(t)

	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com/realms/demo",
		RequiredScope: "custom:scope",
		Audience:      "https://api.example.com",
		Discovery:     &OIDCDiscovery{Issuer: "https://idp.example.com/realms/demo"},
	}

	t.Run("anonymous renders home with configured provider details", func(t *testing.T) {
		w := httptest.NewRecorder()
		HomeHandler(auth).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		body := w.Body.String()
		for _, want := range []string{"custom:scope", "idp.example.com", "flow-url-preview"} {
			if !strings.Contains(body, want) {
				t.Errorf("home page missing %q", want)
			}
		}
	})

	t.Run("uses env defaults when authenticator is nil", func(t *testing.T) {
		t.Setenv("API_REQUIRED_SCOPE", "env:scope")
		t.Setenv("OIDC_AUDIENCE", "https://env-api.example.com")
		t.Setenv("AUTH0_AUDIENCE", "")
		w := httptest.NewRecorder()
		HomeHandler(nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if !strings.Contains(w.Body.String(), "env:scope") {
			t.Errorf("home page should show env scope, got: %s", w.Body.String()[:min(len(w.Body.String()), 200)])
		}
	})

	t.Run("non-root paths 404", func(t *testing.T) {
		w := httptest.NewRecorder()
		HomeHandler(auth).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", w.Code)
		}
	})

	t.Run("signed-in visitor redirects to profile", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodGet, "/", "")
		w := httptest.NewRecorder()
		HomeHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/user" {
			t.Fatalf("expected 303 -> /user, got %d %q", w.Code, w.Header().Get("Location"))
		}
	})
}

func TestUserAndLabHandlers(t *testing.T) {
	setupRootTest(t)
	t.Setenv("API_BASE_URL", "")
	t.Setenv("API_PORT", "")
	t.Setenv("OBSERVER_URL", "")

	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com/realms/demo",
		RequiredScope: "read:messages",
		Audience:      "https://api.example.com",
		Discovery:     &OIDCDiscovery{Issuer: "https://idp.example.com/realms/demo"},
	}

	t.Run("unauthenticated redirects to home", func(t *testing.T) {
		for _, tc := range []struct {
			path    string
			handler http.HandlerFunc
		}{
			{"/user", UserHandler(auth)},
			{"/lab", LabHandler(auth)},
		} {
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
				t.Errorf("%s: expected 303 -> /, got %d %q", tc.path, w.Code, w.Header().Get("Location"))
			}
		}
	})

	t.Run("profile page renders session claims and config", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodGet, "/user", "")
		w := httptest.NewRecorder()
		UserHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		body := w.Body.String()
		for _, want := range []string{"Hello, Demo User", `href="/lab"`, "https://api.example.com", "read:messages", "http://localhost:8080", "idp.example.com"} {
			if !strings.Contains(body, want) {
				t.Errorf("user page missing %q", want)
			}
		}
	})

	t.Run("lab page renders the lab panel", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodGet, "/lab", "")
		w := httptest.NewRecorder()
		LabHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if !strings.Contains(w.Body.String(), "pane-session-tokens") {
			t.Error("lab page missing session tokens pane")
		}
	})

	t.Run("nil authenticator uses env settings", func(t *testing.T) {
		t.Setenv("API_REQUIRED_SCOPE", "env:scope")
		t.Setenv("OIDC_AUDIENCE", "https://env-api.example.com")
		t.Setenv("AUTH0_AUDIENCE", "")
		req := newAuthenticatedRequest(t, http.MethodGet, "/user", "")
		w := httptest.NewRecorder()
		UserHandler(nil).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "env:scope") || !strings.Contains(body, "https://env-api.example.com") {
			t.Error("user page did not fall back to env settings")
		}
	})
}

func TestRandomFlowValue(t *testing.T) {
	expected, sent, err := randomFlowValue(false)
	if err != nil {
		t.Fatalf("randomFlowValue(false): %v", err)
	}
	if expected == "" || sent != expected {
		t.Errorf("unbroken value should be sent unchanged: expected=%q sent=%q", expected, sent)
	}

	expected, sent, err = randomFlowValue(true)
	if err != nil {
		t.Fatalf("randomFlowValue(true): %v", err)
	}
	if !strings.HasPrefix(sent, "tampered-") || sent != "tampered-"+expected[:12] {
		t.Errorf("unexpected tampered value: expected=%q sent=%q", expected, sent)
	}
}

func TestCallbackMissingCode(t *testing.T) {
	setupRootTest(t)
	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com/realms/demo",
		ClientID:      "cid",
		CallbackURL:   "http://localhost:3000/callback",
		RequiredScope: "read:messages",
		Discovery: &OIDCDiscovery{
			Issuer:                "https://idp.example.com/realms/demo",
			AuthorizationEndpoint: "https://idp.example.com/realms/demo/authorize",
		},
	}

	loginRec := httptest.NewRecorder()
	LoginHandler(auth).ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 from /login, got %d", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	state := loc.Query().Get("state")

	cbReq := httptest.NewRequest(http.MethodGet, "/callback?state="+url.QueryEscape(state), nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	CallbackHandler(auth).ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing code, got %d", cbRec.Code)
	}
	body := cbRec.Body.String()
	if !strings.Contains(body, "missing_code") || !strings.Contains(body, "Missing Authorization Code") {
		t.Errorf("expected missing-code error page, got: %s", body[:min(len(body), 300)])
	}
}

func TestLogoutHandlerCases(t *testing.T) {
	setupRootTest(t)

	auth := &Authenticator{
		ClientID:  "client-123",
		Discovery: &OIDCDiscovery{Issuer: "https://idp.example.com", EndSessionEndpoint: "https://idp.example.com/logout"},
	}

	t.Run("anonymous logout redirects to end_session_endpoint and clears cookie", func(t *testing.T) {
		w := httptest.NewRecorder()
		LogoutHandler(auth).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost:3000/logout", nil))
		if w.Code != http.StatusTemporaryRedirect {
			t.Fatalf("expected 307, got %d", w.Code)
		}
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		if loc.Path != "/logout" || loc.Query().Get("post_logout_redirect_uri") != "http://localhost:3000" {
			t.Errorf("unexpected logout redirect: %s", loc)
		}
		if loc.Query().Get("id_token_hint") != "" {
			t.Errorf("unexpected id_token_hint: %q", loc.Query().Get("id_token_hint"))
		}
		if !strings.Contains(w.Header().Get("Set-Cookie"), sessionCookieName+"=") {
			t.Errorf("expected session cookie to be cleared, headers: %v", w.Header())
		}
	})

	t.Run("signed-in logout passes id_token_hint and purges vault", func(t *testing.T) {
		req, sid := authenticatedRequestWithVault(t, http.MethodGet, "/logout", &SessionData{IDToken: "id-token-123"})
		w := httptest.NewRecorder()
		LogoutHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusTemporaryRedirect {
			t.Fatalf("expected 307, got %d", w.Code)
		}
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		if loc.Query().Get("id_token_hint") != "id-token-123" {
			t.Errorf("expected id_token_hint passed through, got %q", loc.Query().Get("id_token_hint"))
		}
		if _, ok := sessionVault.GetSession(sid); ok {
			t.Error("expected logout to delete the vault session")
		}
	})

	t.Run("nil authenticator redirects back to the request host", func(t *testing.T) {
		w := httptest.NewRecorder()
		LogoutHandler(nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost:3000/logout", nil))
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "http://localhost:3000" {
			t.Fatalf("expected 307 -> http://localhost:3000, got %d %q", w.Code, w.Header().Get("Location"))
		}
	})

	t.Run("TLS request uses https returnTo", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://localhost:3000/logout", nil)
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		LogoutHandler(nil).ServeHTTP(w, req)
		if w.Header().Get("Location") != "https://localhost:3000" {
			t.Fatalf("expected https returnTo, got %q", w.Header().Get("Location"))
		}
	})
}

func TestSessionTokensHandlerExtras(t *testing.T) {
	setupRootTest(t)
	recorder := traffic.NewTrafficRecorder(10)
	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com",
		RequiredScope: "custom:scope",
		Audience:      "https://api.example.com",
		Discovery:     &OIDCDiscovery{Issuer: "https://idp.example.com", JWKSURI: "https://idp.example.com/jwks"},
	}
	handler := SessionTokensHandler(auth, recorder)

	t.Run("rejects non-GET", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/session/tokens", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("expected no-store, got %q", w.Header().Get("Cache-Control"))
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "method_not_allowed" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("rejects anonymous requests", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/session/tokens", nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "not_authenticated" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("signed in without vault entry is 404", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodGet, "/session/tokens", "")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "session_expired" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("returns session, scope, audience and captured JWKS entry", func(t *testing.T) {
		recorder.Upsert(traffic.TrafficEntry{
			ID: 42, Completed: true, StatusCode: http.StatusOK,
			Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: testJWKSJSON(t, "kid-1"),
		})
		req, _ := authenticatedRequestWithVault(t, http.MethodGet, "/session/tokens", &SessionData{AccessToken: "at-1", RefreshToken: "rt-1"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
		var payload struct {
			Session       *SessionData `json:"session"`
			RequiredScope string       `json:"required_scope"`
			DefaultAud    string       `json:"default_aud"`
			JWKSEntryID   int64        `json:"jwks_entry_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if payload.Session == nil || payload.Session.AccessToken != "at-1" || payload.Session.RefreshToken != "rt-1" {
			t.Errorf("unexpected session payload: %+v", payload.Session)
		}
		if payload.RequiredScope != "custom:scope" || payload.DefaultAud != "https://api.example.com" || payload.JWKSEntryID != 42 {
			t.Errorf("unexpected metadata: %+v", payload)
		}
	})

	t.Run("empty authenticator audience falls back to env", func(t *testing.T) {
		t.Setenv("OIDC_AUDIENCE", "https://env-api.example.com")
		t.Setenv("AUTH0_AUDIENCE", "")
		authNoAud := &Authenticator{
			RequiredScope: "custom:scope",
			Discovery:     &OIDCDiscovery{Issuer: "https://idp.example.com", JWKSURI: "https://idp.example.com/jwks"},
		}
		req, _ := authenticatedRequestWithVault(t, http.MethodGet, "/session/tokens", &SessionData{AccessToken: "at-1"})
		w := httptest.NewRecorder()
		SessionTokensHandler(authNoAud, recorder).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["default_aud"]; got != "https://env-api.example.com" {
			t.Errorf("expected env audience fallback, got %v", got)
		}
	})
}

func TestRefreshTokenHandlerExtras(t *testing.T) {
	setupRootTest(t)
	handler := RefreshTokenHandler(&Authenticator{})

	t.Run("rejects non-POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth/refresh", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "method_not_allowed" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("rejects anonymous requests", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/oauth/refresh", nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("missing vault session", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/oauth/refresh", "")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "missing_session_tokens" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("session without refresh token", func(t *testing.T) {
		req, _ := authenticatedRequestWithVault(t, http.MethodPost, "/oauth/refresh", &SessionData{AccessToken: "at-1"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "no_refresh_token" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("provider rejection becomes 502 refresh_failed", func(t *testing.T) {
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token expired"}`))
		}))
		defer idp.Close()
		auth := &Authenticator{
			HTTPClient: idp.Client(),
			Discovery:  &OIDCDiscovery{Issuer: idp.URL, TokenEndpoint: idp.URL + "/token"},
		}
		req, sid := authenticatedRequestWithVault(t, http.MethodPost, "/oauth/refresh", &SessionData{RefreshToken: "rt-1"})
		w := httptest.NewRecorder()
		RefreshTokenHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d (body: %s)", w.Code, w.Body.String())
		}
		payload := decodeJSONBody(t, w.Body.Bytes())
		if payload["error"] != "refresh_failed" || !strings.Contains(payload["message"].(string), "refresh token expired") {
			t.Errorf("unexpected error payload: %v", payload)
		}
		if sd, ok := sessionVault.GetSession(sid); !ok || sd.RefreshCount != 0 {
			t.Errorf("failed refresh must not mutate the session: %+v", sd)
		}
	})
}

func TestReplayAuthCodeHandlerExtras(t *testing.T) {
	setupRootTest(t)

	t.Run("rejects non-POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		ReplayAuthCodeHandler(&Authenticator{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth/replay-code", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
	})

	t.Run("rejects anonymous requests", func(t *testing.T) {
		w := httptest.NewRecorder()
		ReplayAuthCodeHandler(&Authenticator{}).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/oauth/replay-code", nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("signed in without recorded auth code", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/oauth/replay-code", "")
		w := httptest.NewRecorder()
		ReplayAuthCodeHandler(&Authenticator{}).ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "no_auth_code" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("provider accepting a replay is reported as unexpected", func(t *testing.T) {
		var gotForm url.Values
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			gotForm = r.PostForm
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
		}))
		defer idp.Close()
		auth := &Authenticator{
			ClientID:   "cid",
			HTTPClient: idp.Client(),
			Discovery:  &OIDCDiscovery{Issuer: idp.URL, TokenEndpoint: idp.URL + "/token"},
		}
		req, _ := authenticatedRequestWithVault(t, http.MethodPost, "/oauth/replay-code", &SessionData{
			LastAuthCode: "code-1",
			FlowOptions:  LoginFlowOptions{PKCE: false},
		})
		w := httptest.NewRecorder()
		ReplayAuthCodeHandler(auth).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 wrapper, got %d", w.Code)
		}
		payload := decodeJSONBody(t, w.Body.Bytes())
		if payload["rejected"] != false || payload["status_code"] != float64(http.StatusOK) {
			t.Errorf("unexpected replay response: %v", payload)
		}
		if gotForm.Get("code") != "code-1" {
			t.Errorf("expected code-1 in replay form, got %v", gotForm)
		}
		if _, ok := gotForm["code_verifier"]; ok {
			t.Errorf("non-PKCE replay must not send code_verifier: %v", gotForm)
		}
	})
}

func TestVerifyJWTHandlerExtras(t *testing.T) {
	setupRootTest(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	const kid = "test-kid-1"
	jwksJSON := testJWKSJSONFromKey(t, &rsaKey.PublicKey, kid)

	recorder := traffic.NewTrafficRecorder(10)
	recorder.Upsert(traffic.TrafficEntry{
		ID: 11, Completed: true, StatusCode: http.StatusOK,
		Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: jwksJSON,
	})
	auth := &Authenticator{
		IssuerURL:  "https://idp.example.com",
		ClientID:   "cid",
		Discovery:  &OIDCDiscovery{Issuer: "https://idp.example.com", JWKSURI: "https://idp.example.com/jwks"},
		HTTPClient: http.DefaultClient,
	}
	handler := VerifyJWTHandler(auth, recorder)

	accessToken := signTestRS256JWT(t, rsaKey, kid, map[string]any{"sub": "user-1", "exp": time.Now().Add(time.Hour).Unix()})
	idToken := signTestRS256JWT(t, rsaKey, kid, map[string]any{"sub": "user-1", "aud": "cid", "exp": time.Now().Add(time.Hour).Unix()})

	t.Run("rejects non-POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/jwt/verify", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
	})

	t.Run("rejects invalid JSON body", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/jwt/verify", strings.NewReader("{")))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "invalid_json" {
			t.Errorf("unexpected error %v", got)
		}
	})

	for _, tc := range []struct {
		name  string
		which string
		token string
	}{
		{"access_token", "access_token", accessToken},
		{"id_token", "id_token", idToken},
	} {
		t.Run("which resolves "+tc.name, func(t *testing.T) {
			req, _ := authenticatedRequestWithVault(t, http.MethodPost, "/jwt/verify", &SessionData{
				AccessToken: accessToken,
				IDToken:     idToken,
			})
			req.Body = io.NopCloser(bytes.NewReader([]byte(`{"which":"` + tc.which + `"}`)))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
			}
			var res JWTVerificationResult
			if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
				t.Fatalf("decode result: %v", err)
			}
			if !res.Valid || res.JWKSEntryID != 11 || res.KID != kid || res.Alg != "RS256" {
				t.Errorf("unexpected verification result: %+v", res)
			}
		})
	}

	t.Run("unknown which leaves token empty", func(t *testing.T) {
		req, _ := authenticatedRequestWithVault(t, http.MethodPost, "/jwt/verify", &SessionData{AccessToken: accessToken})
		req.Body = io.NopCloser(strings.NewReader(`{"which":"refresh_token"}`))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		var res JWTVerificationResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode result: %v", err)
		}
		if res.Valid || res.Reason != "No token provided." {
			t.Errorf("expected no-token result, got %+v", res)
		}
	})

	t.Run("on-demand JWKS fetch failure is 502", func(t *testing.T) {
		jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer jwksSrv.Close()
		failingAuth := &Authenticator{
			Discovery:  &OIDCDiscovery{Issuer: jwksSrv.URL, JWKSURI: jwksSrv.URL + "/jwks"},
			HTTPClient: jwksSrv.Client(),
		}
		req := httptest.NewRequest(http.MethodPost, "/jwt/verify", strings.NewReader(`{"token":"`+accessToken+`"}`))
		w := httptest.NewRecorder()
		VerifyJWTHandler(failingAuth, traffic.NewTrafficRecorder(5)).ServeHTTP(w, req)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d (body: %s)", w.Code, w.Body.String())
		}
		var res JWTVerificationResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode result: %v", err)
		}
		if res.Valid || !strings.Contains(res.Reason, "Failed to fetch JWKS") {
			t.Errorf("unexpected result: %+v", res)
		}
	})

	t.Run("on-demand JWKS fetch succeeds without recorded entry", func(t *testing.T) {
		jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(jwksJSON))
		}))
		defer jwksSrv.Close()
		freshAuth := &Authenticator{
			Discovery:  &OIDCDiscovery{Issuer: jwksSrv.URL, JWKSURI: jwksSrv.URL + "/jwks"},
			HTTPClient: jwksSrv.Client(),
		}
		req := httptest.NewRequest(http.MethodPost, "/jwt/verify", strings.NewReader(`{"token":"`+accessToken+`"}`))
		w := httptest.NewRecorder()
		VerifyJWTHandler(freshAuth, traffic.NewTrafficRecorder(5)).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
		var res JWTVerificationResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode result: %v", err)
		}
		if !res.Valid || res.JWKSEntryID != 0 {
			t.Errorf("expected valid result without captured entry id, got %+v", res)
		}
	})
}

func testJWKSJSONFromKey(t *testing.T, pub *rsa.PublicKey, kid string) string {
	t.Helper()
	raw, err := json.Marshal(JWKS{Keys: []JWK{rsaPublicToJWK(pub, kid)}})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return string(raw)
}

type failingReadCloser struct{}

func (failingReadCloser) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (failingReadCloser) Close() error             { return nil }

func TestCallAPIHandlerExtras(t *testing.T) {
	setupRootTest(t)

	t.Run("rejects non-POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		NewCallAPIHandler("http://127.0.0.1:1", http.DefaultClient).ServeHTTP(
			w, httptest.NewRequest(http.MethodGet, "/call-api?target=public", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
	})

	t.Run("missing access token in session", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=private", "")
		w := httptest.NewRecorder()
		NewCallAPIHandler("http://127.0.0.1:1", http.DefaultClient).ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "missing_session_token" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("unreachable API returns 502", func(t *testing.T) {
		dead := httptest.NewServer(http.NotFoundHandler())
		deadURL := dead.URL
		dead.Close()
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=private", "at-1")
		w := httptest.NewRecorder()
		NewCallAPIHandler(deadURL, &http.Client{Timeout: time.Second}).ServeHTTP(w, req)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d (body: %s)", w.Code, w.Body.String())
		}
		payload := decodeJSONBody(t, w.Body.Bytes())
		if payload["error"] != "api_unreachable" || !strings.Contains(payload["message"].(string), deadURL) {
			t.Errorf("unexpected error payload: %v", payload)
		}
		requestInfo, _ := payload["request"].(map[string]any)
		if requestInfo["token_mode"] != "session_access_token" || requestInfo["url"] != deadURL+"/api/private" {
			t.Errorf("unexpected request info: %v", requestInfo)
		}
	})

	t.Run("unparsable API URL returns 500 request_build_failed", func(t *testing.T) {
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=public", "at-1")
		w := httptest.NewRecorder()
		NewCallAPIHandler("http://bad\nhost", http.DefaultClient).ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d (body: %s)", w.Code, w.Body.String())
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "request_build_failed" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("response body read failure returns 502", func(t *testing.T) {
		client := &http.Client{Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       failingReadCloser{},
			}, nil
		})}
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=public", "at-1")
		w := httptest.NewRecorder()
		NewCallAPIHandler("http://api.example.com", client).ServeHTTP(w, req)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", w.Code)
		}
		if got := decodeJSONBody(t, w.Body.Bytes())["error"]; got != "read_failed" {
			t.Errorf("unexpected error %v", got)
		}
	})

	t.Run("plain text upstream response is returned as a string", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/public" {
				t.Errorf("unexpected upstream path %q", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("plain text body"))
		}))
		defer upstream.Close()
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=public", "at-1")
		w := httptest.NewRecorder()
		NewCallAPIHandler(upstream.URL, upstream.Client()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		payload := decodeJSONBody(t, w.Body.Bytes())
		if payload["body"] != "plain text body" || payload["status_code"] != float64(http.StatusOK) {
			t.Errorf("unexpected payload: %v", payload)
		}
		requestInfo, _ := payload["request"].(map[string]any)
		if requestInfo["token_mode"] != "none" {
			t.Errorf("unexpected request info: %v", requestInfo)
		}
	})

	t.Run("CallAPIHandler wrapper uses API_BASE_URL", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"message":"from wrapper"}`))
		}))
		defer upstream.Close()
		t.Setenv("API_BASE_URL", upstream.URL)
		req := newAuthenticatedRequest(t, http.MethodPost, "/call-api?target=public", "at-1")
		w := httptest.NewRecorder()
		CallAPIHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
		}
		payload := decodeJSONBody(t, w.Body.Bytes())
		if payload["status_code"] != float64(http.StatusOK) {
			t.Errorf("unexpected payload: %v", payload)
		}
	})
}

func TestConfigHelpers(t *testing.T) {
	t.Run("apiBaseURL", func(t *testing.T) {
		t.Setenv("API_BASE_URL", "http://api.example.com/")
		if got := apiBaseURL(); got != "http://api.example.com" {
			t.Errorf("unexpected API_BASE_URL result %q", got)
		}
		t.Setenv("API_BASE_URL", "")
		t.Setenv("API_PORT", "9090")
		if got := apiBaseURL(); got != "http://localhost:9090" {
			t.Errorf("unexpected API_PORT result %q", got)
		}
		t.Setenv("API_PORT", "")
		if got := apiBaseURL(); got != "http://localhost:8080" {
			t.Errorf("unexpected default API base URL %q", got)
		}
	})

	t.Run("observerURL", func(t *testing.T) {
		t.Setenv("OBSERVER_URL", " http://localhost:4000/ ")
		if got := observerURL(); got != "http://localhost:4000" {
			t.Errorf("unexpected observer URL %q", got)
		}
		t.Setenv("OBSERVER_URL", "")
		if got := observerURL(); got != "" {
			t.Errorf("expected empty observer URL, got %q", got)
		}
	})

	t.Run("apiRequiredScope", func(t *testing.T) {
		t.Setenv("API_REQUIRED_SCOPE", "")
		if got := apiRequiredScope(); got != "read:messages" {
			t.Errorf("unexpected default scope %q", got)
		}
		t.Setenv("API_REQUIRED_SCOPE", "custom:scope")
		if got := apiRequiredScope(); got != "custom:scope" {
			t.Errorf("unexpected env scope %q", got)
		}
		if got := requiredScopeFor(&Authenticator{RequiredScope: "auth:scope"}); got != "auth:scope" {
			t.Errorf("expected authenticator scope to win, got %q", got)
		}
		if got := requiredScopeFor(&Authenticator{}); got != "custom:scope" {
			t.Errorf("expected env fallback scope, got %q", got)
		}
		if got := requiredScopeFor(nil); got != "custom:scope" {
			t.Errorf("expected env fallback for nil auth, got %q", got)
		}
	})

	t.Run("audienceFor and providerHostFor", func(t *testing.T) {
		t.Setenv("OIDC_AUDIENCE", "https://oidc-api.example.com")
		t.Setenv("AUTH0_AUDIENCE", "https://auth0-api.example.com")
		if got := audienceFor(&Authenticator{Audience: "https://auth-api.example.com"}); got != "https://auth-api.example.com" {
			t.Errorf("expected authenticator audience, got %q", got)
		}
		if got := audienceFor(&Authenticator{}); got != "" {
			t.Errorf("expected empty authenticator audience to stay empty, got %q", got)
		}
		if got := audienceFor(nil); got != "https://oidc-api.example.com" {
			t.Errorf("expected env audience, got %q", got)
		}
		t.Setenv("OIDC_AUDIENCE", "")
		if got := audienceFor(nil); got != "https://auth0-api.example.com" {
			t.Errorf("expected legacy audience fallback, got %q", got)
		}
		if got := providerHostFor(nil); got != "" {
			t.Errorf("expected empty provider host for nil auth, got %q", got)
		}
		if got := providerHostFor(&Authenticator{IssuerURL: "https://idp.example.com/realms/demo"}); got != "idp.example.com" {
			t.Errorf("unexpected provider host %q", got)
		}
	})
}
