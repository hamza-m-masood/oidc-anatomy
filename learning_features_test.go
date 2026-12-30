package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payloadJSON, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := h + "." + p
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signTestES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payloadJSON, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := h + "." + p
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaPublicToJWK(pub *rsa.PublicKey, kid string) JWK {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return JWK{
		KTY: "RSA",
		KID: kid,
		Use: "sig",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func ecPublicToJWK(pub *ecdsa.PublicKey, kid string) JWK {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	x := make([]byte, byteLen)
	y := make([]byte, byteLen)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return JWK{
		KTY: "EC",
		KID: kid,
		Use: "sig",
		Alg: "ES256",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(x),
		Y:   base64.RawURLEncoding.EncodeToString(y),
	}
}

func TestPKCEGenerationAndAuthorizationURL(t *testing.T) {
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE failed: %v", err)
	}
	if len(verifier) < 43 {
		t.Fatalf("expected RFC 7636 verifier length >= 43, got %d", len(verifier))
	}
	sum := sha256.Sum256([]byte(verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if challenge != wantChallenge {
		t.Fatalf("challenge mismatch: got %q, want %q", challenge, wantChallenge)
	}

	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com/realms/demo",
		ClientID:      "cid-123",
		CallbackURL:   "http://localhost:3000/callback",
		Audience:      "https://api.example.com",
		AudienceParam: "audience",
		RequiredScope: "read:messages",
		Discovery: &OIDCDiscovery{
			Issuer:                "https://idp.example.com/realms/demo",
			AuthorizationEndpoint: "https://idp.example.com/realms/demo/protocol/openid-connect/auth",
		},
	}

	t.Run("PKCE + offline_access + audience", func(t *testing.T) {
		raw := auth.AuthorizationURLWithOptions("state-1", "nonce-1", LoginFlowOptions{
			PKCE:          true,
			OfflineAccess: true,
		}, challenge)
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		if u.Path != "/realms/demo/protocol/openid-connect/auth" {
			t.Errorf("expected discovered authorization_endpoint path, got %q", u.Path)
		}
		q := u.Query()
		if q.Get("code_challenge") != challenge || q.Get("code_challenge_method") != "S256" {
			t.Errorf("missing PKCE params: %v", q)
		}
		if q.Get("nonce") != "nonce-1" {
			t.Errorf("expected nonce on the authorize URL, got %q", q.Get("nonce"))
		}
		if q.Get("audience") != "https://api.example.com" {
			t.Errorf("expected audience, got %q", q.Get("audience"))
		}
		scope := q.Get("scope")
		if !strings.Contains(scope, "offline_access") || !strings.Contains(scope, "read:messages") {
			t.Errorf("expected offline_access and read:messages in scope %q", scope)
		}
	})

	t.Run("RFC 8707 resource param and audience_param=none", func(t *testing.T) {
		authRes := &Authenticator{
			IssuerURL:     auth.IssuerURL,
			ClientID:      auth.ClientID,
			CallbackURL:   auth.CallbackURL,
			Audience:      auth.Audience,
			AudienceParam: "resource",
			RequiredScope: auth.RequiredScope,
			Discovery:     auth.Discovery,
		}
		uRes, _ := url.Parse(authRes.AuthorizationURLWithOptions("s-res", "", LoginFlowOptions{}, ""))
		if uRes.Query().Get("resource") != "https://api.example.com" || uRes.Query().Get("audience") != "" {
			t.Errorf("expected resource param instead of audience: %v", uRes.Query())
		}

		authNone := &Authenticator{
			IssuerURL:     auth.IssuerURL,
			ClientID:      auth.ClientID,
			CallbackURL:   auth.CallbackURL,
			Audience:      auth.Audience,
			AudienceParam: "none",
			RequiredScope: auth.RequiredScope,
			Discovery:     auth.Discovery,
		}
		uNone, _ := url.Parse(authNone.AuthorizationURLWithOptions("s-none", "", LoginFlowOptions{}, ""))
		if uNone.Query().Get("audience") != "" || uNone.Query().Get("resource") != "" {
			t.Errorf("expected no audience/resource param when AudienceParam=none: %v", uNone.Query())
		}
	})

	t.Run("omit audience and drop required scope", func(t *testing.T) {
		raw := auth.AuthorizationURLWithOptions("state-2", "", LoginFlowOptions{
			OmitAudience: true,
			DropAPIScope: true,
		}, "")
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		q := u.Query()
		if q.Get("audience") != "" {
			t.Errorf("expected omitted audience, got %q", q.Get("audience"))
		}
		if q.Get("code_challenge") != "" {
			t.Errorf("expected no PKCE challenge, got %q", q.Get("code_challenge"))
		}
		if strings.Contains(q.Get("scope"), "read:messages") {
			t.Errorf("expected read:messages dropped from scope %q", q.Get("scope"))
		}
	})
}

func TestVerifyJWTSignatureEdgeCases(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	jwks := &JWKS{
		Keys: []JWK{
			rsaPublicToJWK(&rsaKey.PublicKey, "rsa-key-1"),
			ecPublicToJWK(&ecKey.PublicKey, "ec-key-1"),
		},
	}

	t.Run("valid RS256 token", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "rsa-key-1", map[string]any{
			"sub": "auth0|123",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		res := VerifyJWTSignature(tok, jwks, 7)
		if !res.Valid || res.Expired || res.JWKSEntryID != 7 || res.MatchedKey == nil || res.MatchedKey.KeyBits != 2048 {
			t.Fatalf("unexpected verification result: %+v", res)
		}
	})

	t.Run("tampered RS256 payload fails", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "rsa-key-1", map[string]any{
			"sub": "auth0|123",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		parts := strings.Split(tok, ".")
		tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"auth0|admin","exp":9999999999}`))
		tampered := parts[0] + "." + tamperedPayload + "." + parts[2]
		res := VerifyJWTSignature(tampered, jwks, 7)
		if res.Valid {
			t.Fatalf("expected tampered JWT to fail verification: %+v", res)
		}
	})

	t.Run("expired RS256 token reports valid signature + expired", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "rsa-key-1", map[string]any{
			"sub": "auth0|123",
			"exp": time.Now().Add(-5 * time.Minute).Unix(),
		})
		res := VerifyJWTSignature(tok, jwks, 7)
		if !res.Valid || !res.Expired {
			t.Fatalf("expected Valid=true and Expired=true, got %+v", res)
		}
	})

	t.Run("valid and tampered ES256 token", func(t *testing.T) {
		tok := signTestES256JWT(t, ecKey, "ec-key-1", map[string]any{
			"sub": "auth0|ec",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		res := VerifyJWTSignature(tok, jwks, 9)
		if !res.Valid || res.MatchedKey == nil || res.MatchedKey.Crv != "P-256" {
			t.Fatalf("expected valid ES256 result, got %+v", res)
		}
		bad := tok[:len(tok)-2] + "AA"
		if bad == tok {
			bad = tok[:len(tok)-2] + "BB"
		}
		resBad := VerifyJWTSignature(bad, jwks, 9)
		if resBad.Valid {
			t.Fatalf("expected corrupted ES256 signature to fail")
		}
	})

	t.Run("rejects alg=none, opaque tokens, and missing kid", func(t *testing.T) {
		noneH := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		noneP := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"evil"}`))
		if res := VerifyJWTSignature(noneH+"."+noneP+".", jwks, 1); res.Valid {
			t.Errorf("expected alg=none to fail, got %+v", res)
		}

		opaqueRes := VerifyJWTSignature("not-a-jwt-opaque-token", jwks, 1)
		if opaqueRes.Valid || !opaqueRes.Opaque {
			t.Errorf("expected opaque token detection, got %+v", opaqueRes)
		}

		missingKidTok := signTestRS256JWT(t, rsaKey, "unknown-kid", map[string]any{"sub": "1"})
		missingRes := VerifyJWTSignature(missingKidTok, jwks, 1)
		if missingRes.Valid || !strings.Contains(missingRes.Reason, "unknown-kid") {
			t.Errorf("expected missing kid failure, got %+v", missingRes)
		}
	})
}

func TestLoginAndCallbackStateMismatch(t *testing.T) {
	store = sessions.NewCookieStore([]byte("test-session-secret-32-bytes-long!"))
	sessionVault = NewSessionVault()
	var err error
	templates, err = template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	auth := &Authenticator{
		IssuerURL:     "https://idp.example.com/realms/demo",
		ClientID:      "cid",
		CallbackURL:   "http://localhost:3000/callback",
		Audience:      "https://api.example.com",
		RequiredScope: "read:messages",
		Discovery: &OIDCDiscovery{
			Issuer:                "https://idp.example.com/realms/demo",
			AuthorizationEndpoint: "https://idp.example.com/realms/demo/protocol/openid-connect/auth",
		},
	}

	// Step 1: /login?pkce=1&break_state=1 sends tampered state to /authorize.
	loginRec := httptest.NewRecorder()
	LoginHandler(auth).ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login?pkce=1&break_state=1", nil))
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 from /login, got %d", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	sentState := loc.Query().Get("state")
	if !strings.HasPrefix(sentState, "tampered-") {
		t.Fatalf("expected tampered state in /authorize URL, got %q", sentState)
	}

	// Step 2: /callback with that tampered state triggers CSRF 400 error page.
	cbReq := httptest.NewRequest(http.MethodGet, "/callback?code=fake&state="+url.QueryEscape(sentState), nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	CallbackHandler(auth).ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on CSRF state mismatch, got %d", cbRec.Code)
	}
	body := cbRec.Body.String()
	if !strings.Contains(body, "CSRF") || !strings.Contains(body, sentState) {
		t.Errorf("expected CSRF state comparison in callback error page, got: %s", body[:min(len(body), 400)])
	}

	// Step 3: /callback with OAuth provider error query param renders 400 error page.
	errRec := httptest.NewRecorder()
	CallbackHandler(auth).ServeHTTP(errRec, httptest.NewRequest(http.MethodGet, "/callback?error=access_denied&error_description=User+cancelled", nil))
	if errRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on OAuth error callback, got %d", errRec.Code)
	}
	if !strings.Contains(errRec.Body.String(), "access_denied") {
		t.Errorf("expected access_denied in callback error page")
	}
}

// TestLoginAndCallbackNonceMismatch proves the Part 7 replay guard: when
// break_nonce=1 the client sends a tampered nonce, the provider echoes it
// into the ID token, and /callback must reject the login with 400.
func TestLoginAndCallbackNonceMismatch(t *testing.T) {
	store = sessions.NewCookieStore([]byte("test-session-secret-32-bytes-long!"))
	sessionVault = NewSessionVault()
	var err error
	templates, err = template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const keyID = "test-kid-1"
	const clientID = "test-client-id"
	var expectedNonce string

	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := oidcSrv.URL + "/realms/demo"
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/demo/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:                issuer,
				AuthorizationEndpoint: issuer + "/protocol/openid-connect/auth",
				TokenEndpoint:         issuer + "/protocol/openid-connect/token",
				UserInfoEndpoint:      issuer + "/protocol/openid-connect/userinfo",
				JWKSURI:               issuer + "/protocol/openid-connect/certs",
				EndSessionEndpoint:    issuer + "/protocol/openid-connect/logout",
			})
		case "/realms/demo/protocol/openid-connect/certs":
			_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{rsaPublicToJWK(&rsaKey.PublicKey, keyID)}})
		case "/realms/demo/protocol/openid-connect/token":
			now := time.Now().Unix()
			idClaims := map[string]any{
				"iss": issuer,
				"sub": "oidc|learner-1",
				"aud": clientID,
				"iat": now,
				"exp": now + 3600,
			}
			if expectedNonce != "" {
				idClaims["nonce"] = expectedNonce
			}
			idTok := signTestRS256JWT(t, rsaKey, keyID, idClaims)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "opaque-access-token",
				"id_token":     idTok,
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer oidcSrv.Close()

	auth := &Authenticator{
		IssuerURL:   oidcSrv.URL + "/realms/demo",
		ClientID:    clientID,
		HTTPClient:  oidcSrv.Client(),
		CallbackURL: "http://localhost:3000/callback",
		Discovery: &OIDCDiscovery{
			Issuer:                oidcSrv.URL + "/realms/demo",
			AuthorizationEndpoint: oidcSrv.URL + "/realms/demo/protocol/openid-connect/auth",
			TokenEndpoint:         oidcSrv.URL + "/realms/demo/protocol/openid-connect/token",
			UserInfoEndpoint:      oidcSrv.URL + "/realms/demo/protocol/openid-connect/userinfo",
			JWKSURI:               oidcSrv.URL + "/realms/demo/protocol/openid-connect/certs",
			EndSessionEndpoint:    oidcSrv.URL + "/realms/demo/protocol/openid-connect/logout",
		},
	}
	mux := newServerMux(auth, traffic.NewTrafficRecorder(0))

	// Step 1: /login?pkce=1&break_nonce=1 sends a tampered nonce.
	loginRec := httptest.NewRecorder()
	mux.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login?pkce=1&break_nonce=1", nil))
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 from /login, got %d", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	sentNonce := loc.Query().Get("nonce")
	if !strings.HasPrefix(sentNonce, "tampered-") {
		t.Fatalf("expected tampered nonce in /authorize URL, got %q", sentNonce)
	}
	expectedNonce = sentNonce // the provider faithfully echoes what it was sent
	state := loc.Query().Get("state")

	// Step 2: the provider would accept this login, but /callback must reject
	// the ID token because its nonce does not match the client's expectation.
	cbReq := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code-n&state="+url.QueryEscape(state), nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on nonce mismatch, got %d", cbRec.Code)
	}
	body := cbRec.Body.String()
	if !strings.Contains(body, "nonce_mismatch") || !strings.Contains(body, "Nonce Mismatch") {
		t.Errorf("expected nonce mismatch error page, got: %s", body[:min(len(body), 400)])
	}
	if !strings.Contains(body, "Expected nonce (session)") || !strings.Contains(body, "Received nonce (ID token)") {
		t.Errorf("expected expected-vs-actual nonce table on error page, got: %s", body[:min(len(body), 800)])
	}
	if !strings.Contains(body, sentNonce) {
		t.Errorf("expected received nonce %q on error page", sentNonce)
	}
	if !strings.Contains(body, `class="mismatch"`) {
		t.Errorf("expected mismatch cell highlighting on nonce error page")
	}
}

func TestFullPKCECallbackRefreshReplayAndVerifyFlow(t *testing.T) {
	store = sessions.NewCookieStore([]byte("test-session-secret-32-bytes-long!"))
	sessionVault = NewSessionVault()
	var err error
	templates, err = template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const keyID = "test-kid-1"
	const clientID = "test-client-id"
	const audience = "https://api.example.com"

	var expectedChallenge string
	var expectedNonce string
	usedCodes := map[string]bool{}
	refreshCounter := 0

	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := oidcSrv.URL + "/realms/demo"
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/demo/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:                issuer,
				AuthorizationEndpoint: issuer + "/protocol/openid-connect/auth",
				TokenEndpoint:         issuer + "/protocol/openid-connect/token",
				UserInfoEndpoint:      issuer + "/protocol/openid-connect/userinfo",
				JWKSURI:               issuer + "/protocol/openid-connect/certs",
				EndSessionEndpoint:    issuer + "/protocol/openid-connect/logout",
			})
		case "/realms/demo/protocol/openid-connect/certs":
			_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{rsaPublicToJWK(&rsaKey.PublicKey, keyID)}})
		case "/realms/demo/protocol/openid-connect/token":
			_ = r.ParseForm()
			grant := r.Form.Get("grant_type")
			now := time.Now().Unix()

			switch grant {
			case "authorization_code":
				code := r.Form.Get("code")
				if usedCodes[code] {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid authorization code"}`))
					return
				}
				verifier := r.Form.Get("code_verifier")
				sum := sha256.Sum256([]byte(verifier))
				if base64.RawURLEncoding.EncodeToString(sum[:]) != expectedChallenge {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Failed to verify code verifier"}`))
					return
				}
				usedCodes[code] = true

				idClaims := map[string]any{
					"iss":                issuer,
					"sub":                "oidc|learner-1",
					"aud":                clientID,
					"iat":                now,
					"exp":                now + 3600,
					"name":               "Ada Lovelace",
					"preferred_username": "ada",
					"email":              "ada@example.com",
				}
				if expectedNonce != "" {
					idClaims["nonce"] = expectedNonce
				}
				idTok := signTestRS256JWT(t, rsaKey, keyID, idClaims)
				accessTok := signTestRS256JWT(t, rsaKey, keyID, map[string]any{
					"iss":   issuer,
					"sub":   "oidc|learner-1",
					"aud":   audience,
					"scope": "openid profile email offline_access read:messages",
					"iat":   now,
					"exp":   now + 3600,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  accessTok,
					"id_token":      idTok,
					"refresh_token": "rt_initial_secret_token_1111111111",
					"scope":         "openid profile email offline_access read:messages",
					"expires_in":    3600,
					"token_type":    "Bearer",
				})

			case "refresh_token":
				if r.Form.Get("refresh_token") == "" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
					return
				}
				refreshCounter++
				accessTok := signTestRS256JWT(t, rsaKey, keyID, map[string]any{
					"iss":   issuer,
					"sub":   "oidc|learner-1",
					"aud":   audience,
					"scope": "openid profile email offline_access read:messages",
					"iat":   now,
					"exp":   now + 7200,
					"rot":   refreshCounter,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  accessTok,
					"refresh_token": "rt_rotated_secret_token_2222222222",
					"scope":         "openid profile email offline_access read:messages",
					"expires_in":    7200,
					"token_type":    "Bearer",
				})
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/realms/demo/protocol/openid-connect/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                "oidc|learner-1",
				"name":               "Ada Lovelace",
				"preferred_username": "ada",
				"email":              "ada@example.com",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oidcSrv.Close()

	recorder := traffic.NewTrafficRecorder(50)
	recordedClient := &http.Client{
		Transport: recorder.WrapBackchannel(oidcSrv.Client().Transport, "Client → OIDC Provider"),
	}
	auth := &Authenticator{
		IssuerURL:     oidcSrv.URL + "/realms/demo",
		ClientID:      clientID,
		ClientSecret:  "test-client-secret",
		CallbackURL:   "http://localhost:3000/callback",
		Audience:      audience,
		AudienceParam: "audience",
		RequiredScope: "read:messages",
		HTTPClient:    recordedClient,
	}
	if _, err := auth.Discover(t.Context()); err != nil {
		t.Fatalf("OIDC discovery failed: %v", err)
	}

	var sawDiscovery bool
	for _, e := range recorder.List() {
		if e.Summary == "OIDC Discovery" {
			sawDiscovery = true
		}
	}
	if !sawDiscovery {
		t.Errorf("expected TrafficRecorder to capture OIDC Discovery call")
	}

	mux := newServerMux(auth, recorder)

	// 1. GET /login?pkce=1&offline_access=1
	loginRec := httptest.NewRecorder()
	mux.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login?pkce=1&offline_access=1", nil))
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("/login expected 307, got %d", loginRec.Code)
	}
	authURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize redirect: %v", err)
	}
	state := authURL.Query().Get("state")
	expectedChallenge = authURL.Query().Get("code_challenge")
	if expectedChallenge == "" {
		t.Fatalf("expected non-empty code_challenge on PKCE login")
	}
	expectedNonce = authURL.Query().Get("nonce")
	if expectedNonce == "" {
		t.Fatalf("expected non-empty nonce on login redirect (Part 7 replay guard)")
	}

	cookies := loginRec.Result().Cookies()

	// 2. GET /callback?code=auth-code-1&state=...
	cbReq := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code-1&state="+url.QueryEscape(state), nil)
	for _, c := range cookies {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusTemporaryRedirect || cbRec.Header().Get("Location") != "/user" {
		t.Fatalf("/callback expected 307 -> /user, got %d (loc=%q, body=%s)", cbRec.Code, cbRec.Header().Get("Location"), cbRec.Body.String())
	}
	sessionCookies := cbRec.Result().Cookies()
	for _, c := range sessionCookies {
		if len(c.Value) > 1500 {
			t.Errorf("expected compact session cookie with SessionVault, got %d bytes", len(c.Value))
		}
	}

	// Verify backchannel PKCE token exchange summary was captured.
	var sawPKCEExchange bool
	for _, e := range recorder.List() {
		if e.Summary == "Token Exchange (PKCE)" {
			sawPKCEExchange = true
		}
	}
	if !sawPKCEExchange {
		t.Errorf("expected TrafficRecorder to label PKCE token exchange")
	}

	// 3. GET /session/tokens
	tokReq := httptest.NewRequest(http.MethodGet, "/session/tokens", nil)
	for _, c := range sessionCookies {
		tokReq.AddCookie(c)
	}
	tokRec := httptest.NewRecorder()
	mux.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("GET /session/tokens expected 200, got %d (body: %s)", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		Session     *SessionData `json:"session"`
		JWKSEntryID int64        `json:"jwks_entry_id"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal /session/tokens: %v", err)
	}
	if tokResp.Session == nil || tokResp.Session.AccessToken == "" || tokResp.Session.IDToken == "" || tokResp.Session.RefreshToken == "" {
		t.Fatalf("expected full tokens in /session/tokens, got %+v", tokResp)
	}
	if tokResp.Session.CodeVerifier == "" || tokResp.Session.CodeChallenge != expectedChallenge || !tokResp.Session.FlowOptions.PKCE {
		t.Errorf("expected PKCE details in /session/tokens, got %+v", tokResp.Session)
	}
	if tokResp.JWKSEntryID == 0 {
		t.Errorf("expected captured JWKS entry ID after ID token validation")
	}

	// 4. POST /jwt/verify verifies access_token cryptographically against captured JWKS
	verifyBody, _ := json.Marshal(map[string]string{"token": tokResp.Session.AccessToken})
	verifyRec := httptest.NewRecorder()
	mux.ServeHTTP(verifyRec, httptest.NewRequest(http.MethodPost, "/jwt/verify", bytes.NewReader(verifyBody)))
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("POST /jwt/verify expected 200, got %d", verifyRec.Code)
	}
	var verifyRes JWTVerificationResult
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &verifyRes); err != nil {
		t.Fatalf("unmarshal /jwt/verify: %v", err)
	}
	if !verifyRes.Valid || verifyRes.JWKSEntryID == 0 {
		t.Fatalf("expected valid JWT verification with JWKS entry ID, got %+v", verifyRes)
	}

	// 5. POST /oauth/refresh rotates refresh_token and records history
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/refresh", nil)
	for _, c := range sessionCookies {
		refReq.AddCookie(c)
	}
	refRec := httptest.NewRecorder()
	mux.ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /oauth/refresh expected 200, got %d (body: %s)", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		StatusCode   int          `json:"status_code"`
		Rotated      bool         `json:"rotated"`
		RefreshCount int          `json:"refresh_count"`
		Session      *SessionData `json:"session"`
	}
	if err := json.Unmarshal(refRec.Body.Bytes(), &refResp); err != nil {
		t.Fatalf("unmarshal /oauth/refresh: %v", err)
	}
	if refResp.StatusCode != http.StatusOK || !refResp.Rotated || refResp.RefreshCount != 1 || refResp.Session == nil || len(refResp.Session.RefreshHistory) != 1 {
		t.Fatalf("expected rotated refresh_count=1 with history, got %+v", refResp)
	}

	var sawRefreshSummary bool
	for _, e := range recorder.List() {
		if e.Summary == "Token Refresh" {
			sawRefreshSummary = true
		}
	}
	if !sawRefreshSummary {
		t.Errorf("expected TrafficRecorder to label Token Refresh")
	}

	// 6. POST /oauth/replay-code replays consumed auth-code-1 and receives rejected 403 invalid_grant
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/replay-code", nil)
	for _, c := range sessionCookies {
		replayReq.AddCookie(c)
	}
	replayRec := httptest.NewRecorder()
	mux.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("POST /oauth/replay-code wrapper expected 200, got %d", replayRec.Code)
	}
	var replayResp struct {
		Rejected   bool   `json:"rejected"`
		StatusCode int    `json:"status_code"`
		Message    string `json:"message"`
	}
	if err := json.Unmarshal(replayRec.Body.Bytes(), &replayResp); err != nil {
		t.Fatalf("unmarshal /oauth/replay-code: %v", err)
	}
	if !replayResp.Rejected || replayResp.StatusCode != http.StatusForbidden || !strings.Contains(replayResp.Message, "invalid_grant") {
		t.Fatalf("expected rejected 403 invalid_grant on code replay, got %+v", replayResp)
	}

	// 7. On-demand JWKS fetch after clearing TrafficRecorder
	recorder.Clear()
	verifyRec2 := httptest.NewRecorder()
	mux.ServeHTTP(verifyRec2, httptest.NewRequest(http.MethodPost, "/jwt/verify", bytes.NewReader(verifyBody)))
	var verifyRes2 JWTVerificationResult
	if err := json.Unmarshal(verifyRec2.Body.Bytes(), &verifyRes2); err != nil {
		t.Fatalf("unmarshal on-demand /jwt/verify: %v", err)
	}
	if !verifyRes2.Valid || verifyRes2.JWKSEntryID == 0 {
		t.Fatalf("expected on-demand JWKS fetch + verification to succeed, got %+v", verifyRes2)
	}

	// 8. Logout removes SessionVault entry and redirects to discovered end_session_endpoint
	logoutReq := httptest.NewRequest(http.MethodGet, "/logout", nil)
	for _, c := range sessionCookies {
		logoutReq.AddCookie(c)
	}
	logoutRec := httptest.NewRecorder()
	mux.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 from /logout, got %d", logoutRec.Code)
	}
	logoutLoc, err := url.Parse(logoutRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse logout Location: %v", err)
	}
	if logoutLoc.Path != "/realms/demo/protocol/openid-connect/logout" {
		t.Errorf("expected discovered end_session_endpoint path, got %q", logoutLoc.Path)
	}
	if logoutLoc.Query().Get("id_token_hint") == "" || logoutLoc.Query().Get("post_logout_redirect_uri") == "" {
		t.Errorf("expected standard RP-Initiated Logout params, got %v", logoutLoc.Query())
	}
	tokAfterLogout := httptest.NewRecorder()
	mux.ServeHTTP(tokAfterLogout, tokReq)
	if tokAfterLogout.Code != http.StatusNotFound {
		t.Errorf("expected 404 from /session/tokens after logout purged vault, got %d (body: %s)", tokAfterLogout.Code, tokAfterLogout.Body.String())
	}
}

func TestOIDCEnvResolutionAndUserInfoFallback(t *testing.T) {
	t.Run("legacy AUTH0_* fallback", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com")
		if got := resolveOIDCIssuerURL(); got != "https://legacy.auth0.com/" {
			t.Errorf("expected https://legacy.auth0.com/, got %q", got)
		}
	})

	t.Run("OIDC_ISSUER_URL takes precedence over AUTH0_DOMAIN", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "http://localhost:8081/realms/demo")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com")
		if got := resolveOIDCIssuerURL(); got != "http://localhost:8081/realms/demo" {
			t.Errorf("expected OIDC_ISSUER_URL to win, got %q", got)
		}
	})

	t.Run("buildUserProfile falls back to verified ID token claims", func(t *testing.T) {
		profile := buildUserProfile(nil, map[string]any{
			"sub":                "user-42",
			"preferred_username": "grace",
			"email":              "grace@example.com",
		})
		if profile["name"] != "grace" || profile["nickname"] != "grace" || profile["email"] != "grace@example.com" {
			t.Errorf("unexpected fallback profile: %+v", profile)
		}
	})
}

func TestRenderAllLearningTemplates(t *testing.T) {
	tmpl, err := template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	var homeBuf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&homeBuf, "home.html", map[string]any{
		"required_scope": "read:messages",
		"audience":       "https://api.example.com",
	}); err != nil {
		t.Fatalf("render home.html: %v", err)
	}
	for _, want := range []string{"flow-url-preview", "data-param=\"pkce\"", "data-param=\"offline_access\"", "data-param=\"break_state\"", "data-param=\"break_nonce\""} {
		if !strings.Contains(homeBuf.String(), want) {
			t.Errorf("home.html missing %q", want)
		}
	}

	profileData := map[string]any{
		"name":           "Ada",
		"email":          "ada@example.com",
		"api_base_url":   "http://localhost:8080",
		"required_scope": "read:messages",
		"observer_url":   "http://localhost:4000",
	}

	// /user is now the clean profile page: it says hello and links to the lab
	// and the observer, and embeds no attack-lab machinery.
	var userBuf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&userBuf, "user.html", profileData); err != nil {
		t.Fatalf("render user.html: %v", err)
	}
	for _, want := range []string{"Hello, Ada", "ada@example.com", `href="/lab"`, "http://localhost:4000"} {
		if !strings.Contains(userBuf.String(), want) {
			t.Errorf("user.html missing %q", want)
		}
	}
	for _, banned := range []string{"btn-refresh-token", "pane-session-tokens", "traffic-inspector"} {
		if strings.Contains(userBuf.String(), banned) {
			t.Errorf("user.html should not contain %q (moved to lab.html)", banned)
		}
	}

	// The API & Attack Lab lives on its own page now.
	var labBuf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&labBuf, "lab.html", profileData); err != nil {
		t.Fatalf("render lab.html: %v", err)
	}
	for _, want := range []string{"pane-session-tokens", "btn-refresh-token", "btn-replay-code", "Verify vs. JWKS", `href="/user"`, "Traffic Observer"} {
		if !strings.Contains(labBuf.String(), want) {
			t.Errorf("lab.html missing %q", want)
		}
	}

	var errBuf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&errBuf, "callback_error.html", callbackErrorData{
		StatusCode:    http.StatusBadRequest,
		Title:         "CSRF Protection Triggered — Invalid State Parameter",
		ErrorCode:     "state_mismatch",
		Message:       "The state value did not match.",
		ExpectedState: "expected-abc",
		ReceivedState: "tampered-xyz",
		ReturnPath:    "/",
	}); err != nil {
		t.Fatalf("render callback_error.html: %v", err)
	}
	for _, want := range []string{"Expected state (session)", "expected-abc", "tampered-xyz"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Errorf("callback_error.html missing %q", want)
		}
	}
	if !strings.Contains(errBuf.String(), `class="mismatch"`) {
		t.Error("callback_error.html should highlight the mismatched received value")
	}
	// The Traffic Inspector now lives on the standalone observer (:4000),
	// so client pages must no longer embed it.
	for _, page := range []string{homeBuf.String(), userBuf.String(), errBuf.String()} {
		if strings.Contains(page, "traffic-inspector") {
			t.Errorf("client page still embeds the traffic inspector")
		}
	}
}
