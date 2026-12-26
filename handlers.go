package main

import (
	"myapp/internal/traffic"

	"crypto/rand"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/sessions"
)

var store *sessions.CookieStore

func init() {
	gob.Register(map[string]interface{}{})
}

func initSessionStore() {
	store = sessions.NewCookieStore([]byte(os.Getenv("SESSION_SECRET")))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   false, // Set to true in production (requires HTTPS)
		SameSite: http.SameSiteLaxMode,
	}
}

// HomeHandler renders the home page or redirects to /user if already logged in.
func HomeHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// "/" is the mux catch-all, but this handler only owns the home page.
		// Anything else (favicon.ico, typos, probes) must 404 — returning a
		// redirect here once made Chrome's favicon fetch bounce onto /user,
		// producing a phantom duplicate /user entry in the Traffic Observer.
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}

		session, _ := store.Get(r, "hamza-session")
		if session.Values["profile"] != nil {
			http.Redirect(w, r, "/user", http.StatusSeeOther)
			return
		}
		reqScope := apiRequiredScope()
		aud := oidcAudience()
		providerHost := ""
		issuerURL := ""
		if auth != nil {
			if auth.RequiredScope != "" {
				reqScope = auth.RequiredScope
			}
			aud = auth.Audience
			providerHost = auth.ProviderHost()
			issuerURL = auth.IssuerURL
		}
		data := map[string]any{
			"required_scope": reqScope,
			"audience":       aud,
			"provider_host":  providerHost,
			"issuer_url":     issuerURL,
		}
		if err := templates.ExecuteTemplate(w, "home.html", data); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
		}
	}
}

func parseLoginFlowOptions(r *http.Request) LoginFlowOptions {
	q := r.URL.Query()
	return LoginFlowOptions{
		PKCE:          q.Get("pkce") == "1",
		OfflineAccess: q.Get("offline_access") == "1",
		OmitAudience:  q.Get("omit_audience") == "1",
		DropAPIScope:  q.Get("drop_scope") == "1",
		BreakState:    q.Get("break_state") == "1",
		BreakNonce:    q.Get("break_nonce") == "1",
	}
}

// LoginHandler redirects the user to the OIDC provider's authorization endpoint,
// applying any interactive OAuth learning toggles (PKCE, offline_access, scope, audience, state).
func LoginHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = auth.EnsureDiscovery(r.Context())
		opts := parseLoginFlowOptions(r)

		stateExpected, err := generateRandomState()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		stateSent := stateExpected
		if opts.BreakState {
			prefix := stateExpected
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			stateSent = "tampered-" + prefix
		}

		// The nonce binds this login attempt to the ID token that comes back,
		// so a captured ID token cannot be replayed in another login (Part 7).
		nonceExpected, err := generateRandomState()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		nonceSent := nonceExpected
		if opts.BreakNonce {
			prefix := nonceExpected
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			nonceSent = "tampered-" + prefix
		}

		var codeVerifier, codeChallenge string
		if opts.PKCE {
			codeVerifier, codeChallenge, err = GeneratePKCE()
			if err != nil {
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
		}

		audience := ""
		if !opts.OmitAudience {
			audience = auth.Audience
		}

		flowID, err := sessionVault.PutPending(&PendingFlow{
			StateExpected:  stateExpected,
			StateSent:      stateSent,
			NonceExpected:  nonceExpected,
			NonceSent:      nonceSent,
			CodeVerifier:   codeVerifier,
			CodeChallenge:  codeChallenge,
			Options:        opts,
			Audience:       audience,
			RequestedScope: auth.RequestedScopeFor(opts),
		})
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		session, _ := store.Get(r, "hamza-session")
		session.Values["state"] = stateExpected
		session.Values["flow_id"] = flowID
		if err := session.Save(r, w); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, auth.AuthorizationURLWithOptions(stateSent, nonceSent, opts, codeChallenge), http.StatusTemporaryRedirect)
	}
}

// CallbackHandler handles the OIDC authorization code callback after authentication.
func CallbackHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, _ := store.Get(r, "hamza-session")
		flowID, _ := session.Values["flow_id"].(string)
		pending, _ := sessionVault.TakePending(flowID)
		delete(session.Values, "flow_id")

		if oauthErr := r.URL.Query().Get("error"); oauthErr != "" {
			renderCallbackError(w, http.StatusBadRequest, callbackErrorData{
				StatusCode: http.StatusBadRequest,
				ErrorCode:  oauthErr,
				Title:      "Authorization Server Returned an Error",
				Message:    r.URL.Query().Get("error_description"),
				Hint:       "Inspect the frontchannel /callback query parameters in the Traffic Observer.",
				ReturnPath: callbackReturnPath(session),
			})
			return
		}

		expectedState, _ := session.Values["state"].(string)
		if pending != nil && pending.StateExpected != "" {
			expectedState = pending.StateExpected
		}
		receivedState := r.URL.Query().Get("state")

		// Verify the state parameter to prevent CSRF attacks.
		if expectedState == "" || receivedState != expectedState {
			renderCallbackError(w, http.StatusBadRequest, callbackErrorData{
				StatusCode:    http.StatusBadRequest,
				ErrorCode:     "invalid_state",
				Title:         "CSRF State Mismatch Rejected",
				Message:       "The state query parameter returned on /callback did not match the state stored in the client session. Token exchange was aborted.",
				ExpectedState: expectedState,
				ReceivedState: receivedState,
				Hint:          "Compare the Location header in /login with the incoming /callback query parameters in the Traffic Observer.",
				ReturnPath:    callbackReturnPath(session),
			})
			return
		}

		code := r.URL.Query().Get("code")
		if code == "" {
			renderCallbackError(w, http.StatusBadRequest, callbackErrorData{
				StatusCode: http.StatusBadRequest,
				ErrorCode:  "missing_code",
				Title:      "Missing Authorization Code",
				Message:    "No authorization code was present on /callback.",
				ReturnPath: callbackReturnPath(session),
			})
			return
		}

		// Exchange the authorization code for tokens (with PKCE if enabled for this flow).
		codeVerifier := ""
		if pending != nil && pending.Options.PKCE {
			codeVerifier = pending.CodeVerifier
		}
		tokenSet, err := auth.ExchangeCode(r.Context(), code, codeVerifier)
		if err != nil {
			log.Printf("token exchange failed: %v", err)
			renderCallbackError(w, http.StatusUnauthorized, callbackErrorData{
				StatusCode: http.StatusUnauthorized,
				ErrorCode:  "token_exchange_failed",
				Title:      "Authorization Code Exchange Failed",
				Message:    err.Error(),
				Hint:       "Inspect the backchannel token endpoint request and response in the Traffic Observer.",
				ReturnPath: callbackReturnPath(session),
			})
			return
		}

		// Cryptographically verify the OIDC ID token against the discovered JWKS.
		var idClaims map[string]any
		if tokenSet.IDToken != "" {
			idClaims, err = auth.ValidateIDToken(r.Context(), tokenSet.IDToken)
			if err != nil {
				log.Printf("id_token validation failed: %v", err)
				renderCallbackError(w, http.StatusUnauthorized, callbackErrorData{
					StatusCode: http.StatusUnauthorized,
					ErrorCode:  "invalid_id_token",
					Title:      "ID Token Verification Failed",
					Message:    err.Error(),
					Hint:       "Inspect the JWKS response and decoded id_token claims in the Traffic Observer.",
					ReturnPath: callbackReturnPath(session),
				})
				return
			}
		}

		// Verify the nonce: the ID token must echo the value this client sent
		// on /authorize, which rejects replayed ID tokens from other logins.
		if pending != nil && pending.NonceExpected != "" && tokenSet.IDToken != "" {
			receivedNonce, _ := idClaims["nonce"].(string)
			if receivedNonce == "" || receivedNonce != pending.NonceExpected {
				log.Printf("id_token nonce mismatch: expected %q, received %q", pending.NonceExpected, receivedNonce)
				renderCallbackError(w, http.StatusBadRequest, callbackErrorData{
					StatusCode: http.StatusBadRequest,
					ErrorCode:  "nonce_mismatch",
					Title:      "ID Token Nonce Mismatch Rejected",
					Message:    "The nonce inside the ID token did not match the nonce this client sent on the /authorize redirect. Login was aborted so a replayed ID token cannot be accepted.",
					Hint:       "Compare the nonce parameter on the /login redirect with the decoded id_token claims in the Traffic Observer.",
					ReturnPath: callbackReturnPath(session),
				})
				return
			}
		}

		// Retrieve profile claims from userinfo_endpoint when available, falling
		// back to verified ID token claims (some providers scope access tokens
		// solely to custom APIs rather than /userinfo).
		userClaims, err := auth.FetchUserInfo(r.Context(), tokenSet.AccessToken)
		if err != nil {
			log.Printf("userinfo lookup failed (falling back to id_token claims if present): %v", err)
			if len(idClaims) == 0 {
				renderCallbackError(w, http.StatusInternalServerError, callbackErrorData{
					StatusCode: http.StatusInternalServerError,
					ErrorCode:  "userinfo_failed",
					Title:      "Failed to Fetch UserInfo",
					Message:    err.Error(),
					ReturnPath: callbackReturnPath(session),
				})
				return
			}
		}
		profile := buildUserProfile(userClaims, idClaims)

		now := time.Now().UTC()
		var expiresAt time.Time
		if tokenSet.ExpiresIn > 0 {
			expiresAt = now.Add(time.Duration(tokenSet.ExpiresIn) * time.Second)
		}

		sd := &SessionData{
			AccessToken:  tokenSet.AccessToken,
			IDToken:      tokenSet.IDToken,
			RefreshToken: tokenSet.RefreshToken,
			TokenType:    tokenSet.TokenType,
			Scope:        tokenSet.Scope,
			ExpiresIn:    tokenSet.ExpiresIn,
			ObtainedAt:   now,
			ExpiresAt:    expiresAt,
			LastAuthCode: code,
			Audience:     auth.Audience,
		}
		if pending != nil {
			sd.FlowOptions = pending.Options
			sd.CodeVerifier = pending.CodeVerifier
			sd.CodeChallenge = pending.CodeChallenge
			sd.StateExpected = pending.StateExpected
			sd.StateSent = pending.StateSent
			sd.NonceSent = pending.NonceSent
			sd.Audience = pending.Audience
			sd.RequestedScope = pending.RequestedScope
		} else {
			sd.RequestedScope = auth.RequestedScopeFor(LoginFlowOptions{})
		}

		if oldSID, _ := session.Values["sid"].(string); oldSID != "" {
			sessionVault.DeleteSession(oldSID)
		}
		sid, err := sessionVault.PutSession(sd)
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		delete(session.Values, "state")
		delete(session.Values, "access_token")
		session.Values["sid"] = sid
		session.Values["profile"] = profile
		if err := session.Save(r, w); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, "/user", http.StatusTemporaryRedirect)
	}
}

func buildUserProfile(userInfo, idClaims map[string]any) map[string]interface{} {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if userInfo != nil {
				if s, ok := userInfo[k].(string); ok && s != "" {
					return s
				}
			}
			if idClaims != nil {
				if s, ok := idClaims[k].(string); ok && s != "" {
					return s
				}
			}
		}
		return ""
	}
	return map[string]interface{}{
		"name":     pick("name", "preferred_username", "nickname", "email", "sub"),
		"nickname": pick("nickname", "preferred_username"),
		"email":    pick("email"),
		"picture":  pick("picture"),
	}
}

type callbackErrorData struct {
	StatusCode    int
	ErrorCode     string
	Title         string
	Message       string
	ExpectedState string
	ReceivedState string
	Hint          string
	ReturnPath    string
}

func callbackReturnPath(session *sessions.Session) string {
	if session != nil && session.Values["profile"] != nil {
		return "/user"
	}
	return "/"
}

func renderCallbackError(w http.ResponseWriter, status int, data callbackErrorData) {
	if templates == nil || templates.Lookup("callback_error.html") == nil {
		http.Error(w, data.Title+": "+data.Message, status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := templates.ExecuteTemplate(w, "callback_error.html", data); err != nil {
		log.Printf("render callback_error.html: %v", err)
	}
}

// profilePageData assembles the template data shared by the profile and lab pages.
func profilePageData(auth *Authenticator, profile map[string]interface{}) map[string]interface{} {
	reqScope := apiRequiredScope()
	aud := oidcAudience()
	providerHost := ""
	if auth != nil {
		if auth.RequiredScope != "" {
			reqScope = auth.RequiredScope
		}
		aud = auth.Audience
		providerHost = auth.ProviderHost()
	}
	return map[string]interface{}{
		"picture":        profile["picture"],
		"name":           profile["name"],
		"nickname":       profile["nickname"],
		"email":          profile["email"],
		"api_base_url":   apiBaseURL(),
		"required_scope": reqScope,
		"audience":       aud,
		"provider_host":  providerHost,
		"observer_url":   observerURL(),
	}
}

// UserHandler displays the authenticated user's profile page.
func UserHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		profile, ok := sessionProfile(r)
		if !ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		data := profilePageData(auth, profile)
		if err := templates.ExecuteTemplate(w, "user.html", data); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
		}
	}
}

// LabHandler displays the API & Attack Lab: the client page whose backchannel
// calls you watch in the Traffic Observer.
func LabHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		profile, ok := sessionProfile(r)
		if !ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		data := profilePageData(auth, profile)
		if err := templates.ExecuteTemplate(w, "lab.html", data); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
		}
	}
}

// sessionProfile returns the profile claims stored in the browser session, or
// false when the visitor has not signed in yet.
func sessionProfile(r *http.Request) (map[string]interface{}, bool) {
	session, _ := store.Get(r, "hamza-session")
	profile, ok := session.Values["profile"].(map[string]interface{})
	return profile, ok
}

type apiDemoTarget struct {
	path      string
	tokenMode string
}

var allowedAPITargets = map[string]apiDemoTarget{
	"public":           {path: "/api/public", tokenMode: "none"},
	"private":          {path: "/api/private", tokenMode: "session_access_token"},
	"private-scoped":   {path: "/api/private-scoped", tokenMode: "session_access_token"},
	"private-no-token": {path: "/api/private", tokenMode: "none"},
	"private-tampered": {path: "/api/private", tokenMode: "tampered_token"},
}

// CallAPIHandler proxies demo calls from the /user UI to the protected API server.
func CallAPIHandler(w http.ResponseWriter, r *http.Request) {
	NewCallAPIHandler(apiBaseURL(), &http.Client{Timeout: 5 * time.Second})(w, r)
}

// NewCallAPIHandler constructs the proxy handler using the given API base URL and HTTP client.
func NewCallAPIHandler(baseURL string, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeProxyJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /call-api?target=...",
			})
			return
		}

		session, _ := store.Get(r, "hamza-session")
		if session.Values["profile"] == nil {
			writeProxyJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "not_authenticated",
				"message": "Please sign in first.",
			})
			return
		}

		targetKey := r.URL.Query().Get("target")
		target, ok := allowedAPITargets[targetKey]
		if !ok {
			writeProxyJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_target",
				"message": "Unsupported API demo target.",
			})
			return
		}

		endpointURL := strings.TrimRight(baseURL, "/") + target.path
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpointURL, nil)
		if err != nil {
			writeProxyJSON(w, http.StatusInternalServerError, map[string]string{
				"error":   "request_build_failed",
				"message": "Failed to build request to API server.",
			})
			return
		}

		switch target.tokenMode {
		case "session_access_token":
			sd := resolveSessionData(session, sessionVault)
			accessToken := ""
			if sd != nil {
				accessToken = sd.AccessToken
			}
			if accessToken == "" {
				writeProxyJSON(w, http.StatusUnauthorized, map[string]string{
					"error":   "missing_session_token",
					"message": "No access token found in session. Please sign out and sign in again.",
				})
				return
			}
			req.Header.Set("Authorization", "Bearer "+accessToken)
		case "tampered_token":
			req.Header.Set("Authorization", "Bearer tampered-token")
		}

		resp, err := client.Do(req)
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, map[string]any{
				"error":   "api_unreachable",
				"message": fmt.Sprintf("Could not reach the API server at %s. Start it with: go run ./cmd/api", baseURL),
				"request": map[string]string{
					"method":     http.MethodGet,
					"url":        endpointURL,
					"token_mode": target.tokenMode,
				},
			})
			return
		}
		defer resp.Body.Close()

		rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, map[string]string{
				"error":   "read_failed",
				"message": "Failed to read API response body.",
			})
			return
		}

		var body any
		if json.Valid(rawBody) {
			body = json.RawMessage(rawBody)
		} else {
			body = string(rawBody)
		}

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"request": map[string]string{
				"method":     http.MethodGet,
				"url":        endpointURL,
				"token_mode": target.tokenMode,
			},
			"status_code": resp.StatusCode,
			"status_text": resp.Status,
			"body":        body,
		})
	}
}

func apiBaseURL() string {
	if val := os.Getenv("API_BASE_URL"); val != "" {
		return strings.TrimRight(val, "/")
	}
	apiPort := os.Getenv("API_PORT")
	if apiPort == "" {
		apiPort = "8080"
	}
	return "http://localhost:" + apiPort
}

// observerURL returns the Traffic Observer address the client forwards to
// (OBSERVER_URL), or "" when the observer is disabled.
func observerURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("OBSERVER_URL")), "/")
}

func apiRequiredScope() string {
	if val := os.Getenv("API_REQUIRED_SCOPE"); val != "" {
		return val
	}
	return "read:messages"
}

func oidcAudience() string {
	return envOrFallback("OIDC_AUDIENCE", "AUTH0_AUDIENCE")
}

func writeProxyJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// SessionTokensHandler returns the authenticated session's tokens and login flow
// metadata for the Session & Token Inspector UI.
func SessionTokensHandler(auth *Authenticator, rec *traffic.TrafficRecorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			writeProxyJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use GET /session/tokens",
			})
			return
		}

		session, _ := store.Get(r, "hamza-session")
		if session.Values["profile"] == nil {
			writeProxyJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "not_authenticated",
				"message": "Please sign in first.",
			})
			return
		}

		sd := resolveSessionData(session, sessionVault)
		if sd == nil {
			writeProxyJSON(w, http.StatusNotFound, map[string]string{
				"error":   "session_expired",
				"message": "Server-side token store was cleared (for example after a server restart). Sign out and sign in again.",
			})
			return
		}

		reqScope := apiRequiredScope()
		aud := oidcAudience()
		jwksURI := ""
		if auth != nil {
			if auth.RequiredScope != "" {
				reqScope = auth.RequiredScope
			}
			if auth.Audience != "" {
				aud = auth.Audience
			}
			jwksURI = auth.JWKSURI()
		}

		_, jwksEntryID := FindCapturedJWKS(rec, jwksURI)

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"session":        sd,
			"required_scope": reqScope,
			"default_aud":    aud,
			"jwks_entry_id":  jwksEntryID,
		})
	}
}

// RefreshTokenHandler executes a grant_type=refresh_token backchannel exchange
// against the discovered token_endpoint and updates the session token bundle.
func RefreshTokenHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			writeProxyJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /oauth/refresh",
			})
			return
		}

		session, _ := store.Get(r, "hamza-session")
		if session.Values["profile"] == nil {
			writeProxyJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "not_authenticated",
				"message": "Please sign in first.",
			})
			return
		}

		sid, _ := session.Values["sid"].(string)
		sd := resolveSessionData(session, sessionVault)
		if sd == nil {
			writeProxyJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "missing_session_tokens",
				"message": "No active server-side token bundle found. Sign in again to refresh tokens.",
			})
			return
		}
		if sd.RefreshToken == "" {
			writeProxyJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "no_refresh_token",
				"message": "No refresh token in session. Sign in with offline_access enabled (and verify offline access / refresh tokens are allowed by your OIDC provider).",
			})
			return
		}

		oldRT := sd.RefreshToken
		reqScope := r.URL.Query().Get("scope")

		tokenSet, err := auth.RefreshTokens(r.Context(), oldRT, reqScope)
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, map[string]any{
				"error":   "refresh_failed",
				"message": err.Error(),
			})
			return
		}

		now := time.Now().UTC()
		var expiresAt time.Time
		if tokenSet.ExpiresIn > 0 {
			expiresAt = now.Add(time.Duration(tokenSet.ExpiresIn) * time.Second)
		}

		newRT := tokenSet.RefreshToken
		rotated := newRT != "" && newRT != oldRT

		updated, ok := sessionVault.UpdateSession(sid, func(cur *SessionData) {
			if tokenSet.AccessToken != "" {
				cur.AccessToken = tokenSet.AccessToken
			}
			if tokenSet.IDToken != "" {
				cur.IDToken = tokenSet.IDToken
			}
			if newRT != "" {
				cur.RefreshToken = newRT
			}
			if tokenSet.Scope != "" {
				cur.Scope = tokenSet.Scope
			}
			if tokenSet.TokenType != "" {
				cur.TokenType = tokenSet.TokenType
			}
			if tokenSet.ExpiresIn > 0 {
				cur.ExpiresIn = tokenSet.ExpiresIn
				cur.ExpiresAt = expiresAt
			}
			cur.ObtainedAt = now
			cur.RefreshCount++
			cur.RefreshHistory = append(cur.RefreshHistory, RefreshEvent{
				Timestamp:            now,
				Rotated:              rotated,
				PreviousRefreshToken: oldRT,
				NewRefreshToken:      cur.RefreshToken,
				Scope:                cur.Scope,
				ExpiresIn:            cur.ExpiresIn,
			})
		})
		if !ok {
			updated = sd
		}

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"status_code":   http.StatusOK,
			"status_text":   "200 OK",
			"rotated":       rotated,
			"refresh_count": updated.RefreshCount,
			"session":       updated,
		})
	}
}

// ReplayAuthCodeHandler intentionally replays the already-redeemed authorization code
// against /oauth/token to demonstrate RFC 6749 single-use code enforcement.
func ReplayAuthCodeHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			writeProxyJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /oauth/replay-code",
			})
			return
		}

		session, _ := store.Get(r, "hamza-session")
		if session.Values["profile"] == nil {
			writeProxyJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "not_authenticated",
				"message": "Please sign in first.",
			})
			return
		}

		sd := resolveSessionData(session, sessionVault)
		if sd == nil || sd.LastAuthCode == "" {
			writeProxyJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "no_auth_code",
				"message": "No previous authorization code recorded for this session. Sign in again first.",
			})
			return
		}

		codeVerifier := ""
		if sd.FlowOptions.PKCE && sd.CodeVerifier != "" {
			codeVerifier = sd.CodeVerifier
		}
		_, err := auth.ExchangeCode(r.Context(), sd.LastAuthCode, codeVerifier)

		if err != nil {
			writeProxyJSON(w, http.StatusOK, map[string]any{
				"rejected":    true,
				"status_code": http.StatusForbidden,
				"status_text": "Rejected (Replay Blocked)",
				"message":     "The OIDC provider rejected the replayed authorization code as expected: " + err.Error(),
			})
			return
		}

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"rejected":    false,
			"status_code": http.StatusOK,
			"status_text": "200 OK",
			"message":     "Unexpectedly accepted replayed authorization code.",
		})
	}
}

// VerifyJWTHandler cryptographically verifies a JWT signature against the JWKS
// captured in the TrafficRecorder (or fetches the discovered jwks_uri on demand).
func VerifyJWTHandler(auth *Authenticator, rec *traffic.TrafficRecorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			writeProxyJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /jwt/verify",
			})
			return
		}

		var req struct {
			Token string `json:"token"`
			Which string `json:"which"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeProxyJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_json",
				"message": "Expected JSON body with token or which field.",
			})
			return
		}

		token := strings.TrimSpace(req.Token)
		if token == "" && req.Which != "" {
			session, _ := store.Get(r, "hamza-session")
			sd := resolveSessionData(session, sessionVault)
			if sd != nil {
				switch req.Which {
				case "access_token":
					token = sd.AccessToken
				case "id_token":
					token = sd.IDToken
				}
			}
		}

		jwksURI := ""
		if auth != nil {
			jwksURI = auth.JWKSURI()
		}
		jwks, entryID := FindCapturedJWKS(rec, jwksURI)
		if jwks == nil && auth != nil {
			fetched, err := auth.FetchJWKS(r.Context())
			if err != nil {
				writeProxyJSON(w, http.StatusBadGateway, JWTVerificationResult{
					Valid:  false,
					Reason: fmt.Sprintf("Failed to fetch JWKS: %v", err),
				})
				return
			}
			jwks = fetched
			if _, freshID := FindCapturedJWKS(rec, auth.JWKSURI()); freshID > 0 {
				entryID = freshID
			}
		}

		result := VerifyJWTSignature(token, jwks, entryID)
		writeProxyJSON(w, http.StatusOK, result)
	}
}

// LogoutHandler clears the session and redirects to the provider's discovered
// end_session_endpoint (OIDC RP-Initiated Logout) or back to /.
func LogoutHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, _ := store.Get(r, "hamza-session")
		idTokenHint := ""
		if sid, _ := session.Values["sid"].(string); sid != "" {
			if sd, ok := sessionVault.GetSession(sid); ok && sd != nil {
				idTokenHint = sd.IDToken
			}
			sessionVault.DeleteSession(sid)
		}
		session.Options.MaxAge = -1
		_ = session.Save(r, w)

		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		returnTo := (&url.URL{Scheme: scheme, Host: r.Host}).String()
		target := returnTo
		if auth != nil {
			target = auth.LogoutURL(returnTo, idTokenHint)
		}

		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}
}

func generateRandomState() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
