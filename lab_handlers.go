package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/sessions"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// Token modes understood by /call-api.
const (
	tokenModeNone          = "none"
	tokenModeSessionAccess = "session_access_token"
	tokenModeTampered      = "tampered_token"
)

type apiDemoTarget struct {
	path      string
	tokenMode string
}

// allowedAPITargets is a fixed allow-list, so /call-api can never be used as
// an open proxy to arbitrary paths on the API server.
var allowedAPITargets = map[string]apiDemoTarget{
	"public":           {path: "/api/public", tokenMode: tokenModeNone},
	"private":          {path: "/api/private", tokenMode: tokenModeSessionAccess},
	"private-scoped":   {path: "/api/private-scoped", tokenMode: tokenModeSessionAccess},
	"private-no-token": {path: "/api/private", tokenMode: tokenModeNone},
	"private-tampered": {path: "/api/private", tokenMode: tokenModeTampered},
}

// CallAPIHandler proxies demo calls from the /user UI to the protected API server.
func CallAPIHandler(w http.ResponseWriter, r *http.Request) {
	NewCallAPIHandler(apiBaseURL(), &http.Client{Timeout: 5 * time.Second})(w, r)
}

// NewCallAPIHandler constructs the proxy handler using the given API base URL and HTTP client.
func NewCallAPIHandler(baseURL string, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost, "Use POST /call-api?target=...") {
			return
		}
		session, ok := signedInSession(w, r)
		if !ok {
			return
		}

		target, ok := allowedAPITargets[r.URL.Query().Get("target")]
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "invalid_target", "Unsupported API demo target.")
			return
		}

		endpointURL := strings.TrimRight(baseURL, "/") + target.path
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpointURL, nil)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "request_build_failed", "Failed to build request to API server.")
			return
		}
		if !attachDemoToken(w, session, target.tokenMode, req) {
			return
		}

		resp, err := client.Do(req)
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, map[string]any{
				"error":   "api_unreachable",
				"message": fmt.Sprintf("Could not reach the API server at %s. Start it with: go run ./cmd/api", baseURL),
				"request": apiRequestInfo(endpointURL, target.tokenMode),
			})
			return
		}
		defer resp.Body.Close()

		rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, "read_failed", "Failed to read API response body.")
			return
		}
		body := any(string(rawBody))
		if json.Valid(rawBody) {
			body = json.RawMessage(rawBody)
		}

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"request":     apiRequestInfo(endpointURL, target.tokenMode),
			"status_code": resp.StatusCode,
			"status_text": resp.Status,
			"body":        body,
		})
	}
}

// attachDemoToken adds the Authorization header required by tokenMode. It
// writes the error response and returns false when the session has no token.
func attachDemoToken(w http.ResponseWriter, session *sessions.Session, tokenMode string, req *http.Request) bool {
	switch tokenMode {
	case tokenModeSessionAccess:
		var accessToken string
		if sd := resolveSessionData(session, sessionVault); sd != nil {
			accessToken = sd.AccessToken
		}
		if accessToken == "" {
			writeJSONError(w, http.StatusUnauthorized, "missing_session_token", "No access token found in session. Please sign out and sign in again.")
			return false
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
	case tokenModeTampered:
		req.Header.Set("Authorization", "Bearer tampered-token")
	}
	return true
}

func apiRequestInfo(endpointURL, tokenMode string) map[string]string {
	return map[string]string{
		"method":     http.MethodGet,
		"url":        endpointURL,
		"token_mode": tokenMode,
	}
}

// SessionTokensHandler returns the authenticated session's tokens and login flow
// metadata for the Session & Token Inspector UI.
func SessionTokensHandler(auth *Authenticator, rec *traffic.TrafficRecorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !requireMethod(w, r, http.MethodGet, "Use GET /session/tokens") {
			return
		}
		session, ok := signedInSession(w, r)
		if !ok {
			return
		}

		sd := resolveSessionData(session, sessionVault)
		if sd == nil {
			writeJSONError(w, http.StatusNotFound, "session_expired", "Server-side token store was cleared (for example after a server restart). Sign out and sign in again.")
			return
		}

		aud := oidcAudience()
		jwksURI := ""
		if auth != nil {
			if auth.Audience != "" {
				aud = auth.Audience
			}
			jwksURI = auth.JWKSURI()
		}
		_, jwksEntryID := FindCapturedJWKS(rec, jwksURI)

		writeProxyJSON(w, http.StatusOK, map[string]any{
			"session":        sd,
			"required_scope": requiredScopeFor(auth),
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
		if !requireMethod(w, r, http.MethodPost, "Use POST /oauth/refresh") {
			return
		}
		session, ok := signedInSession(w, r)
		if !ok {
			return
		}

		sid, _ := session.Values["sid"].(string)
		sd := resolveSessionData(session, sessionVault)
		if sd == nil {
			writeJSONError(w, http.StatusBadRequest, "missing_session_tokens", "No active server-side token bundle found. Sign in again to refresh tokens.")
			return
		}
		if sd.RefreshToken == "" {
			writeJSONError(w, http.StatusBadRequest, "no_refresh_token", "No refresh token in session. Sign in with offline_access enabled (and verify offline access / refresh tokens are allowed by your OIDC provider).")
			return
		}

		oldRefreshToken := sd.RefreshToken
		reqScope := r.URL.Query().Get("scope")
		tokenSet, err := auth.RefreshTokens(r.Context(), oldRefreshToken, reqScope)
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, map[string]any{
				"error":   "refresh_failed",
				"message": err.Error(),
			})
			return
		}

		now := time.Now().UTC()
		rotated := tokenSet.RefreshToken != "" && tokenSet.RefreshToken != oldRefreshToken
		updated, ok := sessionVault.UpdateSession(sid, func(cur *SessionData) {
			cur.applyTokenRefresh(tokenSet, oldRefreshToken, rotated, now)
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
		if !requireMethod(w, r, http.MethodPost, "Use POST /oauth/replay-code") {
			return
		}
		session, ok := signedInSession(w, r)
		if !ok {
			return
		}

		sd := resolveSessionData(session, sessionVault)
		if sd == nil || sd.LastAuthCode == "" {
			writeJSONError(w, http.StatusBadRequest, "no_auth_code", "No previous authorization code recorded for this session. Sign in again first.")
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
		if !requireMethod(w, r, http.MethodPost, "Use POST /jwt/verify") {
			return
		}

		var req struct {
			Token string `json:"token"`
			Which string `json:"which"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json", "Expected JSON body with token or which field.")
			return
		}

		token := strings.TrimSpace(req.Token)
		if token == "" && req.Which != "" {
			token = sessionTokenByWhich(r, req.Which)
		}

		jwks, entryID, err := findOrFetchJWKS(r, auth, rec)
		if err != nil {
			writeProxyJSON(w, http.StatusBadGateway, JWTVerificationResult{
				Valid:  false,
				Reason: fmt.Sprintf("Failed to fetch JWKS: %v", err),
			})
			return
		}

		writeProxyJSON(w, http.StatusOK, VerifyJWTSignature(token, jwks, entryID))
	}
}

// findOrFetchJWKS prefers a JWKS already captured in the TrafficRecorder and
// falls back to fetching the discovered jwks_uri on demand.
func findOrFetchJWKS(r *http.Request, auth *Authenticator, rec *traffic.TrafficRecorder) (*JWKS, int64, error) {
	jwksURI := ""
	if auth != nil {
		jwksURI = auth.JWKSURI()
	}
	jwks, entryID := FindCapturedJWKS(rec, jwksURI)
	if jwks != nil || auth == nil {
		return jwks, entryID, nil
	}
	fetched, err := auth.FetchJWKS(r.Context())
	if err != nil {
		return nil, 0, err
	}
	if _, freshID := FindCapturedJWKS(rec, auth.JWKSURI()); freshID > 0 {
		entryID = freshID
	}
	return fetched, entryID, nil
}

// sessionTokenByWhich returns the named token from the current session vault.
func sessionTokenByWhich(r *http.Request, which string) string {
	sd := resolveSessionData(getSession(r), sessionVault)
	if sd == nil {
		return ""
	}
	switch which {
	case "access_token":
		return sd.AccessToken
	case "id_token":
		return sd.IDToken
	default:
		return ""
	}
}
