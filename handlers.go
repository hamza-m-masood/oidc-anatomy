package main

import (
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

	"github.com/auth0/go-auth0/v2/authentication/oauth"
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
func HomeHandler(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "hamza-session")
	if session.Values["profile"] != nil {
		http.Redirect(w, r, "/user", http.StatusSeeOther)
		return
	}
	if err := templates.ExecuteTemplate(w, "home.html", nil); err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
	}
}

// LoginHandler redirects the user to Auth0's Universal Login page.
// Adds random state value inside cookie
func LoginHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := generateRandomState()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		session, _ := store.Get(r, "hamza-session")
		session.Values["state"] = state
		if err := session.Save(r, w); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, auth.AuthorizationURL(state), http.StatusTemporaryRedirect)
	}
}

// CallbackHandler handles the callback from Auth0 after authentication.
func CallbackHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, _ := store.Get(r, "hamza-session")

		// Verify the state parameter to prevent CSRF attacks.
		if r.URL.Query().Get("state") != session.Values["state"] {
			http.Error(w, "Invalid state parameter", http.StatusBadRequest)
			return
		}

		// Exchange the authorization code for tokens.
		tokenSet, err := auth.OAuth.LoginWithAuthCode(r.Context(), oauth.LoginWithAuthCodeRequest{
			Code:        r.URL.Query().Get("code"),
			RedirectURI: auth.CallbackURL,
		}, oauth.IDTokenValidationOptions{})
		if err != nil {
			log.Printf("token exchange failed: %v", err)
			http.Error(w, "Failed to exchange authorization code for token", http.StatusUnauthorized)
			return
		}

		// Retrieve the user's profile information.
		userInfo, err := auth.UserInfo(r.Context(), tokenSet.AccessToken)
		if err != nil {
			http.Error(w, "Failed to get user info", http.StatusInternalServerError)
			return
		}

		session.Values["access_token"] = tokenSet.AccessToken
		session.Values["profile"] = map[string]interface{}{
			"nickname": userInfo.Nickname,
			"name":     userInfo.Name,
			"picture":  userInfo.Picture,
			"email":    userInfo.Email,
		}
		if err := session.Save(r, w); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, "/user", http.StatusTemporaryRedirect)
	}
}

// UserHandler displays the authenticated user's profile and API demo panel.
func UserHandler(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "hamza-session")
	profile, ok := session.Values["profile"].(map[string]interface{})
	if !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	data := map[string]interface{}{
		"picture":        profile["picture"],
		"name":           profile["name"],
		"nickname":       profile["nickname"],
		"email":          profile["email"],
		"api_base_url":   apiBaseURL(),
		"required_scope": apiRequiredScope(),
	}

	if err := templates.ExecuteTemplate(w, "user.html", data); err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
	}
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
			accessToken, _ := session.Values["access_token"].(string)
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

	return "http://localhost:" + apiPort
}

func apiRequiredScope() string {
	if val := os.Getenv("API_REQUIRED_SCOPE"); val != "" {
		return val
	}
	return "read:messages"
}

func writeProxyJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// LogoutHandler clears the session and redirects to Auth0's logout endpoint.
func LogoutHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, _ := store.Get(r, "hamza-session")
		session.Options.MaxAge = -1
		session.Save(r, w)

		logoutURL, _ := url.Parse("https://" + auth.Domain + "/v2/logout")
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}

		returnTo, _ := url.Parse(scheme + "://" + r.Host)
		params := url.Values{}
		params.Add("returnTo", returnTo.String())
		params.Add("client_id", auth.ClientID)
		logoutURL.RawQuery = params.Encode()

		http.Redirect(w, r, logoutURL.String(), http.StatusTemporaryRedirect)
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
