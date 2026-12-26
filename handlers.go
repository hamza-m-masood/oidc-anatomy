package main

import (
	"encoding/gob"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/gorilla/sessions"
)

// store is the signed cookie store. The cookie is small (session ID + profile);
// the token bundle lives in sessionVault on the server.
var store *sessions.CookieStore

func init() {
	gob.Register(map[string]interface{}{})
}

// initSessionStore configures the signed cookie store used for browser
// sessions. The OAuth tokens themselves live in the server-side SessionVault;
// the cookie only carries the session ID and the small profile map.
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

		if getSession(r).Values["profile"] != nil {
			http.Redirect(w, r, "/user", http.StatusSeeOther)
			return
		}

		issuerURL := ""
		if auth != nil {
			issuerURL = auth.IssuerURL
		}
		data := map[string]any{
			"required_scope": requiredScopeFor(auth),
			"audience":       audienceFor(auth),
			"provider_host":  providerHostFor(auth),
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

// randomFlowValue returns a fresh expected value and the value actually sent
// to the provider. When breakValue is true the sent value is deliberately
// tampered with, which drives the lab's state/nonce mismatch scenarios.
func randomFlowValue(breakValue bool) (expected, sent string, err error) {
	expected, err = generateRandomState()
	if err != nil {
		return "", "", err
	}
	sent = expected
	if breakValue {
		prefix := expected
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		sent = "tampered-" + prefix
	}
	return expected, sent, nil
}

// LoginHandler redirects the user to the OIDC provider's authorization endpoint,
// applying any interactive OAuth learning toggles (PKCE, offline_access, scope, audience, state).
func LoginHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = auth.EnsureDiscovery(r.Context())
		opts := parseLoginFlowOptions(r)

		stateExpected, stateSent, err := randomFlowValue(opts.BreakState)
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		// The nonce binds this login attempt to the ID token that comes back,
		// so a captured ID token cannot be replayed in another login (Part 7).
		nonceExpected, nonceSent, err := randomFlowValue(opts.BreakNonce)
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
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

		session := getSession(r)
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
		session := getSession(r)
		flowID, _ := session.Values["flow_id"].(string)
		pending, _ := sessionVault.TakePending(flowID)
		delete(session.Values, "flow_id")

		// reject renders the shared callback error page. Each early return
		// below just picks the status, code, title, message and hint.
		reject := func(status int, code, title, message, hint string) {
			renderCallbackError(w, status, callbackErrorData{
				StatusCode: status,
				ErrorCode:  code,
				Title:      title,
				Message:    message,
				Hint:       hint,
				ReturnPath: callbackReturnPath(session),
			})
		}

		if oauthErr := r.URL.Query().Get("error"); oauthErr != "" {
			reject(http.StatusBadRequest, oauthErr, "Authorization Server Returned an Error",
				r.URL.Query().Get("error_description"),
				"Inspect the frontchannel /callback query parameters in the Traffic Observer.")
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
			reject(http.StatusBadRequest, "missing_code", "Missing Authorization Code",
				"No authorization code was present on /callback.", "")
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
			reject(http.StatusUnauthorized, "token_exchange_failed", "Authorization Code Exchange Failed",
				err.Error(), "Inspect the backchannel token endpoint request and response in the Traffic Observer.")
			return
		}

		// Cryptographically verify the OIDC ID token against the discovered JWKS.
		var idClaims map[string]any
		if tokenSet.IDToken != "" {
			idClaims, err = auth.ValidateIDToken(r.Context(), tokenSet.IDToken)
			if err != nil {
				log.Printf("id_token validation failed: %v", err)
				reject(http.StatusUnauthorized, "invalid_id_token", "ID Token Verification Failed",
					err.Error(), "Inspect the JWKS response and decoded id_token claims in the Traffic Observer.")
				return
			}
		}

		// Verify the nonce: the ID token must echo the value this client sent
		// on /authorize, which rejects replayed ID tokens from other logins.
		if pending != nil && pending.NonceExpected != "" && tokenSet.IDToken != "" {
			receivedNonce, _ := idClaims["nonce"].(string)
			if receivedNonce == "" || receivedNonce != pending.NonceExpected {
				log.Printf("id_token nonce mismatch: expected %q, received %q", pending.NonceExpected, receivedNonce)
				reject(http.StatusBadRequest, "nonce_mismatch", "ID Token Nonce Mismatch Rejected",
					"The nonce inside the ID token did not match the nonce this client sent on the /authorize redirect. Login was aborted so a replayed ID token cannot be accepted.",
					"Compare the nonce parameter on the /login redirect with the decoded id_token claims in the Traffic Observer.")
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
				reject(http.StatusInternalServerError, "userinfo_failed", "Failed to Fetch UserInfo",
					err.Error(), "")
				return
			}
		}
		profile := buildUserProfile(userClaims, idClaims)

		now := time.Now().UTC()
		sd := &SessionData{
			AccessToken:  tokenSet.AccessToken,
			IDToken:      tokenSet.IDToken,
			RefreshToken: tokenSet.RefreshToken,
			TokenType:    tokenSet.TokenType,
			Scope:        tokenSet.Scope,
			ExpiresIn:    tokenSet.ExpiresIn,
			ObtainedAt:   now,
			ExpiresAt:    tokenSet.ExpiresAt(now),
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
	// Reading from a nil map is safe in Go, so claimString handles missing maps.
	pick := func(keys ...string) string {
		for _, k := range keys {
			if s := claimString(userInfo, k); s != "" {
				return s
			}
			if s := claimString(idClaims, k); s != "" {
				return s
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

// claimString returns claims[key] when it is a non-empty string.
func claimString(claims map[string]any, key string) string {
	s, _ := claims[key].(string)
	return s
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
	return map[string]interface{}{
		"picture":        profile["picture"],
		"name":           profile["name"],
		"nickname":       profile["nickname"],
		"email":          profile["email"],
		"api_base_url":   apiBaseURL(),
		"required_scope": requiredScopeFor(auth),
		"audience":       audienceFor(auth),
		"provider_host":  providerHostFor(auth),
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

// LogoutHandler clears the session and redirects to the provider's discovered
// end_session_endpoint (OIDC RP-Initiated Logout) or back to /.
func LogoutHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := getSession(r)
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

// generateRandomState returns a URL-safe random value for OAuth state/nonce.
func generateRandomState() (string, error) {
	return randomURLToken(32)
}
