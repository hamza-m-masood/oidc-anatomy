package main

import (
	"encoding/gob"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/gorilla/sessions"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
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
// The Secure flag follows the issuer scheme (HTTPS -> true) unless
// COOKIE_SECURE explicitly overrides it.
func initSessionStore(issuerURL string) {
	store = sessions.NewCookieStore([]byte(os.Getenv("SESSION_SECRET")))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   config.SecureCookies(issuerURL),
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

// newCallbackError builds the error payload shared by the callback error page.
// The caller fills in ReturnPath once the session is known.
func newCallbackError(status int, code, title, message, hint string) *callbackErrorData {
	return &callbackErrorData{
		StatusCode: status,
		ErrorCode:  code,
		Title:      title,
		Message:    message,
		Hint:       hint,
	}
}

// CallbackHandler handles the OIDC authorization code callback after authentication.
func CallbackHandler(auth *Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := getSession(r)
		flowID, _ := session.Values["flow_id"].(string)
		pending, _ := sessionVault.TakePending(flowID)
		delete(session.Values, "flow_id")

		profile, sd, errData := runCallback(r, auth, session, pending)
		if errData != nil {
			errData.ReturnPath = callbackReturnPath(session)
			renderCallbackError(w, errData.StatusCode, *errData)
			return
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

// runCallback performs every validation and backchannel step of the
// authorization-code flow. It returns either the profile + session data or a
// ready-to-render callback error.
func runCallback(r *http.Request, auth *Authenticator, session *sessions.Session, pending *PendingFlow) (map[string]interface{}, *SessionData, *callbackErrorData) {
	q := r.URL.Query()
	if oauthErr := q.Get("error"); oauthErr != "" {
		return nil, nil, newCallbackError(http.StatusBadRequest, oauthErr,
			"Authorization Server Returned an Error", q.Get("error_description"),
			"Inspect the frontchannel /callback query parameters in the Traffic Observer.")
	}
	if errData := callbackStateError(session, pending, q.Get("state")); errData != nil {
		return nil, nil, errData
	}
	code := q.Get("code")
	if code == "" {
		return nil, nil, newCallbackError(http.StatusBadRequest, "missing_code",
			"Missing Authorization Code", "No authorization code was present on /callback.", "")
	}
	tokenSet, errData := exchangeCallbackCode(r, auth, code, pending)
	if errData != nil {
		return nil, nil, errData
	}
	idClaims, errData := verifyCallbackIDToken(r, auth, tokenSet, pending)
	if errData != nil {
		return nil, nil, errData
	}
	profile, errData := fetchCallbackProfile(r, auth, tokenSet, idClaims)
	if errData != nil {
		return nil, nil, errData
	}
	return profile, newCallbackSessionData(auth, tokenSet, code, pending), nil
}

// callbackStateError compares the state query parameter with the value stored
// for this flow (the CSRF protection check).
func callbackStateError(session *sessions.Session, pending *PendingFlow, receivedState string) *callbackErrorData {
	expectedState, _ := session.Values["state"].(string)
	if pending != nil && pending.StateExpected != "" {
		expectedState = pending.StateExpected
	}
	if expectedState != "" && receivedState == expectedState {
		return nil
	}
	errData := newCallbackError(http.StatusBadRequest, "invalid_state", "CSRF State Mismatch Rejected",
		"The state query parameter returned on /callback did not match the state stored in the client session. Token exchange was aborted.",
		"Compare the Location header in /login with the incoming /callback query parameters in the Traffic Observer.")
	errData.ExpectedState = expectedState
	errData.ReceivedState = receivedState
	return errData
}

// exchangeCallbackCode redeems the authorization code, sending the PKCE
// code_verifier only when the flow opted into PKCE.
func exchangeCallbackCode(r *http.Request, auth *Authenticator, code string, pending *PendingFlow) (*TokenResponse, *callbackErrorData) {
	codeVerifier := ""
	if pending != nil && pending.Options.PKCE {
		codeVerifier = pending.CodeVerifier
	}
	tokenSet, err := auth.ExchangeCode(r.Context(), code, codeVerifier)
	if err != nil {
		log.Printf("token exchange failed: %v", err)
		return nil, newCallbackError(http.StatusUnauthorized, "token_exchange_failed", "Authorization Code Exchange Failed",
			err.Error(), "Inspect the backchannel token endpoint request and response in the Traffic Observer.")
	}
	return tokenSet, nil
}

// verifyCallbackIDToken cryptographically verifies the ID token (when present)
// and checks that its nonce echoes the value sent on /authorize.
func verifyCallbackIDToken(r *http.Request, auth *Authenticator, tokenSet *TokenResponse, pending *PendingFlow) (map[string]any, *callbackErrorData) {
	if tokenSet.IDToken == "" {
		return nil, nil
	}
	idClaims, err := auth.ValidateIDToken(r.Context(), tokenSet.IDToken)
	if err != nil {
		log.Printf("id_token validation failed: %v", err)
		return nil, newCallbackError(http.StatusUnauthorized, "invalid_id_token", "ID Token Verification Failed",
			err.Error(), "Inspect the JWKS response and decoded id_token claims in the Traffic Observer.")
	}
	if pending != nil && pending.NonceExpected != "" {
		receivedNonce, _ := idClaims["nonce"].(string)
		if receivedNonce == "" || receivedNonce != pending.NonceExpected {
			log.Printf("id_token nonce mismatch: expected %q, received %q", pending.NonceExpected, receivedNonce)
			errData := newCallbackError(http.StatusBadRequest, "nonce_mismatch", "ID Token Nonce Mismatch Rejected",
				"The nonce inside the ID token did not match the nonce this client sent on the /authorize redirect. Login was aborted so a replayed ID token cannot be accepted.",
				"Compare the nonce parameter on the /login redirect with the decoded id_token claims in the Traffic Observer.")
			errData.ExpectedNonce = pending.NonceExpected
			errData.ReceivedNonce = receivedNonce
			return nil, errData
		}
	}
	return idClaims, nil
}

// fetchCallbackProfile loads profile claims from userinfo_endpoint, falling
// back to the verified ID token claims when userinfo fails or is unavailable.
func fetchCallbackProfile(r *http.Request, auth *Authenticator, tokenSet *TokenResponse, idClaims map[string]any) (map[string]interface{}, *callbackErrorData) {
	userClaims, err := auth.FetchUserInfo(r.Context(), tokenSet.AccessToken)
	if err != nil {
		log.Printf("userinfo lookup failed (falling back to id_token claims if present): %v", err)
		if len(idClaims) == 0 {
			return nil, newCallbackError(http.StatusInternalServerError, "userinfo_failed", "Failed to Fetch UserInfo",
				err.Error(), "")
		}
	}
	return buildUserProfile(userClaims, idClaims), nil
}

// newCallbackSessionData captures the token bundle and flow metadata that the
// Session & Tokens workspace displays.
func newCallbackSessionData(auth *Authenticator, tokenSet *TokenResponse, code string, pending *PendingFlow) *SessionData {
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
	if pending == nil {
		sd.RequestedScope = auth.RequestedScopeFor(LoginFlowOptions{})
		return sd
	}
	sd.FlowOptions = pending.Options
	sd.CodeVerifier = pending.CodeVerifier
	sd.CodeChallenge = pending.CodeChallenge
	sd.StateExpected = pending.StateExpected
	sd.StateSent = pending.StateSent
	sd.NonceSent = pending.NonceSent
	sd.Audience = pending.Audience
	sd.RequestedScope = pending.RequestedScope
	return sd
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
	ExpectedNonce string
	ReceivedNonce string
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
