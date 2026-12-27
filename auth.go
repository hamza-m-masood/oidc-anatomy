package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
)

// OIDCDiscovery holds the endpoints advertised by /.well-known/openid-configuration.
type OIDCDiscovery struct {
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	UserInfoEndpoint       string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                string   `json:"jwks_uri"`
	EndSessionEndpoint     string   `json:"end_session_endpoint,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	GrantTypesSupported    []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethods   []string `json:"code_challenge_methods_supported,omitempty"`
	ResponseTypesSupported []string `json:"response_types_supported,omitempty"`
	IDTokenSigningAlgs     []string `json:"id_token_signing_alg_values_supported,omitempty"`
}

// TokenResponse represents a standard RFC 6749 / OIDC token endpoint JSON response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
}

// ExpiresAt converts the relative expires_in value into an absolute time.
// It returns the zero time when the provider did not send expires_in.
func (t *TokenResponse) ExpiresAt(now time.Time) time.Time {
	if t == nil || t.ExpiresIn <= 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(t.ExpiresIn) * time.Second)
}

// OAuthErrorResponse represents an RFC 6749 §5.2 error payload from a token endpoint.
type OAuthErrorResponse struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *OAuthErrorResponse) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	if e.Code != "" {
		return e.Code
	}
	return "oauth error"
}

// Authenticator is a provider-agnostic OpenID Connect / OAuth 2.0 client backed
// by standard OIDC Discovery (/.well-known/openid-configuration).
type Authenticator struct {
	IssuerURL      string
	ClientID       string
	ClientSecret   string
	CallbackURL    string
	Audience       string
	AudienceParam  string
	BaseScopes     string
	RequiredScope  string
	LogoutEndpoint string
	HTTPClient     *http.Client

	mu        sync.RWMutex
	Discovery *OIDCDiscovery
}

// envOrDefault returns the trimmed value of name, or fallback when unset.
func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

// NewAuthenticator creates an OIDC client from environment variables and runs
// OIDC Discovery against <OIDC_ISSUER_URL>/.well-known/openid-configuration.
//
// OIDC_* variables take precedence; the legacy AUTH0_* names are accepted as
// fallbacks for backward compatibility.
func NewAuthenticator(ctx context.Context, httpClient *http.Client) (*Authenticator, error) {
	issuerURL := resolveOIDCIssuerURL()
	if issuerURL == "" {
		return nil, errors.New("OIDC_ISSUER_URL (or AUTH0_DOMAIN) is required")
	}

	clientID := envOrFallback("OIDC_CLIENT_ID", "AUTH0_CLIENT_ID")
	if clientID == "" {
		return nil, errors.New("OIDC_CLIENT_ID (or AUTH0_CLIENT_ID) is required")
	}

	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	auth := &Authenticator{
		IssuerURL:      issuerURL,
		ClientID:       clientID,
		ClientSecret:   envOrFallback("OIDC_CLIENT_SECRET", "AUTH0_CLIENT_SECRET"),
		CallbackURL:    envOrDefault("OIDC_CALLBACK_URL", envOrDefault("AUTH0_CALLBACK_URL", config.DefaultCallbackURL)),
		Audience:       envOrFallback("OIDC_AUDIENCE", "AUTH0_AUDIENCE"),
		AudienceParam:  envOrDefault("OIDC_AUDIENCE_PARAM", config.DefaultAudienceParam),
		BaseScopes:     envOrDefault("OIDC_SCOPES", config.DefaultBaseScopes),
		RequiredScope:  envOrDefault("API_REQUIRED_SCOPE", config.DefaultAPIRequiredScope),
		LogoutEndpoint: strings.TrimSpace(os.Getenv("OIDC_LOGOUT_URL")),
		HTTPClient:     httpClient,
	}

	if _, err := auth.Discover(ctx); err != nil {
		return nil, fmt.Errorf("OIDC discovery failed for %s: %w", issuerURL, err)
	}

	return auth, nil
}

func (a *Authenticator) httpClient() *http.Client {
	if a != nil && a.HTTPClient != nil {
		return a.HTTPClient
	}
	return http.DefaultClient
}

// DiscoveryURL returns the standard OIDC Discovery document URL for the issuer.
func (a *Authenticator) DiscoveryURL() string {
	return strings.TrimRight(a.IssuerURL, "/") + "/.well-known/openid-configuration"
}

// ProviderHost returns the host portion of the configured issuer URL for display.
func (a *Authenticator) ProviderHost() string {
	if a == nil || a.IssuerURL == "" {
		return ""
	}
	u, err := url.Parse(a.IssuerURL)
	if err != nil {
		return a.IssuerURL
	}
	return u.Host
}

// Discover fetches and caches /.well-known/openid-configuration through the
// configured HTTPClient (so the call is captured by the Traffic Inspector).
func (a *Authenticator) Discover(ctx context.Context) (*OIDCDiscovery, error) {
	if a == nil || a.IssuerURL == "" {
		return nil, errors.New("issuer URL is not configured")
	}

	doc, err := a.fetchDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.Discovery = doc
	a.mu.Unlock()
	return doc, nil
}

// fetchDiscovery performs the discovery HTTP request and validates the document.
func (a *Authenticator) fetchDiscovery(ctx context.Context) (*OIDCDiscovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.DiscoveryURL(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return decodeDiscovery(body)
}

// decodeDiscovery parses and validates an OIDC discovery document.
func decodeDiscovery(body []byte) (*OIDCDiscovery, error) {
	var doc OIDCDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid OIDC discovery JSON: %w", err)
	}
	if doc.Issuer == "" || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, errors.New("OIDC discovery document missing required endpoints (issuer, authorization_endpoint, token_endpoint, jwks_uri)")
	}
	return &doc, nil
}

// authEndpoint returns the discovered authorization_endpoint, or the
// conventional <issuer>/authorize fallback when discovery has not run.
func (a *Authenticator) authEndpoint() string {
	a.mu.RLock()
	doc := a.Discovery
	a.mu.RUnlock()
	if doc != nil && doc.AuthorizationEndpoint != "" {
		return doc.AuthorizationEndpoint
	}
	return strings.TrimRight(a.IssuerURL, "/") + "/authorize"
}

// EnsureDiscovery returns the cached discovery document, fetching it if needed.
func (a *Authenticator) EnsureDiscovery(ctx context.Context) (*OIDCDiscovery, error) {
	a.mu.RLock()
	doc := a.Discovery
	a.mu.RUnlock()
	if doc != nil {
		return doc, nil
	}
	return a.Discover(ctx)
}

// JWKSURI returns the discovered jwks_uri if available.
func (a *Authenticator) JWKSURI() string {
	if a == nil {
		return ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.Discovery != nil {
		return a.Discovery.JWKSURI
	}
	return ""
}

// GeneratePKCE creates a cryptographically random RFC 7636 code_verifier
// and its S256 code_challenge = BASE64URL(SHA256(code_verifier)).
func GeneratePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// RequestedScopeFor builds the OAuth/OIDC scope string for the given flow options.
func (a *Authenticator) RequestedScopeFor(opts LoginFlowOptions) string {
	base := a.BaseScopes
	if strings.TrimSpace(base) == "" {
		base = config.DefaultBaseScopes
	}
	scopes := strings.Fields(base)
	seen := make(map[string]bool, len(scopes)+2)
	for _, s := range scopes {
		seen[s] = true
	}

	if !opts.DropAPIScope && a.RequiredScope != "" && !seen[a.RequiredScope] {
		scopes = append(scopes, a.RequiredScope)
		seen[a.RequiredScope] = true
	}
	if opts.OfflineAccess && !seen["offline_access"] {
		scopes = append(scopes, "offline_access")
	}
	return strings.Join(scopes, " ")
}

// AuthorizationURL builds the default authorization endpoint URL.
func (a *Authenticator) AuthorizationURL(state string) string {
	// The plain variant is only used outside the login flow (no pending-flow
	// nonce to echo), so it sends no nonce.
	return a.AuthorizationURLWithOptions(state, "", LoginFlowOptions{}, "")
}

// AuthorizationURLWithOptions builds the OIDC authorization endpoint URL
// incorporating PKCE, offline_access, audience/resource, and scope toggles.
func (a *Authenticator) AuthorizationURLWithOptions(state, nonce string, opts LoginFlowOptions, codeChallenge string) string {
	endpoint := a.authEndpoint()
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	params := u.Query()
	params.Set("response_type", "code")
	params.Set("client_id", a.ClientID)
	params.Set("redirect_uri", a.CallbackURL)
	params.Set("scope", a.RequestedScopeFor(opts))
	params.Set("state", state)
	if nonce != "" {
		params.Set("nonce", nonce)
	}

	audParam := a.AudienceParam
	if audParam == "" {
		audParam = config.DefaultAudienceParam
	}
	if !opts.OmitAudience && a.Audience != "" && !strings.EqualFold(audParam, "none") {
		params.Set(audParam, a.Audience)
	}
	if opts.PKCE && codeChallenge != "" {
		params.Set("code_challenge", codeChallenge)
		params.Set("code_challenge_method", "S256")
	}
	u.RawQuery = params.Encode()
	return u.String()
}

// tokenRequestForm builds the form fields shared by every token grant:
// grant_type and client_id, plus client_secret for confidential clients.
func (a *Authenticator) tokenRequestForm(grantType string) url.Values {
	form := url.Values{
		"grant_type": {grantType},
		"client_id":  {a.ClientID},
	}
	if a.ClientSecret != "" {
		form.Set("client_secret", a.ClientSecret)
	}
	return form
}

// ExchangeCode executes a standard RFC 6749 authorization_code token exchange
// (with optional RFC 7636 PKCE code_verifier) against the discovered token_endpoint.
func (a *Authenticator) ExchangeCode(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	doc, err := a.EnsureDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	form := a.tokenRequestForm("authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", a.CallbackURL)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	return a.postTokenEndpoint(ctx, doc.TokenEndpoint, form)
}

// RefreshTokens executes a standard RFC 6749 refresh_token grant against the
// discovered token_endpoint.
func (a *Authenticator) RefreshTokens(ctx context.Context, refreshToken, scope string) (*TokenResponse, error) {
	doc, err := a.EnsureDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	form := a.tokenRequestForm("refresh_token")
	form.Set("refresh_token", refreshToken)
	if scope != "" {
		form.Set("scope", scope)
	}

	return a.postTokenEndpoint(ctx, doc.TokenEndpoint, form)
}

func (a *Authenticator) postTokenEndpoint(ctx context.Context, endpoint string, form url.Values) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var oauthErr OAuthErrorResponse
		if json.Unmarshal(raw, &oauthErr) == nil && oauthErr.Code != "" {
			return nil, &oauthErr
		}
		return nil, fmt.Errorf("token endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var tok TokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("failed to parse token response JSON: %w", err)
	}
	return &tok, nil
}

// FetchJWKS fetches the provider's JWKS from the discovered jwks_uri through
// the authenticator's HTTP client (recording the backchannel call).
func (a *Authenticator) FetchJWKS(ctx context.Context) (*JWKS, error) {
	doc, err := a.EnsureDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	var docJWKS JWKS
	if err := json.Unmarshal(raw, &docJWKS); err != nil {
		return nil, fmt.Errorf("failed to decode JWKS JSON: %w", err)
	}
	return &docJWKS, nil
}

// ValidateIDToken verifies an OIDC ID Token's cryptographic signature against
// the discovered jwks_uri and validates iss, aud, and exp per OIDC Core §3.1.3.7.
func (a *Authenticator) ValidateIDToken(ctx context.Context, rawIDToken string) (map[string]any, error) {
	if strings.TrimSpace(rawIDToken) == "" {
		return nil, errors.New("missing id_token in token response")
	}

	doc, err := a.EnsureDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	jwks, err := a.FetchJWKS(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS for ID token verification: %w", err)
	}

	res := VerifyJWTSignature(rawIDToken, jwks, 0)
	if !res.Valid {
		return nil, fmt.Errorf("invalid id_token signature: %s", res.Reason)
	}

	claims, err := parseIDTokenClaims(rawIDToken)
	if err != nil {
		return nil, err
	}

	if err := validateIDTokenClaims(claims, doc.Issuer, a.ClientID); err != nil {
		return nil, err
	}
	return claims, nil
}

// validateIDTokenClaims checks the claims OIDC Core §3.1.3.7 requires the
// client to verify: issuer, audience, and expiry (with one minute of clock skew).
func validateIDTokenClaims(claims map[string]any, issuer, clientID string) error {
	if iss, _ := claims["iss"].(string); iss != issuer {
		return fmt.Errorf("id_token iss mismatch: got %q, expected %q", iss, issuer)
	}

	if !claimAudienceContains(claims["aud"], clientID) {
		return fmt.Errorf("id_token aud does not include client_id %q", clientID)
	}

	if expFloat, ok := claims["exp"].(float64); ok {
		if time.Now().After(time.Unix(int64(expFloat), 0).Add(time.Minute)) {
			return errors.New("id_token is expired")
		}
	}
	return nil
}

// parseIDTokenClaims decodes the payload segment of a compact JWT. The
// signature has already been checked by VerifyJWTSignature before this runs.
func parseIDTokenClaims(rawIDToken string) (map[string]any, error) {
	parts := strings.Split(rawIDToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("id_token is not a 3-segment JWT")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode id_token payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal id_token claims: %w", err)
	}
	return claims, nil
}

func claimAudienceContains(audClaim any, expected string) bool {
	switch v := audClaim.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

// FetchUserInfo calls the discovered userinfo_endpoint with the Bearer access token.
// Returns (nil, nil) if the provider does not advertise a userinfo_endpoint.
func (a *Authenticator) FetchUserInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	doc, err := a.EnsureDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.UserInfoEndpoint == "" {
		return nil, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse userinfo JSON: %w", err)
	}
	return claims, nil
}

// LogoutURL constructs the RP-Initiated Logout URL using the discovered
// end_session_endpoint (with optional OIDC_LOGOUT_URL override or legacy Auth0
// fallback). If the provider has no logout endpoint, returns returnTo directly.
func (a *Authenticator) LogoutURL(returnTo, idTokenHint string) string {
	a.mu.RLock()
	doc := a.Discovery
	a.mu.RUnlock()

	endpoint := a.LogoutEndpoint
	if endpoint == "" && doc != nil {
		endpoint = doc.EndSessionEndpoint
	}

	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil {
			return returnTo
		}
		params := u.Query()
		params.Set("post_logout_redirect_uri", returnTo)
		if a.ClientID != "" {
			params.Set("client_id", a.ClientID)
		}
		if idTokenHint != "" {
			params.Set("id_token_hint", idTokenHint)
		}
		u.RawQuery = params.Encode()
		return u.String()
	}

	// Legacy fallback for Auth0 tenants without end_session_endpoint in discovery.
	if host := a.ProviderHost(); strings.HasSuffix(strings.ToLower(host), ".auth0.com") {
		u, _ := url.Parse("https://" + host + "/v2/logout")
		params := url.Values{
			"returnTo":  {returnTo},
			"client_id": {a.ClientID},
		}
		u.RawQuery = params.Encode()
		return u.String()
	}

	return returnTo
}
