package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/auth0/go-auth0/v2/authentication"
)

// Authenticator wraps the go-auth0 authentication client.
type Authenticator struct {
	*authentication.Authentication
	Domain        string
	ClientID      string
	CallbackURL   string
	Audience      string
	RequiredScope string
	Scope         string
	HTTPClient    *http.Client
}

// NewAuthenticator creates and configures a new Authenticator.
func NewAuthenticator(extraOpts ...authentication.Option) (*Authenticator, error) {
	domain := os.Getenv("AUTH0_DOMAIN")
	clientID := os.Getenv("AUTH0_CLIENT_ID")
	clientSecret := os.Getenv("AUTH0_CLIENT_SECRET")
	callbackURL := os.Getenv("AUTH0_CALLBACK_URL")
	audience := os.Getenv("AUTH0_AUDIENCE")
	if audience == "" {
		audience = "https://myapp-api"
	}
	requiredScope := os.Getenv("API_REQUIRED_SCOPE")
	if requiredScope == "" {
		requiredScope = "read:messages"
	}

	opts := []authentication.Option{
		authentication.WithClientID(clientID),
		authentication.WithClientSecret(clientSecret),
	}
	opts = append(opts, extraOpts...)

	authClient, err := authentication.New(
		context.Background(),
		domain,
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize authentication client: %w", err)
	}

	return &Authenticator{
		Authentication: authClient,
		Domain:         domain,
		ClientID:       clientID,
		CallbackURL:    callbackURL,
		Audience:       audience,
		RequiredScope:  requiredScope,
		Scope:          "openid profile email " + requiredScope,
	}, nil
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

// RequestedScopeFor builds the OAuth scope string for the given flow options.
func (a *Authenticator) RequestedScopeFor(opts LoginFlowOptions) string {
	scopes := []string{"openid", "profile", "email"}
	if !opts.DropAPIScope && a.RequiredScope != "" {
		scopes = append(scopes, a.RequiredScope)
	}
	if opts.OfflineAccess {
		scopes = append(scopes, "offline_access")
	}
	return strings.Join(scopes, " ")
}

// AuthorizationURL builds the default /authorize URL to redirect users
// to Auth0's Universal Login page.
func (a *Authenticator) AuthorizationURL(state string) string {
	return a.AuthorizationURLWithOptions(state, LoginFlowOptions{}, "")
}

// AuthorizationURLWithOptions builds the /authorize URL incorporating PKCE,
// offline_access, audience omission, and scope toggles.
func (a *Authenticator) AuthorizationURLWithOptions(state string, opts LoginFlowOptions, codeChallenge string) string {
	u, _ := url.Parse("https://" + a.Domain + "/authorize")
	params := url.Values{
		"response_type": {"code"},
		"client_id":     {a.ClientID},
		"redirect_uri":  {a.CallbackURL},
		"scope":         {a.RequestedScopeFor(opts)},
		"state":         {state},
	}
	if !opts.OmitAudience && a.Audience != "" {
		params.Set("audience", a.Audience)
	}
	if opts.PKCE && codeChallenge != "" {
		params.Set("code_challenge", codeChallenge)
		params.Set("code_challenge_method", "S256")
	}
	u.RawQuery = params.Encode()
	return u.String()
}

// FetchJWKS fetches /.well-known/jwks.json through the authenticator's HTTP client
// (so the backchannel call is recorded in the Traffic Inspector).
func (a *Authenticator) FetchJWKS(ctx context.Context) (*JWKS, error) {
	if a == nil || a.Domain == "" {
		return nil, fmt.Errorf("authenticator domain is not configured")
	}
	client := a.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Domain+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return nil, err
	}
	var doc JWKS
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}
