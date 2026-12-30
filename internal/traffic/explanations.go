package traffic

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// WithExplanations returns entries with WhatToNotice populated from their
// final method, path, flow, status and bodies. Call it on freshly listed
// entries before serving them to the observer UI.
func WithExplanations(entries []TrafficEntry) []TrafficEntry {
	for i := range entries {
		entries[i].WhatToNotice = ExplainEntry(entries[i])
	}
	return entries
}

// ExplainEntry turns one captured exchange into a few plain-language bullets
// that point out what a learner should notice on this hop. It is deliberately
// provider-agnostic: it keys off standard OIDC/OAuth paths and flow labels,
// and falls back to a neutral description for unknown endpoints.
func ExplainEntry(e TrafficEntry) []string {
	path := strings.ToLower(strings.TrimSpace(e.Path))
	if path == "" {
		if u, err := url.Parse(e.URL); err == nil {
			path = strings.ToLower(u.Path)
		}
	}
	flow := strings.ToLower(strings.TrimSpace(e.Flow))
	method := strings.ToUpper(strings.TrimSpace(e.Method))
	reqBody := strings.ToLower(e.RequestBody)
	summary := strings.ToLower(e.Summary)
	status := e.StatusCode

	isFrontchannel := e.Channel == ChannelFrontchannel
	isResourceFlow := strings.HasPrefix(flow, "protected resource →") || strings.HasPrefix(flow, "resource →")
	isAPICall := strings.Contains(flow, "client → protected resource") ||
		strings.Contains(flow, "client → resource") ||
		strings.HasPrefix(path, "/api/")

	// OIDC Discovery: both the client and the protected resource fetch this.
	if strings.HasSuffix(path, "/.well-known/openid-configuration") {
		notes := []string{
			"The provider's metadata document: it advertises the authorization, token, userinfo and end-session endpoints plus the jwks_uri.",
		}
		if isResourceFlow {
			notes = append(notes,
				"The Protected Resource fetches its own discovery + JWKS copy — this is why you see a second /.well-known call after the token exchange.",
				"The client and resource should end up with the same issuer and jwks_uri; neither shares a secret or key cache with the other.",
			)
		} else {
			notes = append(notes,
				"The client uses this to learn where to send the browser (/authorize) and where to redeem codes (token endpoint).",
				"No tokens or user data are exchanged here — it is public provider configuration.",
			)
		}
		if status >= 400 {
			notes = append(notes, "Discovery failed (HTTP "+strconv.Itoa(status)+"); check OIDC_ISSUER_URL and that the provider exposes a discovery document.")
		}
		return notes
	}

	// JWKS / signing keys.
	if strings.HasSuffix(path, "/jwks.json") ||
		strings.HasSuffix(path, "/.well-known/jwks.json") ||
		strings.HasSuffix(path, "/jwks") ||
		strings.HasSuffix(path, "/certs") ||
		strings.HasSuffix(path, "/keys") ||
		strings.Contains(summary, "jwks") {
		notes := []string{
			"Public signing keys only: the verifier picks the key whose kid and alg match the JWT header.",
		}
		if isResourceFlow {
			notes = append(notes, "The Protected Resource fetches JWKS directly from the provider to validate access-token signatures.")
		} else {
			notes = append(notes, "The client fetches JWKS to verify ID-token signatures; no client secret or shared key travels here.")
		}
		if status >= 400 {
			notes = append(notes, "JWKS request failed (HTTP "+strconv.Itoa(status)+"); signature verification cannot proceed until the keys are reachable.")
		}
		return notes
	}

	// Token endpoint (backchannel): authorization-code redemption or refresh.
	if !isFrontchannel && (strings.HasSuffix(path, "/token") ||
		strings.HasSuffix(path, "/oauth/token") ||
		strings.Contains(reqBody, "grant_type=") ||
		strings.Contains(summary, "token exchange") ||
		strings.Contains(summary, "token refresh")) {
		notes := tokenEndpointNotes(reqBody, e.ResponseBody, status)
		return notes
	}

	// UserInfo endpoint.
	if strings.HasSuffix(path, "/userinfo") {
		notes := []string{
			"The client calls the provider's userinfo endpoint with the access token to read profile claims.",
		}
		notes = append(notes, "The sub claim should match the ID token's sub — the same user, fetched two different ways.")
		if status == 401 || status == 403 {
			notes = append(notes, "UserInfo rejected the access token; check its scope and expiry in the token exchange.")
		}
		return notes
	}

	if isFrontchannel {
		return frontchannelNotes(e, path, method, isAPICall, status)
	}

	if isAPICall {
		return apiCallNotes(e, path, status)
	}

	// Generic backchannel exchange.
	notes := []string{
		"Captured " + method + " " + e.Path + " between " + displayFlow(e.Flow) + ".",
	}
	if status >= 400 {
		notes = append(notes, "The request returned HTTP "+strconv.Itoa(status)+"; inspect the response body and headers for the provider's error.")
	}
	if e.Error != "" {
		notes = append(notes, "Transport error: "+e.Error)
	}
	return notes
}

func frontchannelNotes(e TrafficEntry, path, method string, isAPICall bool, status int) []string {
	q := requestQuery(e.URL)
	switch path {
	case "/login":
		notes := []string{
			"The browser is sent from the client to the provider's authorization endpoint.",
		}
		loc := responseHeader(e.ResponseHeaders, "Location")
		switch {
		case q.Get("pkce") == "1" || queryHas(loc, "code_challenge"):
			notes = append(notes, "PKCE: the authorization request carries a hashed code_challenge; only the client keeps the matching code_verifier.")
		default:
			notes = append(notes, "No PKCE challenge on this request: the authorization code is not bound to a one-time verifier.")
		}
		if q.Get("break_state") == "1" {
			notes = append(notes, "Break state is enabled: the state sent to the provider was deliberately tampered with, so /callback should reject it.")
		}
		if q.Get("break_nonce") == "1" {
			notes = append(notes, "Break nonce is enabled: the nonce sent to the provider was tampered with, so the returned ID token nonce should fail validation.")
		}
		if q.Get("offline_access") == "1" {
			notes = append(notes, "offline_access was requested so the provider can issue a refresh token.")
		}
		if q.Get("drop_scope") == "1" {
			notes = append(notes, "The API scope was dropped: expect /api/private-scoped to return 403 even though the token is valid.")
		}
		if q.Get("omit_audience") == "1" {
			notes = append(notes, "The audience parameter was omitted: expect the API's aud validation to reject the access token.")
		}
		if loc != "" && (queryHas(loc, "state") || queryHas(loc, "nonce")) {
			notes = append(notes, "The redirect carries state (CSRF binding) and nonce (ID-token replay binding) to the provider.")
		}
		return uniqueNotes(notes)
	case "/callback":
		q := requestQuery(e.URL)
		notes := []string{}
		if q.Get("error") != "" {
			notes = append(notes, "The authorization server redirected back with an authorization error instead of a code: "+q.Get("error")+".")
		} else {
			notes = append(notes, "The authorization server redirected the browser back to the client with an authorization code and the original state — the captured HTTP request is the browser's GET /callback.")
		}
		if status >= 400 || q.Get("error") != "" {
			notes = append(notes, "The callback was rejected: compare state/nonce expected by the client with what came back, then inspect the error details below.")
		} else {
			notes = append(notes, "The client checks state against this browser session, then redeems the code on the backchannel token endpoint.")
			if responseHeader(e.ResponseHeaders, "Location") != "" {
				notes = append(notes, "Success: the client stores the token bundle server-side and redirects to the user page.")
			}
		}
		return uniqueNotes(notes)
	case "/user", "/lab":
		return []string{
			"Authenticated page: the browser is now using the client session established from the ID token / userinfo claims.",
			"Tokens stay server-side; the browser only receives the signed session cookie.",
		}
	case "/logout":
		return []string{
			"The browser hits the client's logout route to clear the local session.",
			"The client then redirects to the provider's end_session_endpoint so the provider session is cleared too.",
		}
	case "/jwt/verify":
		return []string{
			"Local verification helper: the client verifies a pasted token against the provider's JWKS.",
			"The JWKS fetch (if needed) appears as a backchannel call to the provider.",
		}
	default:
		if isAPICall {
			return apiCallNotes(e, path, status)
		}
		return []string{"Frontchannel " + method + " " + e.Path + " handled by the client."}
	}
}

func apiCallNotes(e TrafficEntry, path string, status int) []string {
	notes := []string{
		"The client calls the Protected Resource with Authorization: Bearer <access_token> — the token travels in a header, not the URL.",
	}
	if strings.Contains(path, "private-scoped") {
		notes = append(notes, "This endpoint requires the API scope (read:messages by default) in addition to a valid token.")
	}
	switch {
	case status == 401:
		notes = append(notes, "401 means the API rejected the token: missing, malformed, expired, bad signature, or wrong issuer/audience. Inspect WWW-Authenticate and the resource's JWKS call.")
	case status == 403:
		notes = append(notes, "403 means the token is valid, but it lacks the scope this endpoint requires.")
	case status >= 200 && status < 300:
		notes = append(notes, "200 means the API verified the JWT signature against the provider JWKS and accepted its iss, aud, exp and scope.")
	case status >= 500:
		notes = append(notes, "The Protected Resource returned HTTP "+strconv.Itoa(status)+"; inspect its service logs.")
	}
	return notes
}

func tokenEndpointNotes(reqBody, respBody string, status int) []string {
	notes := []string{
		"Backchannel token request: the browser never sees this call or its client credentials.",
	}
	if strings.Contains(reqBody, "grant_type=refresh_token") {
		notes = append(notes, "Refresh grant: the refresh token is exchanged for a fresh access token; providers often rotate the refresh token.")
	} else {
		notes = append(notes, "Authorization-code redemption: the one-time code from /callback is exchanged for tokens.")
	}
	if strings.Contains(reqBody, "code_verifier=") {
		notes = append(notes, "PKCE proof: the code_verifier is sent here and must hash to the code_challenge from the /login redirect.")
	} else if !strings.Contains(reqBody, "grant_type=refresh_token") {
		notes = append(notes, "No code_verifier in this exchange: the code alone was sufficient (PKCE was not used).")
	}
	if strings.Contains(reqBody, "client_secret=") {
		notes = append(notes, "Confidential-client authentication uses the client secret over this backchannel request.")
	}
	if status >= 200 && status < 300 {
		notes = append(notes, tokenSuccessNote(respBody))
	} else if status >= 400 {
		notes = append(notes, "The token endpoint rejected the exchange (HTTP "+strconv.Itoa(status)+"); inspect error and error_description in the response body.")
	}
	return uniqueNotes(notes)
}

func tokenSuccessNote(respBody string) string {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(respBody), &parsed); err == nil {
		hasRefresh := false
		if _, ok := parsed["refresh_token"]; ok {
			hasRefresh = true
		}
		base := "Success: the response carries the access_token for the API and, when openid was requested, an id_token for the client."
		if hasRefresh {
			base += " A refresh_token was also issued."
		}
		return base
	}
	return "Success: the response carries the access and ID tokens (and possibly a refresh token)."
}

func displayFlow(flow string) string {
	if strings.TrimSpace(flow) == "" {
		return "the two parties"
	}
	return flow
}

func requestQuery(rawURL string) url.Values {
	u, err := url.Parse(rawURL)
	if err != nil {
		return url.Values{}
	}
	return u.Query()
}

func queryHas(rawURL, key string) bool {
	if rawURL == "" {
		return false
	}
	return requestQuery(rawURL).Has(key)
}

func responseHeader(headers map[string][]string, name string) string {
	target := strings.ToLower(name)
	for k, vals := range headers {
		if strings.ToLower(k) == target && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func uniqueNotes(notes []string) []string {
	seen := make(map[string]struct{}, len(notes))
	out := make([]string, 0, len(notes))
	for _, n := range notes {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	// Keep the callout short and scannable.
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}
