package traffic

import (
	"strings"
	"testing"
)

func joinNotes(notes []string) string {
	return strings.ToLower(strings.Join(notes, " | "))
}

func TestExplainEntryDiscovery(t *testing.T) {
	client := TrafficEntry{
		Channel: ChannelBackchannel,
		Flow:    "Client → OIDC Provider",
		Method:  "GET",
		Path:    "/.well-known/openid-configuration",
		Summary: "OIDC Discovery",
	}
	notes := ExplainEntry(client)
	if len(notes) < 2 {
		t.Fatalf("expected discovery notes, got %v", notes)
	}
	if got := joinNotes(notes); !strings.Contains(got, "metadata") || !strings.Contains(got, "authorization") {
		t.Errorf("client discovery notes missing expected explanation: %v", notes)
	}

	resource := client
	resource.Flow = "Protected Resource → OIDC Provider"
	rnotes := ExplainEntry(resource)
	if got := joinNotes(rnotes); !strings.Contains(got, "protected resource") {
		t.Errorf("resource discovery notes should explain the second discovery call: %v", rnotes)
	}
}

func TestExplainEntryJWKS(t *testing.T) {
	notes := ExplainEntry(TrafficEntry{
		Channel: ChannelBackchannel,
		Flow:    "Protected Resource → OIDC Provider",
		Method:  "GET",
		Path:    "/realms/demo/protocol/openid-connect/certs",
	})
	if got := joinNotes(notes); !strings.Contains(got, "public signing keys") || !strings.Contains(got, "jwks") {
		t.Errorf("JWKS notes missing expected content: %v", notes)
	}
}

func TestExplainEntryTokenExchange(t *testing.T) {
	entry := TrafficEntry{
		Channel:      ChannelBackchannel,
		Flow:         "Client → OIDC Provider",
		Method:       "POST",
		Path:         "/token",
		Summary:      "Token Exchange (PKCE)",
		RequestBody:  "grant_type=authorization_code&code=abc&code_verifier=verifier&client_secret=secret",
		StatusCode:   200,
		ResponseBody: `{"access_token":"a","id_token":"i","refresh_token":"r"}`,
	}
	notes := ExplainEntry(entry)
	got := joinNotes(notes)
	for _, want := range []string{"code_verifier", "client secret", "refresh_token", "access_token"} {
		if !strings.Contains(got, want) {
			t.Errorf("token notes missing %q: %v", want, notes)
		}
	}
}

func TestExplainEntryTokenRefreshAndError(t *testing.T) {
	entry := TrafficEntry{
		Channel:     ChannelBackchannel,
		Flow:        "Client → OIDC Provider",
		Method:      "POST",
		Path:        "/oauth/token",
		RequestBody: "grant_type=refresh_token&refresh_token=r",
		StatusCode:  400,
	}
	got := joinNotes(ExplainEntry(entry))
	if !strings.Contains(got, "refresh") || !strings.Contains(got, "rejected") {
		t.Errorf("expected refresh + rejection notes, got %v", ExplainEntry(entry))
	}
}

func TestExplainEntryFrontchannelLogin(t *testing.T) {
	location := "https://idp.example.com/authorize?response_type=code&state=s&nonce=n&code_challenge=c"
	entry := TrafficEntry{
		Channel:         ChannelFrontchannel,
		Flow:            "Browser → Client",
		Method:          "GET",
		Path:            "/login",
		URL:             "http://localhost:3000/login?pkce=1&break_nonce=1&offline_access=1",
		StatusCode:      307,
		ResponseHeaders: map[string][]string{"Location": {location}},
	}
	got := joinNotes(ExplainEntry(entry))
	for _, want := range []string{"code_challenge", "break nonce", "offline_access", "nonce"} {
		if !strings.Contains(got, want) {
			t.Errorf("login notes missing %q: %v", want, ExplainEntry(entry))
		}
	}

	plain := entry
	plain.URL = "http://localhost:3000/login"
	plain.ResponseHeaders = map[string][]string{"Location": {"https://idp.example.com/authorize?state=s"}}
	if got := joinNotes(ExplainEntry(plain)); !strings.Contains(got, "no pkce") {
		t.Errorf("expected no-PKCE note, got %v", ExplainEntry(plain))
	}
}

func TestExplainEntryCallback(t *testing.T) {
	entry := TrafficEntry{
		Channel:    ChannelFrontchannel,
		Flow:       "Browser → Client",
		Method:     "GET",
		Path:       "/callback",
		URL:        "http://localhost:3000/callback?code=abc&state=s",
		StatusCode: 307,
		ResponseHeaders: map[string][]string{
			"Location": {"/user"},
		},
	}
	got := joinNotes(ExplainEntry(entry))
	if !strings.Contains(got, "authorization code") || !strings.Contains(got, "state") {
		t.Errorf("callback notes missing expected content: %v", ExplainEntry(entry))
	}

	errEntry := entry
	errEntry.URL = "http://localhost:3000/callback?error=access_denied"
	errEntry.StatusCode = 400
	if got := joinNotes(ExplainEntry(errEntry)); !strings.Contains(got, "error") {
		t.Errorf("expected error callback note, got %v", ExplainEntry(errEntry))
	}
}

func TestExplainEntryAPIStatuses(t *testing.T) {
	base := TrafficEntry{
		Channel: ChannelBackchannel,
		Flow:    "Client → Protected Resource",
		Method:  "GET",
		Path:    "/api/private-scoped",
	}
	for _, tc := range []struct {
		status int
		want   string
	}{
		{200, "verified the jwt signature"},
		{401, "401"},
		{403, "scope"},
	} {
		e := base
		e.StatusCode = tc.status
		if got := joinNotes(ExplainEntry(e)); !strings.Contains(got, tc.want) {
			t.Errorf("status %d notes missing %q: %v", tc.status, tc.want, ExplainEntry(e))
		}
	}
	if got := joinNotes(ExplainEntry(base)); !strings.Contains(got, "authorization: bearer") {
		t.Errorf("API notes should mention Bearer header: %v", ExplainEntry(base))
	}
}

func TestExplainEntryFallbackAndWithExplanations(t *testing.T) {
	entries := WithExplanations([]TrafficEntry{
		{Channel: ChannelBackchannel, Flow: "Client → OIDC Provider", Method: "POST", Path: "/custom", StatusCode: 500},
	})
	if len(entries) != 1 || len(entries[0].WhatToNotice) == 0 {
		t.Fatalf("expected WithExplanations to populate notes: %#v", entries)
	}
	got := joinNotes(entries[0].WhatToNotice)
	if !strings.Contains(got, "http 500") {
		t.Errorf("fallback notes should mention status: %v", entries[0].WhatToNotice)
	}

	empty := ExplainEntry(TrafficEntry{})
	if len(empty) == 0 {
		t.Fatal("expected fallback note even for an empty entry")
	}
}
