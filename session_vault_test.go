package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
)

func TestSessionVaultPendingFlows(t *testing.T) {
	vault := NewSessionVault()

	t.Run("put assigns id and timestamp, take is one-time", func(t *testing.T) {
		flow := &PendingFlow{StateExpected: "state-1", StateSent: "state-1", NonceExpected: "nonce-1"}
		id, err := vault.PutPending(flow)
		if err != nil {
			t.Fatalf("PutPending: %v", err)
		}
		if id == "" {
			t.Fatal("expected a generated flow ID")
		}
		if flow.ID != "" {
			t.Errorf("PutPending must not mutate the caller's flow, got ID %q", flow.ID)
		}

		taken, ok := vault.TakePending(id)
		if !ok {
			t.Fatal("expected pending flow to exist")
		}
		if taken.ID != id || taken.StateExpected != "state-1" || taken.NonceExpected != "nonce-1" {
			t.Errorf("unexpected taken flow: %+v", taken)
		}
		if taken.CreatedAt.IsZero() {
			t.Error("expected CreatedAt to be populated")
		}
		if _, ok := vault.TakePending(id); ok {
			t.Error("expected TakePending to consume the flow")
		}
		if _, ok := vault.TakePending(""); ok {
			t.Error("expected empty ID to miss")
		}
	})

	t.Run("stored flow is a copy of the caller's struct", func(t *testing.T) {
		flow := &PendingFlow{StateExpected: "before"}
		id, err := vault.PutPending(flow)
		if err != nil {
			t.Fatalf("PutPending: %v", err)
		}
		flow.StateExpected = "mutated-after-put"
		taken, ok := vault.TakePending(id)
		if !ok {
			t.Fatal("expected pending flow")
		}
		if taken.StateExpected != "before" {
			t.Errorf("expected stored copy, got %q", taken.StateExpected)
		}
	})

	t.Run("stale flows are pruned when a new flow is added", func(t *testing.T) {
		stale := NewSessionVault()
		stale.mu.Lock()
		stale.pending["old"] = &PendingFlow{ID: "old", CreatedAt: time.Now().UTC().Add(-31 * time.Minute)}
		stale.mu.Unlock()

		if _, err := stale.PutPending(&PendingFlow{StateExpected: "fresh"}); err != nil {
			t.Fatalf("PutPending: %v", err)
		}
		if _, ok := stale.TakePending("old"); ok {
			t.Error("expected stale pending flow to be pruned")
		}
	})
}

func TestSessionVaultSessionData(t *testing.T) {
	vault := NewSessionVault()
	original := &SessionData{
		AccessToken:    "at-1",
		RefreshToken:   "rt-1",
		RefreshHistory: []RefreshEvent{{Timestamp: time.Unix(1, 0), Rotated: false}},
	}

	id, err := vault.PutSession(original)
	if err != nil {
		t.Fatalf("PutSession: %v", err)
	}
	if id == "" {
		t.Fatal("expected a generated session ID")
	}

	// Mutating the caller's struct must not change the stored copy.
	original.AccessToken = "mutated-after-put"
	original.RefreshHistory[0].Rotated = true

	got, ok := vault.GetSession(id)
	if !ok {
		t.Fatal("expected stored session")
	}
	if got.AccessToken != "at-1" || got.RefreshHistory[0].Rotated {
		t.Errorf("vault did not isolate stored data: %+v", got)
	}

	// Mutating the returned copy must not change the stored copy either.
	got.AccessToken = "mutated-returned-copy"
	got.RefreshHistory[0].Rotated = true
	again, _ := vault.GetSession(id)
	if again.AccessToken != "at-1" || again.RefreshHistory[0].Rotated {
		t.Errorf("vault returned shared state: %+v", again)
	}

	updated, ok := vault.UpdateSession(id, func(cur *SessionData) {
		cur.AccessToken = "at-2"
		cur.RefreshCount = 3
	})
	if !ok {
		t.Fatal("expected UpdateSession to find the session")
	}
	if updated.AccessToken != "at-2" || updated.RefreshCount != 3 {
		t.Errorf("unexpected updated session: %+v", updated)
	}
	if final, _ := vault.GetSession(id); final.AccessToken != "at-2" || final.RefreshCount != 3 {
		t.Errorf("update was not persisted: %+v", final)
	}

	if _, ok := vault.UpdateSession("missing", func(*SessionData) {}); ok {
		t.Error("UpdateSession should miss unknown IDs")
	}
	if _, ok := vault.UpdateSession("", func(*SessionData) {}); ok {
		t.Error("UpdateSession should miss empty IDs")
	}
	if _, ok := vault.GetSession("missing"); ok {
		t.Error("GetSession should miss unknown IDs")
	}
	if _, ok := vault.GetSession(""); ok {
		t.Error("GetSession should miss empty IDs")
	}

	vault.DeleteSession(id)
	if _, ok := vault.GetSession(id); ok {
		t.Error("expected DeleteSession to remove the session")
	}
	vault.DeleteSession("missing")
	vault.DeleteSession("")
	vault.DeleteSession(id) // deleting twice is a no-op
}

func TestResolveSessionData(t *testing.T) {
	vault := NewSessionVault()
	sid, err := vault.PutSession(&SessionData{AccessToken: "vault-token"})
	if err != nil {
		t.Fatalf("PutSession: %v", err)
	}

	t.Run("prefers the vault entry", func(t *testing.T) {
		session := &sessions.Session{Values: map[interface{}]interface{}{
			"sid":          sid,
			"access_token": "legacy-cookie-token",
		}}
		got := resolveSessionData(session, vault)
		if got == nil || got.AccessToken != "vault-token" {
			t.Fatalf("expected vault token, got %+v", got)
		}
	})

	t.Run("falls back to legacy cookie token", func(t *testing.T) {
		session := &sessions.Session{Values: map[interface{}]interface{}{"access_token": "legacy-cookie-token"}}
		got := resolveSessionData(session, vault)
		if got == nil || got.AccessToken != "legacy-cookie-token" {
			t.Fatalf("expected legacy cookie token, got %+v", got)
		}
	})

	t.Run("unknown sid falls back to cookie token", func(t *testing.T) {
		session := &sessions.Session{Values: map[interface{}]interface{}{
			"sid":          "unknown",
			"access_token": "legacy-cookie-token",
		}}
		got := resolveSessionData(session, vault)
		if got == nil || got.AccessToken != "legacy-cookie-token" {
			t.Fatalf("expected fallback token, got %+v", got)
		}
	})

	t.Run("nil or empty session", func(t *testing.T) {
		if got := resolveSessionData(nil, vault); got != nil {
			t.Errorf("expected nil for nil session, got %+v", got)
		}
		empty := &sessions.Session{Values: map[interface{}]interface{}{}}
		if got := resolveSessionData(empty, vault); got != nil {
			t.Errorf("expected nil for empty session, got %+v", got)
		}
		nilVault := &sessions.Session{Values: map[interface{}]interface{}{"sid": sid}}
		if got := resolveSessionData(nilVault, nil); got != nil {
			t.Errorf("expected nil without a vault and no cookie token, got %+v", got)
		}
	})
}

func TestApplyTokenRefresh(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	t.Run("full refresh rotates tokens and records history", func(t *testing.T) {
		sd := &SessionData{
			AccessToken:  "old-at",
			RefreshToken: "old-rt",
			Scope:        "openid",
			ExpiresIn:    3600,
		}
		tokenSet := &TokenResponse{
			AccessToken:  "new-at",
			IDToken:      "new-id",
			RefreshToken: "new-rt",
			TokenType:    "Bearer",
			Scope:        "openid offline_access",
			ExpiresIn:    7200,
		}
		sd.applyTokenRefresh(tokenSet, "old-rt", true, now)

		if sd.AccessToken != "new-at" || sd.IDToken != "new-id" || sd.RefreshToken != "new-rt" {
			t.Errorf("tokens not updated: %+v", sd)
		}
		if sd.Scope != "openid offline_access" || sd.TokenType != "Bearer" || sd.ExpiresIn != 7200 {
			t.Errorf("metadata not updated: %+v", sd)
		}
		if !sd.ExpiresAt.Equal(now.Add(7200*time.Second)) || !sd.ObtainedAt.Equal(now) {
			t.Errorf("timestamps wrong: obtained=%v expires=%v", sd.ObtainedAt, sd.ExpiresAt)
		}
		if sd.RefreshCount != 1 || len(sd.RefreshHistory) != 1 {
			t.Fatalf("expected one refresh event, got count=%d history=%d", sd.RefreshCount, len(sd.RefreshHistory))
		}
		event := sd.RefreshHistory[0]
		if !event.Rotated || event.PreviousRefreshToken != "old-rt" || event.NewRefreshToken != "new-rt" ||
			event.Scope != "openid offline_access" || event.ExpiresIn != 7200 || !event.Timestamp.Equal(now) {
			t.Errorf("unexpected refresh event: %+v", event)
		}
	})

	t.Run("partial refresh preserves existing values", func(t *testing.T) {
		sd := &SessionData{
			AccessToken:  "old-at",
			RefreshToken: "keep-rt",
			Scope:        "openid",
			ExpiresIn:    3600,
		}
		tokenSet := &TokenResponse{AccessToken: "new-at"}
		sd.applyTokenRefresh(tokenSet, "keep-rt", false, now)

		if sd.AccessToken != "new-at" {
			t.Errorf("access token should update: %+v", sd)
		}
		if sd.RefreshToken != "keep-rt" || sd.Scope != "openid" || sd.ExpiresIn != 3600 || !sd.ExpiresAt.IsZero() {
			t.Errorf("unspecified fields should be preserved: %+v", sd)
		}
		if len(sd.RefreshHistory) != 1 || sd.RefreshHistory[0].Rotated || sd.RefreshHistory[0].NewRefreshToken != "keep-rt" {
			t.Errorf("unexpected history for non-rotating refresh: %+v", sd.RefreshHistory)
		}
		if sd.RefreshCount != 1 {
			t.Errorf("expected refresh count 1, got %d", sd.RefreshCount)
		}
	})
}

func TestRandomURLTokenAndState(t *testing.T) {
	token, err := randomURLToken(24)
	if err != nil {
		t.Fatalf("randomURLToken: %v", err)
	}
	if len(token) != base64.RawURLEncoding.EncodedLen(24) {
		t.Errorf("expected %d chars, got %d", base64.RawURLEncoding.EncodedLen(24), len(token))
	}
	if strings.ContainsAny(token, "+/=") {
		t.Errorf("token is not raw URL-safe base64: %q", token)
	}
	other, err := randomURLToken(24)
	if err != nil {
		t.Fatalf("randomURLToken: %v", err)
	}
	if token == other {
		t.Error("expected two random tokens to differ")
	}

	state, err := generateRandomState()
	if err != nil {
		t.Fatalf("generateRandomState: %v", err)
	}
	if state == "" || strings.ContainsAny(state, "+/=") {
		t.Errorf("unexpected state %q", state)
	}
}
