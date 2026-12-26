package main

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/gorilla/sessions"
)

// LoginFlowOptions configures interactive OAuth 2.0 / OIDC learning scenarios
// for a login attempt.
type LoginFlowOptions struct {
	PKCE          bool `json:"pkce"`
	OfflineAccess bool `json:"offline_access"`
	OmitAudience  bool `json:"omit_audience"`
	DropAPIScope  bool `json:"drop_scope"`
	BreakNonce    bool `json:"break_nonce"`
	BreakState    bool `json:"break_state"`
}

// RefreshEvent records a single refresh_token grant exchange for observing
// token renewal and refresh token rotation.
type RefreshEvent struct {
	Timestamp            time.Time `json:"timestamp"`
	Rotated              bool      `json:"rotated"`
	PreviousRefreshToken string    `json:"previous_refresh_token,omitempty"`
	NewRefreshToken      string    `json:"new_refresh_token,omitempty"`
	Scope                string    `json:"scope,omitempty"`
	ExpiresIn            int64     `json:"expires_in,omitempty"`
}

// SessionData stores the authenticated user's full OAuth token bundle and login
// flow metadata server-side so large JWTs never overflow the 4 KiB browser cookie limit.
type SessionData struct {
	AccessToken    string           `json:"access_token,omitempty"`
	IDToken        string           `json:"id_token,omitempty"`
	RefreshToken   string           `json:"refresh_token,omitempty"`
	TokenType      string           `json:"token_type,omitempty"`
	Scope          string           `json:"scope,omitempty"`
	ExpiresIn      int64            `json:"expires_in,omitempty"`
	ObtainedAt     time.Time        `json:"obtained_at,omitempty"`
	ExpiresAt      time.Time        `json:"expires_at,omitempty"`
	RefreshCount   int              `json:"refresh_count"`
	RefreshHistory []RefreshEvent   `json:"refresh_history,omitempty"`
	LastAuthCode   string           `json:"last_auth_code,omitempty"`
	FlowOptions    LoginFlowOptions `json:"flow_options"`
	CodeVerifier   string           `json:"code_verifier,omitempty"`
	CodeChallenge  string           `json:"code_challenge,omitempty"`
	StateExpected  string           `json:"state_expected,omitempty"`
	StateSent      string           `json:"state_sent,omitempty"`
	NonceSent      string           `json:"nonce_sent,omitempty"`
	Audience       string           `json:"audience,omitempty"`
	RequestedScope string           `json:"requested_scope,omitempty"`
}

// applyTokenRefresh updates the session with the tokens returned by a
// refresh_token grant. rotated reports whether the provider issued a different
// refresh token, and every refresh is appended to RefreshHistory for the
// Session & Tokens panel.
func (sd *SessionData) applyTokenRefresh(tokenSet *TokenResponse, oldRefreshToken string, rotated bool, now time.Time) {
	if tokenSet.AccessToken != "" {
		sd.AccessToken = tokenSet.AccessToken
	}
	if tokenSet.IDToken != "" {
		sd.IDToken = tokenSet.IDToken
	}
	if tokenSet.RefreshToken != "" {
		sd.RefreshToken = tokenSet.RefreshToken
	}
	if tokenSet.Scope != "" {
		sd.Scope = tokenSet.Scope
	}
	if tokenSet.TokenType != "" {
		sd.TokenType = tokenSet.TokenType
	}
	if tokenSet.ExpiresIn > 0 {
		sd.ExpiresIn = tokenSet.ExpiresIn
		sd.ExpiresAt = tokenSet.ExpiresAt(now)
	}
	sd.ObtainedAt = now
	sd.RefreshCount++
	sd.RefreshHistory = append(sd.RefreshHistory, RefreshEvent{
		Timestamp:            now,
		Rotated:              rotated,
		PreviousRefreshToken: oldRefreshToken,
		NewRefreshToken:      sd.RefreshToken,
		Scope:                sd.Scope,
		ExpiresIn:            sd.ExpiresIn,
	})
}

// PendingFlow holds transient state between GET /login and GET /callback.
type PendingFlow struct {
	ID             string
	StateExpected  string
	StateSent      string
	NonceExpected  string
	NonceSent      string
	CodeVerifier   string
	CodeChallenge  string
	Options        LoginFlowOptions
	Audience       string
	RequestedScope string
	CreatedAt      time.Time
}

// SessionVault keeps in-memory session token sets and pending OAuth flows.
type SessionVault struct {
	mu       sync.RWMutex
	sessions map[string]*SessionData
	pending  map[string]*PendingFlow
}

// NewSessionVault constructs an empty SessionVault.
func NewSessionVault() *SessionVault {
	return &SessionVault{
		sessions: make(map[string]*SessionData),
		pending:  make(map[string]*PendingFlow),
	}
}

// sessionVault is the process-wide in-memory token/session store. It is a
// global because this workbench runs as a single-process demo (restarting the
// server clears it).
var sessionVault = NewSessionVault()

// PutPending stores a pending login flow and returns its opaque ID.
func (v *SessionVault) PutPending(flow *PendingFlow) (string, error) {
	id, err := randomURLToken(24)
	if err != nil {
		return "", err
	}

	cp := *flow
	cp.ID = id
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	cutoff := time.Now().UTC().Add(-30 * time.Minute)
	for k, existing := range v.pending {
		if existing.CreatedAt.Before(cutoff) {
			delete(v.pending, k)
		}
	}
	v.pending[id] = &cp
	return id, nil
}

// TakePending removes and returns a pending login flow by ID.
func (v *SessionVault) TakePending(id string) (*PendingFlow, bool) {
	if id == "" {
		return nil, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	flow, ok := v.pending[id]
	if !ok {
		return nil, false
	}
	delete(v.pending, id)
	cp := *flow
	return &cp, true
}

// PutSession stores session token data and returns its generated session ID.
func (v *SessionVault) PutSession(data *SessionData) (string, error) {
	id, err := randomURLToken(24)
	if err != nil {
		return "", err
	}
	v.mu.Lock()
	v.sessions[id] = cloneSessionData(data)
	v.mu.Unlock()
	return id, nil
}

// GetSession returns a copy of the stored session data for id.
func (v *SessionVault) GetSession(id string) (*SessionData, bool) {
	if id == "" {
		return nil, false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()

	data, ok := v.sessions[id]
	if !ok {
		return nil, false
	}
	return cloneSessionData(data), true
}

// UpdateSession applies fn to the stored session data under lock and returns the updated copy.
func (v *SessionVault) UpdateSession(id string, fn func(*SessionData)) (*SessionData, bool) {
	if id == "" {
		return nil, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	data, ok := v.sessions[id]
	if !ok {
		return nil, false
	}
	fn(data)
	return cloneSessionData(data), true
}

// DeleteSession removes session data for id.
func (v *SessionVault) DeleteSession(id string) {
	if id == "" {
		return
	}
	v.mu.Lock()
	delete(v.sessions, id)
	v.mu.Unlock()
}

func cloneSessionData(d *SessionData) *SessionData {
	if d == nil {
		return nil
	}
	cp := *d
	if len(d.RefreshHistory) > 0 {
		cp.RefreshHistory = make([]RefreshEvent, len(d.RefreshHistory))
		copy(cp.RefreshHistory, d.RefreshHistory)
	}
	return &cp
}

func randomURLToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// resolveSessionData looks up the rich SessionData from the server-side vault
// using session.Values["sid"], falling back to legacy cookie values (used by tests).
func resolveSessionData(session *sessions.Session, vault *SessionVault) *SessionData {
	if session == nil {
		return nil
	}
	if sid, _ := session.Values["sid"].(string); sid != "" && vault != nil {
		if data, ok := vault.GetSession(sid); ok {
			return data
		}
	}
	if token, _ := session.Values["access_token"].(string); token != "" {
		return &SessionData{
			AccessToken: token,
		}
	}
	return nil
}
