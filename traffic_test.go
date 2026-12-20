package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestBackchannelRecordingAndBodyRestoration(t *testing.T) {
	recorder := NewTrafficRecorder(10)

	var upstreamBody string
	var upstreamAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamBody = string(b)
		upstreamAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Test-Upstream", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"raw-access-jwt","id_token":"raw-id-jwt"}`))
	}))
	defer upstream.Close()

	client := &http.Client{
		Transport: recorder.WrapBackchannel(upstream.Client().Transport, "Client → OIDC Provider"),
	}

	reqBody := "grant_type=authorization_code&client_id=abc&client_secret=super-secret&code=xyz"
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/oauth/token", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer raw-auth-header")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	gotRespBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	if upstreamBody != reqBody {
		t.Fatalf("upstream received corrupted request body: got %q, want %q", upstreamBody, reqBody)
	}
	if upstreamAuth != "Bearer raw-auth-header" {
		t.Fatalf("upstream auth header mismatch: got %q", upstreamAuth)
	}
	if string(gotRespBody) != `{"access_token":"raw-access-jwt","id_token":"raw-id-jwt"}` {
		t.Fatalf("caller received corrupted response body: got %q", string(gotRespBody))
	}

	entries := recorder.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	e := entries[0]
	if e.Channel != ChannelBackchannel {
		t.Errorf("expected channel %q, got %q", ChannelBackchannel, e.Channel)
	}
	if e.Flow != "Client → OIDC Provider" {
		t.Errorf("expected flow Client → OIDC Provider, got %q", e.Flow)
	}
	if e.Summary != "Token Exchange" {
		t.Errorf("expected summary Token Exchange, got %q", e.Summary)
	}
	if !e.Completed || e.StatusCode != http.StatusOK || e.StatusText != "200 OK" {
		t.Errorf("unexpected status fields: completed=%v code=%d text=%q", e.Completed, e.StatusCode, e.StatusText)
	}
	if e.RequestBody != reqBody {
		t.Errorf("expected raw request body with client_secret, got %q", e.RequestBody)
	}
	if e.ResponseBody != `{"access_token":"raw-access-jwt","id_token":"raw-id-jwt"}` {
		t.Errorf("expected raw response body with tokens, got %q", e.ResponseBody)
	}
	if got := http.Header(e.RequestHeaders).Get("Authorization"); got != "Bearer raw-auth-header" {
		t.Errorf("expected raw Authorization header, got %q", got)
	}
	if got := http.Header(e.ResponseHeaders).Get("X-Test-Upstream"); got != "yes" {
		t.Errorf("expected response header X-Test-Upstream=yes, got %q", got)
	}
}

func TestBackchannelTruncationPreservesFullStream(t *testing.T) {
	recorder := NewTrafficRecorder(10)
	recorder.maxCaptureBytes = 10

	largeReq := strings.Repeat("a", 50)
	largeResp := strings.Repeat("z", 50)

	var upstreamReceived string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamReceived = string(b)
		_, _ = w.Write([]byte(largeResp))
	}))
	defer upstream.Close()

	client := &http.Client{
		Transport: recorder.WrapBackchannel(upstream.Client().Transport, "Client → Resource API"),
	}

	resp, err := client.Post(upstream.URL+"/api/private", "text/plain", strings.NewReader(largeReq))
	if err != nil {
		t.Fatalf("client.Post: %v", err)
	}
	defer resp.Body.Close()

	gotResp, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	if upstreamReceived != largeReq {
		t.Errorf("upstream body truncated: len=%d want %d", len(upstreamReceived), len(largeReq))
	}
	if string(gotResp) != largeResp {
		t.Errorf("caller response body truncated: len=%d want %d", len(gotResp), len(largeResp))
	}

	entries := recorder.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if !entries[0].RequestTrunc || len(entries[0].RequestBody) != 10 {
		t.Errorf("expected truncated 10-byte request capture, got trunc=%v len=%d", entries[0].RequestTrunc, len(entries[0].RequestBody))
	}
	if !entries[0].ResponseTrunc || len(entries[0].ResponseBody) != 10 {
		t.Errorf("expected truncated 10-byte response capture, got trunc=%v len=%d", entries[0].ResponseTrunc, len(entries[0].ResponseBody))
	}
}

func TestBackchannelRecordsTransportErrors(t *testing.T) {
	recorder := NewTrafficRecorder(10)
	client := &http.Client{
		Transport: recorder.WrapBackchannel(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		}), "Client → Resource API"),
	}

	_, err := client.Get("http://localhost:9999/api/private")
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	entries := recorder.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	e := entries[0]
	if e.Channel != ChannelBackchannel || !e.Completed || e.StatusCode != 0 {
		t.Errorf("unexpected entry state: %+v", e)
	}
	if !strings.Contains(e.Error, "connection refused") {
		t.Errorf("expected connection refused error, got %q", e.Error)
	}
}

func TestFrontchannelAndBackchannelOrdering(t *testing.T) {
	recorder := NewTrafficRecorder(10)

	auth0Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"tok123"}`))
		case "/userinfo":
			_, _ = w.Write([]byte(`{"email":"demo@example.com"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer auth0Mock.Close()

	backClient := &http.Client{
		Transport: recorder.WrapBackchannel(auth0Mock.Client().Transport, "Client → OIDC Provider"),
	}

	callback := recorder.WrapFrontchannel(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp1, err := backClient.Post(auth0Mock.URL+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader("code=abc"))
		if err != nil {
			t.Errorf("token call failed: %v", err)
			return
		}
		_, _ = io.ReadAll(resp1.Body)
		resp1.Body.Close()

		resp2, err := backClient.Get(auth0Mock.URL + "/userinfo")
		if err != nil {
			t.Errorf("userinfo call failed: %v", err)
			return
		}
		_, _ = io.ReadAll(resp2.Body)
		resp2.Body.Close()

		http.SetCookie(w, &http.Cookie{Name: "hamza-session", Value: "cookie-val", Path: "/"})
		http.Redirect(w, r, "/user", http.StatusTemporaryRedirect)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://localhost:3000/callback?code=abc&state=xyz", nil)
	req.Header.Set("Cookie", "hamza-session=state-cookie")
	rec := httptest.NewRecorder()
	callback.ServeHTTP(rec, req)

	entries := recorder.List()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}

	// Initiation order: frontchannel /callback (#1) precedes the backchannel calls (#2, #3) it triggered.
	if entries[0].Channel != ChannelFrontchannel || entries[0].Summary != "Authorization Callback" {
		t.Errorf("entry 0 expected frontchannel Authorization Callback, got %+v", entries[0])
	}
	if entries[0].StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("entry 0 expected 307, got %d", entries[0].StatusCode)
	}
	if loc := http.Header(entries[0].ResponseHeaders).Get("Location"); loc != "/user" {
		t.Errorf("entry 0 expected Location /user, got %q", loc)
	}
	if sc := http.Header(entries[0].ResponseHeaders).Get("Set-Cookie"); !strings.Contains(sc, "hamza-session=cookie-val") {
		t.Errorf("entry 0 expected Set-Cookie header, got %q", sc)
	}
	if !strings.Contains(entries[0].URL, "code=abc&state=xyz") {
		t.Errorf("entry 0 expected query params in URL, got %q", entries[0].URL)
	}

	if entries[1].Channel != ChannelBackchannel || entries[1].Summary != "Token Exchange" {
		t.Errorf("entry 1 expected backchannel Token Exchange, got %+v", entries[1])
	}
	if entries[2].Channel != ChannelBackchannel || entries[2].Summary != "UserInfo Lookup" {
		t.Errorf("entry 2 expected backchannel UserInfo Lookup, got %+v", entries[2])
	}
}

func TestTrafficRecorderRingBufferEviction(t *testing.T) {
	recorder := NewTrafficRecorder(2)
	client := &http.Client{
		Transport: recorder.WrapBackchannel(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}), "Client → Resource API"),
	}

	for _, path := range []string{"/api/1", "/api/2", "/api/3"} {
		resp, err := client.Get("http://localhost:8080" + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
	}

	entries := recorder.List()
	if len(entries) != 2 {
		t.Fatalf("expected 2 retained entries, got %d", len(entries))
	}
	if entries[0].Path != "/api/2" || entries[1].Path != "/api/3" {
		t.Errorf("expected /api/2 and /api/3, got %q and %q", entries[0].Path, entries[1].Path)
	}
}

func TestTrafficHandlersAndSSEStream(t *testing.T) {
	recorder := NewTrafficRecorder(10)
	handler := TrafficHandler(recorder)

	// Record one exchange
	front := recorder.WrapFrontchannel(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.auth0.com/authorize?state=s1", http.StatusTemporaryRedirect)
	}))
	front.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://localhost:3000/login", nil))

	// GET /traffic returns recorded entry
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /traffic expected 200, got %d", getRec.Code)
	}
	var payload struct {
		Entries []TrafficEntry `json:"entries"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal GET /traffic: %v", err)
	}
	if len(payload.Entries) != 1 || payload.Entries[0].Channel != ChannelFrontchannel {
		t.Fatalf("unexpected GET /traffic entries: %+v", payload.Entries)
	}

	// POST /traffic returns 405
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/traffic", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /traffic expected 405, got %d", postRec.Code)
	}

	// SSE stream delivers initial snapshot and subsequent live update
	sseServer := httptest.NewServer(TrafficStreamHandler(recorder))
	defer sseServer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sseServer.URL, nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	sseResp, err := sseServer.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer sseResp.Body.Close()

	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	readSnapshot := func() []TrafficEntry {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read SSE line: %v", err)
			}
			if strings.HasPrefix(line, "data: ") {
				var snap struct {
					Entries []TrafficEntry `json:"entries"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &snap); err != nil {
					t.Fatalf("unmarshal SSE snapshot: %v", err)
				}
				return snap.Entries
			}
		}
	}

	initial := readSnapshot()
	if len(initial) != 1 {
		t.Fatalf("expected 1 entry in initial SSE snapshot, got %d", len(initial))
	}

	// DELETE /traffic clears log and triggers SSE snapshot with 0 entries
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/traffic", nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /traffic expected 200, got %d", delRec.Code)
	}

	afterClear := readSnapshot()
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 entries in SSE snapshot after clear, got %d", len(afterClear))
	}
}

func TestTemplatesRenderWithTrafficInspector(t *testing.T) {
	tmpl, err := template.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	var homeBuf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&homeBuf, "home.html", nil); err != nil {
		t.Fatalf("render home.html: %v", err)
	}
	homeHTML := homeBuf.String()
	for _, want := range []string{`id="traffic-inspector"`, "Backchannel", "Frontchannel", `/traffic/stream`} {
		if !strings.Contains(homeHTML, want) {
			t.Errorf("home.html missing %q", want)
		}
	}

	var userBuf bytes.Buffer
	userData := map[string]any{
		"picture":        "https://example.com/avatar.png",
		"name":           "Demo User",
		"nickname":       "demo",
		"email":          "demo@example.com",
		"api_base_url":   "http://localhost:8080",
		"required_scope": "read:messages",
	}
	if err := tmpl.ExecuteTemplate(&userBuf, "user.html", userData); err != nil {
		t.Fatalf("render user.html: %v", err)
	}
	userHTML := userBuf.String()
	for _, want := range []string{`id="traffic-inspector"`, "Backchannel", "Frontchannel", "refreshTrafficInspector"} {
		if !strings.Contains(userHTML, want) {
			t.Errorf("user.html missing %q", want)
		}
	}
}
