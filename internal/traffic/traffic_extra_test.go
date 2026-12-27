package traffic

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTrafficRecorderUpsertAndEviction(t *testing.T) {
	recorder := NewTrafficRecorder(2)

	headers := map[string][]string{"X-Test": {"original"}}
	recorder.Upsert(TrafficEntry{ID: 1, Source: "client", Path: "/first", RequestHeaders: headers})
	headers["X-Test"][0] = "mutated-after-upsert" // Upsert must store a deep copy
	if got := recorder.List()[0].RequestHeaders["X-Test"][0]; got != "original" {
		t.Errorf("expected deep-copied headers, got %q", got)
	}

	recorder.Upsert(TrafficEntry{ID: 1, Source: "client", Path: "/first-completed", Completed: true})
	entries := recorder.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry after same-source upsert, got %d", len(entries))
	}
	if entries[0].Path != "/first-completed" || !entries[0].Completed {
		t.Errorf("same ID+source should replace in place: %+v", entries[0])
	}

	// Same ID from a different source is a separate entry.
	recorder.Upsert(TrafficEntry{ID: 1, Source: "resource", Path: "/other-source"})
	recorder.Upsert(TrafficEntry{ID: 2, Source: "client", Path: "/second"})

	entries = recorder.List()
	if len(entries) != 2 {
		t.Fatalf("expected eviction to keep 2 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Path != "/other-source" || entries[0].Source != "resource" {
		t.Errorf("expected /other-source first, got %+v", entries[0])
	}
	if entries[1].Path != "/second" {
		t.Errorf("expected /second second, got %+v", entries[1])
	}
}

func TestSubscribeUnsubscribeAndNotify(t *testing.T) {
	recorder := NewTrafficRecorder(5)
	updates, unsubscribe := recorder.Subscribe()

	recorder.Upsert(TrafficEntry{ID: 1, Completed: true})
	select {
	case <-updates:
	default:
		t.Fatal("expected a notification after Upsert")
	}

	recorder.Clear()
	select {
	case <-updates:
	default:
		t.Fatal("expected a notification after Clear")
	}

	unsubscribe()
	if _, ok := <-updates; ok {
		t.Error("expected subscription channel to close on unsubscribe")
	}
	unsubscribe() // must be idempotent
}

func TestResponseCaptureWriter(t *testing.T) {
	t.Run("write defaults status to 200 and truncates capture", func(t *testing.T) {
		rr := httptest.NewRecorder()
		cw := &responseCaptureWriter{ResponseWriter: rr, maxBytes: 5}
		n, err := cw.Write([]byte("hello world"))
		if err != nil || n != len("hello world") {
			t.Fatalf("Write returned n=%d err=%v", n, err)
		}
		if cw.statusCode != http.StatusOK || rr.Code != http.StatusOK {
			t.Errorf("expected default 200, got capture=%d underlying=%d", cw.statusCode, rr.Code)
		}
		if cw.body.String() != "hello" || !cw.truncated {
			t.Errorf("expected truncated 5-byte capture, got %q truncated=%v", cw.body.String(), cw.truncated)
		}
		if rr.Body.String() != "hello world" {
			t.Errorf("underlying writer must receive full body, got %q", rr.Body.String())
		}
		if cw.Unwrap() != rr {
			t.Error("Unwrap must return the wrapped ResponseWriter")
		}
		cw.Flush() // must not panic with a Flusher underneath
	})

	t.Run("explicit status header and overflow on later writes", func(t *testing.T) {
		rr := httptest.NewRecorder()
		cw := &responseCaptureWriter{ResponseWriter: rr, maxBytes: 5}
		cw.WriteHeader(http.StatusCreated)
		cw.WriteHeader(http.StatusAccepted) // first status wins for the capture
		_, _ = cw.Write([]byte("hello"))
		_, _ = cw.Write([]byte("!"))

		if cw.statusCode != http.StatusCreated {
			t.Errorf("expected first status 201, got %d", cw.statusCode)
		}
		if cw.body.String() != "hello" || !cw.truncated {
			t.Errorf("expected full 5-byte capture flagged truncated, got %q truncated=%v", cw.body.String(), cw.truncated)
		}
		if rr.Body.String() != "hello!" {
			t.Errorf("underlying body wrong: %q", rr.Body.String())
		}
	})
}

func TestDescribeLabels(t *testing.T) {
	frontTests := map[string]string{
		"/login":    "Authorization Redirect",
		"/callback": "Authorization Callback",
		"/user":     "User Page (Post-Login)",
		"/lab":      "API & Attack Lab",
		"/logout":   "Logout Redirect",
		"/other":    "Browser Request",
	}
	for path, want := range frontTests {
		if got := describeExchange(ChannelFrontchannel, path); got != want {
			t.Errorf("frontchannel %q = %q, want %q", path, got, want)
		}
	}

	backTests := map[string]string{
		"/realms/demo/.well-known/openid-configuration": "OIDC Discovery",
		"/oauth/token":           "Token Exchange",
		"/.well-known/jwks.json": "JWKS Public Keys",
		"/jwks":                  "JWKS Public Keys",
		"/certs":                 "JWKS Public Keys",
		"/keys":                  "JWKS Public Keys",
		"/protocol/userinfo":     "UserInfo Lookup",
		"/api/private":           "Protected Resource Call",
		"/something/else":        "Backchannel HTTP Call",
	}
	for path, want := range backTests {
		if got := describeExchange(ChannelBackchannel, path); got != want {
			t.Errorf("backchannel %q = %q, want %q", path, got, want)
		}
	}

	bodyTests := []struct {
		path, body, want string
	}{
		{"/oauth/token", "grant_type=refresh_token&refresh_token=x", "Token Refresh"},
		{"/oauth/token", "grant_type=authorization_code&code_verifier=abc", "Token Exchange (PKCE)"},
		{"/oauth/token", "grant_type=authorization_code", "Token Exchange"},
		{"/custom/endpoint", "grant_type=authorization_code", "Token Exchange"},
		{"/userinfo", "", "UserInfo Lookup"},
	}
	for _, tc := range bodyTests {
		if got := describeBackchannelExchange(tc.path, tc.body); got != tc.want {
			t.Errorf("describeBackchannelExchange(%q, %q) = %q, want %q", tc.path, tc.body, got, tc.want)
		}
	}
}

func TestFormatStatusText(t *testing.T) {
	tests := []struct {
		code int
		raw  string
		want string
	}{
		{200, "", "200 OK"},
		{307, "307", "307 Temporary Redirect"},
		{201, " 201 Created ", "201 Created"},
		{599, "599 custom", "599 custom"},
		{599, "Weird", "Weird"},
		{599, "", "599"},
		{0, "", "0"},
	}
	for _, tc := range tests {
		if got := formatStatusText(tc.code, tc.raw); got != tc.want {
			t.Errorf("formatStatusText(%d, %q) = %q, want %q", tc.code, tc.raw, got, tc.want)
		}
	}
}

func TestReadAndRestoreBody(t *testing.T) {
	t.Run("nil body", func(t *testing.T) {
		body, trunc, restored, err := readAndRestoreBody(nil, 10)
		if body != "" || trunc || restored != nil || err != nil {
			t.Fatalf("unexpected nil-body result: %q %v %v %v", body, trunc, restored, err)
		}
	})

	t.Run("short body is fully captured and replayable", func(t *testing.T) {
		body, trunc, restored, err := readAndRestoreBody(io.NopCloser(strings.NewReader("hello")), 10)
		if err != nil || body != "hello" || trunc {
			t.Fatalf("unexpected short-body result: %q trunc=%v err=%v", body, trunc, err)
		}
		replayed, _ := io.ReadAll(restored)
		if string(replayed) != "hello" {
			t.Errorf("expected replay of full body, got %q", replayed)
		}
		_ = restored.Close()
	})

	t.Run("long body is truncated in capture but fully replayable", func(t *testing.T) {
		content := "0123456789abcdef"
		body, trunc, restored, err := readAndRestoreBody(io.NopCloser(strings.NewReader(content)), 5)
		if err != nil || body != "01234" || !trunc {
			t.Fatalf("unexpected long-body result: %q trunc=%v err=%v", body, trunc, err)
		}
		replayed, err := io.ReadAll(restored)
		if err != nil || string(replayed) != content {
			t.Errorf("expected full replay %q, got %q (err=%v)", content, replayed, err)
		}
		_ = restored.Close()
	})
}

func TestWrapHelpersDefaults(t *testing.T) {
	recorder := NewTrafficRecorder(-1)
	if recorder.maxEntries != DefaultMaxTrafficEntries {
		t.Errorf("expected default max entries, got %d", recorder.maxEntries)
	}

	rt := recorder.WrapBackchannel(nil, "").(*recordingRoundTripper)
	if rt.base == nil || rt.flow != "Client → Upstream" {
		t.Errorf("unexpected round tripper defaults: base=%v flow=%q", rt.base, rt.flow)
	}

	client := recorder.BackchannelClient("Client → API", 2*time.Second)
	if client.Timeout != 2*time.Second || client.Transport == nil {
		t.Errorf("unexpected backchannel client: timeout=%v transport=%v", client.Timeout, client.Transport)
	}

	forwarder := NewForwarderWithSource(NewTrafficRecorder(5), "http://observer.example.com/", nil, "client")
	if forwarder.endpoint != "http://observer.example.com"+IngestPath {
		t.Errorf("unexpected forwarder endpoint %q", forwarder.endpoint)
	}
	if forwarder.client == nil || forwarder.client.Timeout != 3*time.Second {
		t.Errorf("expected default forwarder client with 3s timeout, got %+v", forwarder.client)
	}
	if forwarder.source != "client" {
		t.Errorf("unexpected forwarder source %q", forwarder.source)
	}
}

func TestTrafficStreamHandlerRejectsNonGET(t *testing.T) {
	recorder := NewTrafficRecorder(5)
	w := httptest.NewRecorder()
	TrafficStreamHandler(recorder).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/traffic/stream", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload["error"] != "method_not_allowed" {
		t.Errorf("unexpected error payload: %v", payload)
	}
}
