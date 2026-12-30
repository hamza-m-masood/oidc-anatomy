// Package traffic records OAuth/OIDC HTTP exchanges (browser frontchannel hops
// and server-to-server backchannel calls) in memory and can forward them to the
// standalone Traffic Observer.
package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxTrafficEntries bounds how many exchanges a recorder keeps.
	DefaultMaxTrafficEntries = 200
	defaultMaxCaptureBytes   = 256 << 10 // 256 KiB per captured body
)

// ChannelType distinguishes OAuth 2.0 server-to-server backchannel traffic
// from browser-mediated frontchannel hops.
type ChannelType string

const (
	ChannelBackchannel  ChannelType = "backchannel"
	ChannelFrontchannel ChannelType = "frontchannel"
)

// TrafficEntry represents one captured HTTP request/response exchange.
type TrafficEntry struct {
	ID              int64               `json:"id"`
	Channel         ChannelType         `json:"channel"`
	Source          string              `json:"source,omitempty"`
	Flow            string              `json:"flow"`
	Summary         string              `json:"summary"`
	StartedAt       time.Time           `json:"started_at"`
	DurationMs      int64               `json:"duration_ms"`
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Host            string              `json:"host"`
	Path            string              `json:"path"`
	RequestHeaders  map[string][]string `json:"request_headers"`
	RequestBody     string              `json:"request_body,omitempty"`
	RequestTrunc    bool                `json:"request_truncated,omitempty"`
	StatusCode      int                 `json:"status_code"`
	StatusText      string              `json:"status_text,omitempty"`
	ResponseHeaders map[string][]string `json:"response_headers"`
	ResponseBody    string              `json:"response_body,omitempty"`
	ResponseTrunc   bool                `json:"response_truncated,omitempty"`
	Error           string              `json:"error,omitempty"`
	Completed       bool                `json:"completed"`
	// WhatToNotice is a short, plain-language explanation of what this hop
	// teaches. It is computed by the observer when serving entries so it can
	// reflect the final status/body without bloating forwarded payloads.
	WhatToNotice []string `json:"what_to_notice,omitempty"`
}

// TrafficRecorder stores recent backchannel and frontchannel HTTP exchanges in memory
// and notifies live SSE subscribers when entries change.
type TrafficRecorder struct {
	mu              sync.RWMutex
	nextID          int64
	maxEntries      int
	maxCaptureBytes int64
	entries         []TrafficEntry
	subscribers     map[chan struct{}]struct{}
}

// NewTrafficRecorder creates a TrafficRecorder bounded to maxEntries exchanges.
// maxEntries <= 0 falls back to DefaultMaxTrafficEntries.
func NewTrafficRecorder(maxEntries int) *TrafficRecorder {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTrafficEntries
	}
	return &TrafficRecorder{
		maxEntries:      maxEntries,
		maxCaptureBytes: defaultMaxCaptureBytes,
		entries:         make([]TrafficEntry, 0, 32),
		subscribers:     make(map[chan struct{}]struct{}),
	}
}

// BackchannelClient returns an *http.Client whose transport records all outgoing
// server-to-server requests and their incoming responses.
func (tr *TrafficRecorder) BackchannelClient(flow string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: tr.WrapBackchannel(nil, flow),
	}
}

// WrapBackchannel wraps an http.RoundTripper to capture outgoing backchannel HTTP calls.
func (tr *TrafficRecorder) WrapBackchannel(base http.RoundTripper, flow string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if flow == "" {
		flow = "Client → Upstream"
	}
	return &recordingRoundTripper{
		recorder: tr,
		base:     base,
		flow:     flow,
	}
}

// WrapFrontchannel wraps an HTTP handler to capture browser-mediated frontchannel hops
// (such as /login, /callback, and /logout).
func (tr *TrafficRecorder) WrapFrontchannel(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now().UTC()

		reqBody, reqTrunc, restoredBody, _ := readAndRestoreBody(r.Body, tr.maxCaptureBytes)
		r.Body = restoredBody

		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		host := r.Host
		if host == "" {
			host = r.URL.Host
		}
		fullURL := r.URL.RequestURI()
		if host != "" {
			fullURL = scheme + "://" + host + r.URL.RequestURI()
		}

		reqHeaders := cloneHeadersWithHost(r.Header, host)

		flow := "Browser → Client"
		if r.URL.Path == "/callback" {
			// The authorization server never calls the client directly: it
			// redirects the browser to /callback. Show the full relay path so
			// it is clear why this is a frontchannel hop.
			flow = "Authorization Server → Browser → Client"
		}

		id := tr.begin(TrafficEntry{
			Channel:        ChannelFrontchannel,
			Flow:           flow,
			Summary:        describeExchange(ChannelFrontchannel, r.URL.Path),
			StartedAt:      start,
			Method:         r.Method,
			URL:            fullURL,
			Host:           host,
			Path:           r.URL.Path,
			RequestHeaders: reqHeaders,
			RequestBody:    reqBody,
			RequestTrunc:   reqTrunc,
		})

		cw := &responseCaptureWriter{
			ResponseWriter: w,
			maxBytes:       tr.maxCaptureBytes,
		}

		defer func() {
			statusCode := cw.statusCode
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			respHeaders := cloneHeaders(cw.Header())
			durationMs := time.Since(start).Milliseconds()

			tr.complete(id, func(e *TrafficEntry) {
				e.StatusCode = statusCode
				e.StatusText = formatStatusText(statusCode, "")
				e.ResponseHeaders = respHeaders
				e.ResponseBody = cw.body.String()
				e.ResponseTrunc = cw.truncated
				e.DurationMs = durationMs
			})
		}()

		next.ServeHTTP(cw, r)
	})
}

// List returns a deep copy of all recorded entries in chronological order.
func (tr *TrafficRecorder) List() []TrafficEntry {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	out := make([]TrafficEntry, len(tr.entries))
	for i, e := range tr.entries {
		out[i] = deepCopyEntry(e)
	}
	return out
}

// Clear removes all recorded entries and notifies subscribers.
func (tr *TrafficRecorder) Clear() {
	tr.mu.Lock()
	tr.entries = tr.entries[:0]
	tr.notifyLocked()
	tr.mu.Unlock()
}

// Upsert stores entry under its source and ID, replacing an existing entry
// with the same pair and notifying subscribers. Forwarded captures arrive
// twice (once in-flight from Begin, once completed), so the ingest side can
// blindly upsert. The source matters because several processes forward into
// one observer - the client and the protected resource both number their
// entries 1, 2, 3... - so ID alone is not a key.
func (tr *TrafficRecorder) Upsert(entry TrafficEntry) {
	tr.mu.Lock()
	replaced := false
	for i := range tr.entries {
		if tr.entries[i].ID == entry.ID && tr.entries[i].Source == entry.Source {
			tr.entries[i] = deepCopyEntry(entry)
			replaced = true
			break
		}
	}
	if !replaced {
		tr.appendEntryLocked(deepCopyEntry(entry))
	}
	tr.notifyLocked()
	tr.mu.Unlock()
}

// appendEntryLocked adds an entry and evicts the oldest ones when the recorder
// is over its maxEntries limit. Callers must hold tr.mu.
func (tr *TrafficRecorder) appendEntryLocked(entry TrafficEntry) {
	tr.entries = append(tr.entries, entry)
	if len(tr.entries) > tr.maxEntries {
		drop := len(tr.entries) - tr.maxEntries
		copy(tr.entries, tr.entries[drop:])
		tr.entries = tr.entries[:tr.maxEntries]
	}
}

// Subscribe registers a listener notified whenever entries are added, updated, or cleared.
func (tr *TrafficRecorder) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)

	tr.mu.Lock()
	tr.subscribers[ch] = struct{}{}
	tr.mu.Unlock()

	unsubscribe := func() {
		tr.mu.Lock()
		if _, ok := tr.subscribers[ch]; ok {
			delete(tr.subscribers, ch)
			close(ch)
		}
		tr.mu.Unlock()
	}
	return ch, unsubscribe
}

func (tr *TrafficRecorder) begin(entry TrafficEntry) int64 {
	tr.mu.Lock()
	tr.nextID++
	entry.ID = tr.nextID
	tr.appendEntryLocked(entry)
	tr.notifyLocked()
	tr.mu.Unlock()
	return entry.ID
}

func (tr *TrafficRecorder) complete(id int64, update func(*TrafficEntry)) {
	tr.mu.Lock()
	for i := len(tr.entries) - 1; i >= 0; i-- {
		if tr.entries[i].ID == id {
			update(&tr.entries[i])
			tr.entries[i].Completed = true
			break
		}
	}
	tr.notifyLocked()
	tr.mu.Unlock()
}

func (tr *TrafficRecorder) notifyLocked() {
	for ch := range tr.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// recordingRoundTripper captures one backchannel request/response pair. The
// request and response bodies are read (up to maxCaptureBytes) and then
// restored so the actual HTTP exchange is not affected by the capture.
type recordingRoundTripper struct {
	recorder *TrafficRecorder
	base     http.RoundTripper
	flow     string
}

func (rt *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now().UTC()

	reqCopy := req.Clone(req.Context())
	reqBody, reqTrunc, restoredReqBody, readErr := readAndRestoreBody(req.Body, rt.recorder.maxCaptureBytes)
	if readErr == nil {
		reqCopy.Body = restoredReqBody
	}

	host := reqCopy.Host
	if host == "" {
		host = reqCopy.URL.Host
	}

	id := rt.recorder.begin(TrafficEntry{
		Channel:        ChannelBackchannel,
		Flow:           rt.flow,
		Summary:        describeBackchannelExchange(reqCopy.URL.Path, reqBody),
		StartedAt:      start,
		Method:         reqCopy.Method,
		URL:            reqCopy.URL.String(),
		Host:           host,
		Path:           reqCopy.URL.Path,
		RequestHeaders: cloneHeadersWithHost(reqCopy.Header, host),
		RequestBody:    reqBody,
		RequestTrunc:   reqTrunc,
	})

	resp, err := rt.base.RoundTrip(reqCopy)
	durationMs := time.Since(start).Milliseconds()

	if err != nil {
		rt.recorder.complete(id, func(e *TrafficEntry) {
			e.DurationMs = durationMs
			e.Error = err.Error()
		})
		return nil, err
	}

	respBody, respTrunc, restoredRespBody, respReadErr := readAndRestoreBody(resp.Body, rt.recorder.maxCaptureBytes)
	if respReadErr == nil {
		resp.Body = restoredRespBody
	}

	respHeaders := cloneHeaders(resp.Header)
	rt.recorder.complete(id, func(e *TrafficEntry) {
		e.StatusCode = resp.StatusCode
		e.StatusText = formatStatusText(resp.StatusCode, resp.Status)
		e.ResponseHeaders = respHeaders
		e.ResponseBody = respBody
		e.ResponseTrunc = respTrunc
		e.DurationMs = durationMs
		if respReadErr != nil {
			e.Error = fmt.Sprintf("capture response body: %v", respReadErr)
		}
	})

	return resp, nil
}

// writeJSON writes a no-store JSON response.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

// TrafficHandler serves GET /traffic (list exchanges) and DELETE /traffic (clear log).
func TrafficHandler(recorder *TrafficRecorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{
				"entries": WithExplanations(recorder.List()),
			})
		case http.MethodDelete:
			recorder.Clear()
			writeJSON(w, http.StatusOK, map[string]any{
				"entries": []TrafficEntry{},
			})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use GET or DELETE /traffic",
			})
		}
	}
}

// TrafficStreamHandler serves live Server-Sent Events snapshots of recorded traffic.
func TrafficStreamHandler(recorder *TrafficRecorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use GET /traffic/stream",
			})
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		streamTraffic(w, r, recorder, flusher)
	}
}

// streamTraffic sends the initial snapshot, then one snapshot per recorder
// update until the client disconnects. A ping keeps idle proxies from closing
// the connection.
func streamTraffic(w io.Writer, r *http.Request, recorder *TrafficRecorder, flusher http.Flusher) {
	updates, unsubscribe := recorder.Subscribe()
	defer unsubscribe()

	if !writeTrafficSnapshot(w, flusher, recorder) {
		return
	}

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case _, open := <-updates:
			if !open || !writeTrafficSnapshot(w, flusher, recorder) {
				return
			}
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// writeTrafficSnapshot writes one SSE "snapshot" event containing every
// recorded entry. It returns false when the client can no longer receive it.
func writeTrafficSnapshot(w io.Writer, flusher http.Flusher, recorder *TrafficRecorder) bool {
	payload, err := json.Marshal(map[string]any{"entries": WithExplanations(recorder.List())})
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", payload); err != nil {
		return false
	}
	flusher.Flush()
	return true
}

type restoredReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r *restoredReadCloser) Close() error {
	return r.closer.Close()
}

// readAndRestoreBody captures up to maxBytes from rc while returning an io.ReadCloser
// that replays the full original stream without dropping bytes beyond maxBytes.
func readAndRestoreBody(rc io.ReadCloser, maxBytes int64) (string, bool, io.ReadCloser, error) {
	if rc == nil {
		return "", false, nil, nil
	}

	buf, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return "", false, rc, err
	}

	if int64(len(buf)) > maxBytes {
		restored := &restoredReadCloser{
			Reader: io.MultiReader(bytes.NewReader(buf), rc),
			closer: rc,
		}
		return string(buf[:maxBytes]), true, restored, nil
	}

	_ = rc.Close()
	return string(buf), false, io.NopCloser(bytes.NewReader(buf)), nil
}

type responseCaptureWriter struct {
	http.ResponseWriter
	statusCode int
	body       bytes.Buffer
	maxBytes   int64
	truncated  bool
}

func (cw *responseCaptureWriter) WriteHeader(code int) {
	if cw.statusCode == 0 {
		cw.statusCode = code
	}
	cw.ResponseWriter.WriteHeader(code)
}

func (cw *responseCaptureWriter) Write(p []byte) (int, error) {
	if cw.statusCode == 0 {
		cw.statusCode = http.StatusOK
	}
	remaining := cw.maxBytes - int64(cw.body.Len())
	if remaining > 0 {
		if int64(len(p)) > remaining {
			_, _ = cw.body.Write(p[:remaining])
			cw.truncated = true
		} else {
			_, _ = cw.body.Write(p)
		}
	} else if len(p) > 0 {
		cw.truncated = true
	}
	return cw.ResponseWriter.Write(p)
}

func (cw *responseCaptureWriter) Unwrap() http.ResponseWriter {
	return cw.ResponseWriter
}

func (cw *responseCaptureWriter) Flush() {
	if f, ok := cw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func cloneHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func cloneHeadersWithHost(h http.Header, host string) map[string][]string {
	out := cloneHeaders(h)
	if host != "" {
		if _, exists := out["Host"]; !exists {
			out["Host"] = []string{host}
		}
	}
	return out
}

func deepCopyEntry(e TrafficEntry) TrafficEntry {
	e.RequestHeaders = cloneHeaders(http.Header(e.RequestHeaders))
	e.ResponseHeaders = cloneHeaders(http.Header(e.ResponseHeaders))
	if e.WhatToNotice != nil {
		e.WhatToNotice = append([]string(nil), e.WhatToNotice...)
	}
	return e
}

func formatStatusText(code int, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" && strings.Contains(trimmed, " ") {
		return trimmed
	}
	if text := http.StatusText(code); text != "" {
		return fmt.Sprintf("%d %s", code, text)
	}
	if trimmed != "" {
		return trimmed
	}
	return fmt.Sprintf("%d", code)
}

func describeBackchannelExchange(path, reqBody string) string {
	lowerPath := strings.ToLower(path)
	isTokenPath := lowerPath == "/oauth/token" ||
		strings.HasSuffix(lowerPath, "/token") ||
		strings.Contains(reqBody, "grant_type=")
	if isTokenPath {
		switch {
		case strings.Contains(reqBody, "grant_type=refresh_token"):
			return "Token Refresh"
		case strings.Contains(reqBody, "code_verifier="):
			return "Token Exchange (PKCE)"
		default:
			return "Token Exchange"
		}
	}
	return describeExchange(ChannelBackchannel, path)
}

// frontchannelLabels are the display labels for the client's browser routes.
var frontchannelLabels = map[string]string{
	"/login":    "Authorization Redirect",
	"/callback": "Authorization Callback",
	"/user":     "User Page (Post-Login)",
	"/lab":      "API & Attack Lab",
	"/logout":   "Logout Redirect",
}

type pathLabel struct {
	suffix string
	label  string
}

// backchannelPathRules maps path suffixes to display labels. Order matters:
// the first matching suffix wins.
var backchannelPathRules = []pathLabel{
	{"/.well-known/openid-configuration", "OIDC Discovery"},
	{"/token", "Token Exchange"},
	{"/.well-known/jwks.json", "JWKS Public Keys"},
	{"/jwks", "JWKS Public Keys"},
	{"/certs", "JWKS Public Keys"},
	{"/keys", "JWKS Public Keys"},
	{"/userinfo", "UserInfo Lookup"},
}

func describeExchange(channel ChannelType, path string) string {
	if channel == ChannelFrontchannel {
		if label, ok := frontchannelLabels[path]; ok {
			return label
		}
		return "Browser Request"
	}

	lowerPath := strings.ToLower(path)
	for _, rule := range backchannelPathRules {
		if strings.HasSuffix(lowerPath, rule.suffix) {
			return rule.label
		}
	}
	if strings.HasPrefix(lowerPath, "/api/") {
		return "Protected Resource Call"
	}
	return "Backchannel HTTP Call"
}
