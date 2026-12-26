package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// IngestPath is the observer endpoint forwarded entries are POSTed to.
const IngestPath = "/internal/entries"

// Forwarder streams captured recorder entries to a Traffic Observer server.
// It runs on its own goroutine and never blocks the OAuth flow: while the
// observer is unreachable, pushes fail silently and catch up once it returns.
//
// Protocol: each flush POSTs every entry that has not yet been delivered in
// its Completed form (forwarded captures arrive twice - once in-flight from
// Begin, once completed). The observer upserts by ID, so redelivery is safe.
type Forwarder struct {
	recorder *TrafficRecorder
	endpoint string
	client   *http.Client

	mu      sync.Mutex
	sentIDs map[int64]bool

	updates   <-chan struct{}
	unsub     func()
	lastWarn  time.Time
	failedLog bool
}

// NewForwarder creates a Forwarder targeting observerBaseURL (for example
// http://localhost:4000). A nil client gets a short-timeout default.
func NewForwarder(recorder *TrafficRecorder, observerBaseURL string, client *http.Client) *Forwarder {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return &Forwarder{
		recorder: recorder,
		endpoint: strings.TrimRight(observerBaseURL, "/") + IngestPath,
		client:   client,
		sentIDs:  make(map[int64]bool),
	}
}

// Run blocks until ctx is cancelled, forwarding entries as they are captured.
func (f *Forwarder) Run(ctx context.Context) {
	f.updates, f.unsub = f.recorder.Subscribe()
	defer f.unsub()

	f.flush()
	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-f.updates:
			if !open {
				return
			}
			f.flush()
		case <-ticker.C:
			f.flush()
		}
	}
}

func (f *Forwarder) flush() {
	entries := f.recorder.List()

	f.mu.Lock()
	batch := make([]TrafficEntry, 0, len(entries))
	for _, e := range entries {
		if f.sentIDs[e.ID] && e.Completed {
			continue
		}
		batch = append(batch, e)
	}
	f.mu.Unlock()

	if len(batch) == 0 {
		return
	}

	payload, err := json.Marshal(map[string]any{"entries": batch})
	if err != nil {
		log.Printf("traffic forwarder: marshal entries: %v", err)
		return
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.endpoint, bytes.NewReader(payload))
	if err != nil {
		f.warnOnce(err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		f.warnOnce(err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		f.warnOnce(fmt.Errorf("ingest returned %s", resp.Status))
		return
	}

	f.mu.Lock()
	for _, e := range batch {
		if e.Completed {
			f.sentIDs[e.ID] = true
		}
	}
	// Opportunistically prune IDs that have already been evicted upstream.
	if len(f.sentIDs) > 4*DefaultMaxTrafficEntries {
		live := make(map[int64]bool, len(entries))
		for _, e := range entries {
			live[e.ID] = true
		}
		for id := range f.sentIDs {
			if !live[id] {
				delete(f.sentIDs, id)
			}
		}
	}
	f.mu.Unlock()
}

func (f *Forwarder) warnOnce(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.lastWarn) < 30*time.Second {
		return
	}
	f.lastWarn = time.Now()
	f.failedLog = true
	log.Printf("traffic forwarder: observer unreachable at %s: %v (captured entries will sync once it returns)", f.endpoint, err)
}
