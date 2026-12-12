package queryreport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Activity holds only the newest observation per grant. Never block DNS
// resolution on network I/O or persist query metadata for this signal.
type Activity struct {
	mu      sync.Mutex
	pending map[string]time.Time
}

func (a *Activity) Observe(id string, at time.Time) {
	if id == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = make(map[string]time.Time)
	}
	old, ok := a.pending[id]
	if (ok || len(a.pending) < 8192) && at.After(old) {
		a.pending[id] = at
	}
}

func (a *Activity) take() map[string]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	batch := make(map[string]time.Time)
	for id, at := range a.pending {
		batch[id] = at
		delete(a.pending, id)
		if len(batch) == 250 {
			break
		}
	}
	return batch
}

func (a *Activity) Run(ctx context.Context, base, key, controller string) {
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for range 33 {
			batch := a.take()
			if len(batch) == 0 {
				break
			}
			data, err := json.Marshal(map[string]any{"controller": controller, "activity": batch})
			if err != nil {
				continue
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/api/v1/internal/network/dns-activity", bytes.NewReader(data))
			if err != nil {
				return
			}
			req.Header.Set("X-Network-Control-Key", key)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			if err != nil || resp.StatusCode >= 300 {
				for id, at := range batch {
					if time.Since(at) < 2*time.Minute {
						a.Observe(id, at)
					}
				}
				break
			}
			if len(batch) < 250 {
				break
			}
		}
	}
}
