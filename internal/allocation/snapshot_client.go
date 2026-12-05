package allocation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type SnapshotClient struct {
	BaseURL    string
	ControlKey string
	HTTPClient *http.Client
}

func (c SnapshotClient) Fetch(ctx context.Context) (Snapshot, error) {
	var snapshot Snapshot
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSpace(c.ControlKey) == "" {
		return snapshot, fmt.Errorf("invalid allocation snapshot configuration")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(u.String(), "/")+"/api/v1/internal/network/allocations/snapshot", nil)
	if err != nil {
		return snapshot, err
	}
	req.Header.Set("X-Network-Control-Key", c.ControlKey)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 4 * time.Second}
	if c.HTTPClient != nil {
		copy := *c.HTTPClient
		client = &copy
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return snapshot, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return snapshot, fmt.Errorf("allocation snapshot HTTP status %d", resp.StatusCode)
	}
	const maxBytes = 32 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return snapshot, err
	}
	if len(data) > maxBytes {
		return snapshot, fmt.Errorf("allocation snapshot too large")
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

func (c SnapshotClient) Run(ctx context.Context, store *Store, interval, maxAge time.Duration) error {
	if store == nil || interval <= 0 || maxAge <= interval {
		return fmt.Errorf("invalid snapshot synchronization configuration")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		timeout := min(interval, 4*time.Second)
		requestCtx, cancel := context.WithTimeout(ctx, timeout)
		snapshot, err := c.Fetch(requestCtx)
		cancel()
		if err == nil {
			err = store.ReplaceSharedSnapshot(snapshot, maxAge)
		}
		if err != nil && ctx.Err() == nil {
			slog.Warn("shared allocation synchronization failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
