package backendregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type Client struct {
	applied    atomic.Int64
	baseURL    string
	controlKey string
	httpClient *http.Client
	Policy     func(bool, []string, []string)
}

type RegisterRequest struct {
	ID        string   `json:"id"`
	Region    string   `json:"region,omitempty"`
	Addresses []string `json:"addresses"`
}

func NewClient(baseURL, controlKey string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		controlKey: strings.TrimSpace(controlKey),
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *Client) Register(ctx context.Context, request RegisterRequest) error {
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("marshal dns-control registration: %w", err)
	}

	httpRequest, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/api/v1/internal/network/dns-controls/register",
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create dns-control registration request: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("X-Node-Applied", strconv.FormatInt(c.applied.Load(), 10))
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("X-Network-Control-Key", c.controlKey)

	response, err := c.httpClient.Do(httpRequest)
	if err != nil {
		return fmt.Errorf("register dns-control: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		if c.Policy != nil {
			var p struct {
				Version  int64
				Disabled bool
				Excluded []string
				Blocked  []string
			}
			if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&p); err != nil {
				return err
			}
			c.Policy(p.Disabled, p.Blocked, p.Excluded)
			c.applied.Store(p.Version)
		} else {
			_, _ = io.Copy(io.Discard, response.Body)
		}
		return nil
	}

	payload, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	message := strings.TrimSpace(string(payload))
	if message == "" {
		message = response.Status
	}
	return fmt.Errorf("register dns-control: backend returned %s: %s", response.Status, message)
}

func (c *Client) SelectEdge(ctx context.Context, payload []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/internal/network/edge-selection", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Network-Control-Key", c.controlKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct{ Agent string }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil || result.Agent == "" {
		return "", fmt.Errorf("edge selection unavailable (%d)", resp.StatusCode)
	}
	return result.Agent, nil
}
