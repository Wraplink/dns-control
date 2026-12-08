package config

import (
	"strings"
	"testing"
	"time"
)

func TestOriginPoolValidation(t *testing.T) {
	for _, tc := range []struct {
		name, endpoints, token string
		valid                  bool
	}{
		{"single HTTPS", "https://edge.example:9092", strings.Repeat("x", 32), true},
		{"legacy HTTP", "http://edge.example:9092", strings.Repeat("x", 32), true},
		{"multiple HTTPS", "https://a.example:9092, https://b.example:9092", strings.Repeat("x", 32), true},
		{"empty member", "https://a.example:9092,", strings.Repeat("x", 32), false},
		{"plaintext pool", "https://a.example:9092,http://b.example:9092", strings.Repeat("x", 32), false},
		{"missing token", "https://a.example:9092,https://b.example:9092", "", false},
		{"credentials", "https://user@a.example:9092", strings.Repeat("x", 32), false},
		{"path", "https://a.example:9092/api", strings.Repeat("x", 32), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				DNS:   DNSConfig{Listen: ":53", TTL: 30, OriginAgentURL: tc.endpoints, OriginAgentToken: tc.token},
				API:   APIConfig{Listen: ":8080"},
				Agent: AgentConfig{LeaseDuration: 30 * time.Second, OfflineAfter: 45 * time.Second, ReconcileInterval: 5 * time.Second},
			}
			if err := cfg.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, got %v", tc.valid, err)
			}
		})
	}
}
