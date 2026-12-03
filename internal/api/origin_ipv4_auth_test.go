package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOriginIPv4TokenScope(t *testing.T) {
	handler := newHandler(nil, nil, nil, nil, "agent-secret", nil)
	handler.originIPv4Token = "backend-secret"
	api := handler.authHandler()

	for _, tc := range []struct {
		name  string
		path  string
		token string
		want  int
	}{
		{"backend reaches origin handler", originIPv4Path, "backend-secret", http.StatusServiceUnavailable},
		{"agent still reaches origin handler", originIPv4Path, "agent-secret", http.StatusServiceUnavailable},
		{"backend reaches IPv6 origin handler", originIPv6Path, "backend-secret", http.StatusServiceUnavailable},
		{"wrong token rejected for IPv6", originIPv6Path, "other-secret", http.StatusUnauthorized},
		{"wrong token rejected", originIPv4Path, "other-secret", http.StatusUnauthorized},
		{"missing token rejected", originIPv4Path, "", http.StatusUnauthorized},
		{"backend cannot register agents", "/api/v1/agent/register", "backend-secret", http.StatusUnauthorized},
		{"agent still reaches registration handler", "/api/v1/agent/register", "agent-secret", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			response := httptest.NewRecorder()
			api.ServeHTTP(response, req)
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d", response.Code, tc.want)
			}
		})
	}
}
