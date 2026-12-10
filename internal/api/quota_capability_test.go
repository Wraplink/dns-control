package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireEdgeQuotaRejectsLegacyVersion(t *testing.T) {
	t.Setenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "true")
	for _, version := range []string{"", "v0", "v1"} {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("X-WrapLink-Edge-Quota", version)
		response := httptest.NewRecorder()
		if got := requireEdgeQuota(response, req); got != (version == "v1") {
			t.Fatalf("unexpected capability decision for %q", version)
		}
		if version != "v1" && response.Code != http.StatusUpgradeRequired {
			t.Fatalf("unexpected rejection status: %d", response.Code)
		}
	}
	t.Setenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA", "false")
	if !requireEdgeQuota(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil)) {
		t.Fatal("compatibility mode rejected the legacy agent")
	}
}
