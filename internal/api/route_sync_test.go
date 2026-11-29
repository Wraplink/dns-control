package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/backendregistry"
	"github.com/wraplink/dns-control/internal/domain"
)

func TestSyncActiveRoutesRefreshesAndWithdraws(t *testing.T) {
	reports := make(chan backendregistry.RouteActivation, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report backendregistry.RouteActivation
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode activation: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reports <- report
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	store := allocation.NewStore()
	store.ReconcilePolicies([]domain.Rule{{
		Domain:     "example.org",
		Mode:       domain.ModeRoute,
		Route:      &domain.RoutePolicy{DestinationIP: "198.51.100.2", Protocol: "tcp"},
		Assignment: &domain.RouteAssignment{AgentID: "edge-1", PublicIP: "192.0.2.1", Generation: 7},
	}})
	leases := store.Poll("edge-1", 0, 1)
	if len(leases) != 1 || !store.ActivateWithGeneration(leases[0].ID, "edge-1", "192.0.2.1", "", "", 7) {
		t.Fatal("failed to activate fixture lease")
	}
	handler := newHandler(nil, store, nil, nil, "", nil)
	handler.SetRouteReporter(backendregistry.NewClient(server.URL, "test-key"))

	handler.SyncActiveRoutes(context.Background())
	handler.SyncActiveRoutes(context.Background())
	store.ReconcilePolicies(nil)
	handler.SyncActiveRoutes(context.Background())
	handler.SyncActiveRoutes(context.Background())

	close(reports)
	want := backendregistry.RouteActivation{Domain: "example.org", AgentID: "edge-1", PublicIP: "192.0.2.1", Generation: 7, Active: true}
	for i := range 3 {
		want.Active = i < 2
		got, ok := <-reports
		if !ok || got != want {
			t.Fatalf("report %d = %+v, want %+v", i+1, got, want)
		}
	}
	if report, ok := <-reports; ok {
		t.Fatalf("unexpected extra report: %+v", report)
	}
}
