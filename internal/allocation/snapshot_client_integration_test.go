package allocation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSharedSnapshotHTTPControllers(t *testing.T) {
	now := time.Now().UTC()
	snapshot := Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{
		{ID: "lease-1", Domain: "example.org", Type: TypeSNI, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Revision: 1, ExpiresAt: now.Add(time.Minute)},
	}}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/internal/network/allocations/snapshot" || r.Header.Get("X-Network-Control-Key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	client := SnapshotClient{BaseURL: server.URL, ControlKey: "test-key"}
	syncStore := func(store *Store) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		got, err := client.Fetch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.ReplaceSharedSnapshot(got, 15*time.Second); err != nil {
			t.Fatal(err)
		}
		if candidates := store.ActiveCandidates("example.org"); len(candidates) != 1 || candidates[0].Address != "192.0.2.10" {
			t.Fatalf("unexpected candidates: %+v", candidates)
		}
	}
	first, second := NewStore(), NewStore()
	syncStore(first)
	syncStore(second)
	// A restarted controller has no local allocation state.
	second = NewStore()
	syncStore(second)

	unauthorized := SnapshotClient{BaseURL: server.URL, ControlKey: "wrong-key"}
	if _, err := unauthorized.Fetch(context.Background()); err == nil {
		t.Fatal("unauthorized snapshot request succeeded")
	}
}
