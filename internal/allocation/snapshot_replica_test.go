package allocation

import (
	"testing"
	"time"
)

func TestSharedSnapshotReplicas(t *testing.T) {
	now := time.Now().UTC()
	first := Lease{ID: "first", Domain: "example.org", Type: TypeSNI, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Revision: 1, ExpiresAt: now.Add(time.Minute)}
	second := first
	second.ID = "second"
	second.AgentID = "edge-2"
	second.Address = "192.0.2.11"
	for _, store := range []*Store{NewStore(time.Minute), NewStore(time.Minute)} {
		if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{first, second}}, 15*time.Second); err != nil {
			t.Fatal(err)
		}
		seen := map[string]int{}
		for i := 0; i < 4; i++ {
			lease, ok := store.NextCandidate("example.org", nil)
			if !ok {
				t.Fatal("missing candidate")
			}
			seen[lease.AgentID]++
		}
		if seen["edge-1"] != 2 || seen["edge-2"] != 2 {
			t.Fatalf("unbalanced replicas: %v", seen)
		}
		lease, ok := store.NextCandidate("example.org", func(l Lease) bool { return l.AgentID == "edge-2" })
		if !ok || lease.AgentID != "edge-2" {
			t.Fatal("eligibility filter ignored")
		}
		if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 2, GeneratedAt: now, Leases: []Lease{second}}, 15*time.Second); err != nil {
			t.Fatal(err)
		}
		lease, ok = store.NextCandidate("example.org", nil)
		if !ok || lease.AgentID != "edge-2" {
			t.Fatal("withdrawn replica still selected")
		}
	}
}

func TestSharedSnapshotRejectsConflictingRoute(t *testing.T) {
	now := time.Now().UTC()
	first := Lease{ID: "first", Domain: "example.org", Type: TypeRoute, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Generation: 1, Revision: 1, ExpiresAt: now.Add(time.Minute)}
	second := first
	second.ID = "second"
	second.AgentID = "edge-2"
	second.Address = "192.0.2.11"
	store := NewStore(time.Minute)
	if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{first, second}}, 15*time.Second); err == nil {
		t.Fatal("conflicting routes accepted")
	}
	first.Generation = 0
	if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{first}}, 15*time.Second); err == nil {
		t.Fatal("missing route generation accepted")
	}
}
