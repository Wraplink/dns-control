package allocation

import (
	"testing"
	"time"
)

func TestSharedSnapshotConvergence(t *testing.T) {
	now := time.Now().UTC()
	lease := Lease{ID: "lease-1", Domain: "example.org", Type: TypeSNI, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Revision: 1, ExpiresAt: now.Add(time.Minute)}
	snapshot := Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{lease}}
	for _, store := range []*Store{NewStore(time.Minute), NewStore(time.Minute), NewStore(time.Minute)} {
		if err := store.ReplaceSharedSnapshot(snapshot, 15*time.Second); err != nil {
			t.Fatal(err)
		}
		candidates := store.ActiveCandidates("example.org")
		if len(candidates) != 1 || candidates[0].Address != lease.Address {
			t.Fatalf("unexpected candidates: %+v", candidates)
		}
		if candidates[0].ExpiresAt.After(now.Add(15 * time.Second)) {
			t.Fatal("freshness deadline not enforced")
		}
		if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 0, GeneratedAt: now, Leases: []Lease{}}, 15*time.Second); err == nil {
			t.Fatal("older revision accepted")
		}
		if len(store.ActiveCandidates("example.org")) != 1 {
			t.Fatal("rejected snapshot changed state")
		}
		if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 2, GeneratedAt: now, Leases: []Lease{}}, 15*time.Second); err != nil {
			t.Fatal(err)
		}
		if len(store.ActiveCandidates("example.org")) != 0 {
			t.Fatal("withdrawn lease retained")
		}
	}
}

func TestSharedSnapshotRejectsInvalidInput(t *testing.T) {
	now := time.Now().UTC()
	store := NewStore(time.Minute)
	lease := Lease{ID: "lease-1", Domain: "example.org", Type: TypeSNI, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Revision: 1, ExpiresAt: now.Add(time.Minute)}
	for _, snapshot := range []Snapshot{
		{Revision: 1, GeneratedAt: now.Add(-time.Minute), Leases: []Lease{lease}},
		{Revision: 1, GeneratedAt: now, Leases: nil},
		{Revision: 1, GeneratedAt: now, Leases: []Lease{lease, lease}},
	} {
		if err := store.ReplaceSharedSnapshot(snapshot, 15*time.Second); err == nil {
			t.Fatalf("accepted invalid snapshot: %+v", snapshot)
		}
	}
	lease.ExpiresAt = now.Add(-time.Second)
	if err := store.ReplaceSharedSnapshot(Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{lease}}, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if len(store.ActiveCandidates("example.org")) != 0 {
		t.Fatal("expired lease accepted")
	}
}

func TestSharedSnapshotRejectsOutOfOrderReplay(t *testing.T) {
	now := time.Now().UTC()
	store := NewStore(time.Minute)
	lease := Lease{ID: "lease-1", Domain: "example.org", Type: TypeSNI, State: StateActive, AgentID: "edge-1", Address: "192.0.2.10", Revision: 1, ExpiresAt: now.Add(time.Minute)}
	old := Snapshot{Revision: 1, GeneratedAt: now.Add(-time.Second), Leases: []Lease{lease}}
	current := Snapshot{Revision: 1, GeneratedAt: now, Leases: []Lease{}}
	if err := store.ReplaceSharedSnapshot(old, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceSharedSnapshot(current, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceSharedSnapshot(old, 15*time.Second); err == nil {
		t.Fatal("out-of-order snapshot accepted")
	}
	if len(store.ActiveCandidates("example.org")) != 0 {
		t.Fatal("withdrawn lease restored by replay")
	}
}
