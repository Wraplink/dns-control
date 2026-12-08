package api

import (
	"errors"
	"testing"
	"time"
)

func TestPoliciesAvailable(t *testing.T) {
	s := &DomainSyncStatus{Enabled: true, MaxAge: time.Minute}
	if s.PoliciesAvailable() {
		t.Fatal("initial sync must not be trusted")
	}
	s.Record(1, 2, nil)
	if !s.PoliciesAvailable() {
		t.Fatal("successful sync must be available")
	}
	s.Record(0, 0, errors.New("backend unavailable"))
	if s.PoliciesAvailable() {
		t.Fatal("failed sync must not renew policy freshness")
	}
	s.Record(2, 0, nil)
	if !s.PoliciesAvailable() {
		t.Fatal("successful empty snapshot must restore availability")
	}
	s.mu.Lock()
	stale := time.Now().Add(-2 * time.Minute)
	s.LastSuccess = &stale
	s.mu.Unlock()
	if s.PoliciesAvailable() {
		t.Fatal("stalled sync must not renew policy freshness")
	}
	s.Record(3, 1, nil)
	if !s.PoliciesAvailable() {
		t.Fatal("recovered sync must restore availability")
	}
}

func TestStaticPoliciesAvailable(t *testing.T) {
	for _, s := range []*DomainSyncStatus{nil, {}} {
		if !s.PoliciesAvailable() {
			t.Fatal("static policies must not depend on backend synchronization")
		}
	}
}
