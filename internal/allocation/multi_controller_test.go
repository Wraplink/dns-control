package allocation

import (
 "testing"
 "time"

 "github.com/wraplink/dns-control/internal/domain"
)

// Characterize the existing isolation: identical policy snapshots do not
// transfer an edge-confirmed active lease between controllers.
func TestIndependentControllersDoNotShareActiveLease(t *testing.T) {
 primary := NewStore(time.Minute)
 secondary := NewStore(time.Minute)
 rules := []domain.Rule{{Domain: "example.org", Mode: domain.ModeHijack}}
 primary.ReconcilePolicies(rules)
 secondary.ReconcilePolicies(rules)

 assigned := primary.Poll("edge-test", 1, 0)
 if len(assigned) != 1 {
  t.Fatalf("expected one assignment, got %d", len(assigned))
 }
 if !primary.Activate(assigned[0].ID, "edge-test", "192.0.2.10", "example.org", "") {
  t.Fatal("primary activation failed")
 }
 secondary.ReconcilePolicies(rules)
 if _, ok := primary.NextCandidate("example.org", nil); !ok {
  t.Fatal("primary must have an active candidate")
 }
 if _, ok := secondary.NextCandidate("example.org", nil); ok {
  t.Fatal("independent store unexpectedly contains the primary lease")
 }
}
