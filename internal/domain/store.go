package domain

import (
	"fmt"
	"strings"
	"sync"
)

type EdgePolicySettings struct {
	CNAME       bool `json:"cname_enabled,omitempty"`
	Depth       int  `json:"cname_depth,omitempty"`
	Lifetime    int  `json:"cname_ttl,omitempty"`
	Diagnostics bool `json:"cname_diagnostics,omitempty"`

	Strategy string `json:"strategy"`
	Enabled  bool   `json:"enabled"`
	Timeout  int    `json:"timeout"`
	Revision uint64 `json:"-"`
}
type Store struct {
	edge          EdgePolicySettings
	hijackAll     bool
	mu            sync.RWMutex
	rules         map[string]Rule
	managedBlocks map[string]Rule
}

func NewStore(rules []Rule) (*Store, error) {
	s := &Store{
		rules: make(map[string]Rule),
	}

	for _, rule := range rules {
		rule = rule.Normalize()

		if err := rule.Validate(); err != nil {
			return nil, err
		}

		if _, exists := s.rules[rule.Domain]; exists {
			return nil, fmt.Errorf(
				"duplicate domain rule %q",
				rule.Domain,
			)
		}

		s.rules[rule.Domain] = rule
	}

	return s, nil
}

// Replace atomically publishes a validated domain-policy snapshot.
// Invalid or duplicate policies leave the current snapshot unchanged.
func (s *Store) Replace(rules []Rule) error {
	return s.ReplaceSnapshot(rules, nil)
}

// ReplaceSnapshot keeps managed blocks separate from allocation policies.
func (s *Store) ReplaceSnapshot(rules, blocks []Rule) error {
	return s.Publish(rules, blocks, "")
}

// Publish swaps strategy and rules together. Legacy snapshots are selective.
func (s *Store) Publish(rules, blocks []Rule, strategy string, edge ...EdgePolicySettings) error {
	if strategy != "" && strategy != "selective" && strategy != "hijack_all" {
		return fmt.Errorf("unknown Gaming strategy %q", strategy)
	}
	managed, err := NewStore(blocks)
	if err != nil {
		return err
	}
	for _, rule := range managed.rules {
		if rule.Mode != ModeBlock {
			return fmt.Errorf("invalid managed block %q", rule.Domain)
		}
	}
	next, err := NewStore(rules)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.edge = EdgePolicySettings{}
	if len(edge) > 0 {
		s.edge = edge[0]
	}
	s.hijackAll = strategy == "hijack_all"
	s.rules = next.rules
	s.managedBlocks = managed.rules
	s.mu.Unlock()
	return nil
}

func (s *Store) Get(domain string) (Rule, bool) {
	domain = normalizeDomain(domain)

	s.mu.RLock()
	defer s.mu.RUnlock()

	rule, ok := s.rules[domain]

	return rule, ok
}

func (s *Store) Match(domain string) (Rule, bool) {
	return s.MatchForMode(domain, "")
}
func (s *Store) MatchForMode(domain, mode string) (Rule, bool) {
	domain = normalizeDomain(domain)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.matchLocked(domain, mode)
}

func (s *Store) Lookup(name, mode string) (Rule, bool, bool) {
	r, ok, d, _ := s.LookupEdge(name, mode)
	return r, ok, d
}
func (s *Store) LookupEdge(name, mode string) (Rule, bool, bool, EdgePolicySettings) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.matchLocked(normalizeDomain(name), mode)
	return r, ok, !ok && mode == "gaming" && s.hijackAll, s.edge
}

// EdgePolicy returns one consistent heartbeat snapshot. Only names and modes
// are needed to distinguish managed targets from dynamic destinations.
func (s *Store) EdgePolicy() (blocked []string, gaming map[string]string, hijackAll bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	blocked = make([]string, 0)
	gaming = make(map[string]string)
	for _, r := range s.rules {
		if r.Mode == ModeBlock {
			blocked = append(blocked, r.Domain)
		}
		if r.AppliesTo("gaming") {
			gaming[r.Domain] = string(r.Mode)
		}
	}
	for _, r := range s.managedBlocks {
		if r.AppliesTo("gaming") {
			gaming[r.Domain] = "block"
		}
	}
	return blocked, gaming, s.hijackAll
}

func (s *Store) matchLocked(domain, mode string) (Rule, bool) {
	applies := func(r Rule) bool { return r.AppliesTo(mode) }
	// Exact match first.
	if rule, ok := s.rules[domain]; ok && applies(rule) {
		return rule, true
	}

	// Explicit wildcard patterns precede implicit parent-domain matching.
	var best Rule
	found := false
	for pattern, rule := range s.rules {
		if applies(rule) && strings.Contains(pattern, "*") && wildcardMatch(pattern, domain) && (!found || moreSpecific(pattern, best.Domain)) {
			best, found = rule, true
		}
	}
	if found {
		return best, true
	}

	// Then parent-domain matching.
	//
	// Example:
	//
	// foo.game.example.com
	//
	// can match:
	//
	// game.example.com
	//
	// if that rule exists.
	for {
		index := -1

		for i := 0; i < len(domain); i++ {
			if domain[i] == '.' {
				index = i
				break
			}
		}

		if index < 0 {
			break
		}

		domain = domain[index+1:]

		if rule, ok := s.rules[domain]; ok && applies(rule) {
			return rule, true
		}
	}

	return Rule{}, false
}

// IsBlocked gives any matching ancestor block priority over routing policies.
func (s *Store) IsBlocked(name string) bool {
	return s.IsBlockedForMode(name, "")
}
func (s *Store) IsBlockedForMode(name, mode string) bool {
	name = normalizeDomain(name)
	applies := func(r Rule) bool { return r.AppliesTo(mode) }
	s.mu.RLock()
	defer s.mu.RUnlock()
	for pattern, rule := range s.rules {
		if rule.Mode == ModeBlock && applies(rule) && strings.Contains(pattern, "*") && wildcardMatch(pattern, name) {
			return true
		}
	}
	for {
		if rule, ok := s.managedBlocks[name]; ok && applies(rule) {
			return true
		}
		if rule, ok := s.rules[name]; ok && rule.Mode == ModeBlock && applies(rule) {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

func (s *Store) List() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]Rule, 0, len(s.rules))

	for _, rule := range s.rules {
		result = append(result, rule)
	}

	return result
}

// wildcardMatch matches complete labels; each star consumes one or more labels.
// Dynamic programming bounds work even for patterns with multiple stars.
func wildcardMatch(pattern, name string) bool {
	p, n := strings.Split(pattern, "."), strings.Split(name, ".")
	prev := make([]bool, len(n)+1)
	prev[0] = true
	for _, label := range p {
		next := make([]bool, len(n)+1)
		for j := 1; j <= len(n); j++ {
			if label == "*" {
				next[j] = n[j-1] != "" && (prev[j-1] || next[j-1])
			} else {
				next[j] = prev[j-1] && label == n[j-1]
			}
		}
		prev = next
	}
	return prev[len(n)]
}

// Prefer more literal labels, then fewer stars, then lexical order.
func moreSpecific(a, b string) bool {
	as, bs := strings.Count(a, "*"), strings.Count(b, "*")
	al, bl := strings.Count(a, ".")+1-as, strings.Count(b, ".")+1-bs
	if al != bl {
		return al > bl
	}
	if as != bs {
		return as < bs
	}
	return a < b
}

func (s *Store) GamingStrategy() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.hijackAll {
		return "hijack_all"
	}
	return "selective"
}

// EdgeSnapshotCurrent also checks the revision published with the rules.
func (s *Store) EdgeSnapshotCurrent(expected EdgePolicySettings) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.edge == expected
}
