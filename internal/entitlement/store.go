package entitlement

import (
	"net"
	"sort"
	"sync"
	"time"
)

type Item struct {
	EntitlementID      string    `json:"entitlementId"`
	UserID             string    `json:"userId"`
	SubscriptionID     string    `json:"subscriptionId"`
	ClientIP           string    `json:"clientIp"`
	PlanCode           string    `json:"planCode"`
	ConnectionMode     string    `json:"connectionMode"`
	DataLimitBytes     int64     `json:"dataLimitBytes"`
	UnlimitedBandwidth bool      `json:"unlimitedBandwidth"`
	UsedBytes          int64     `json:"usedBytes"`
	RemainingBytes     int64     `json:"remainingBytes"`
	ExpiresAt          time.Time `json:"expiresAt"`
}

type Snapshot struct {
	GeneratedAt  time.Time `json:"generatedAt"`
	Entitlements []Item    `json:"entitlements"`
}

type Grant struct {
	ConnectionMode string    `json:"connectionMode"`
	EntitlementID  string    `json:"entitlementId"`
	SubscriptionID string    `json:"subscriptionId"`
	ClientIP       string    `json:"clientIp"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type Store struct {
	mu sync.RWMutex

	byIP           map[string]Item
	refreshedAt    time.Time
	maxStale       time.Duration
	accessRevision uint64
	accessStale    bool
}

func NewStore(maxStale time.Duration) *Store {
	return &Store{
		byIP:     make(map[string]Item),
		maxStale: maxStale,
	}
}

func (s *Store) Replace(snapshot Snapshot) {
	now := time.Now().UTC()
	items := make(map[string]Item, len(snapshot.Entitlements))
	conflicted := make(map[string]bool)

	for _, item := range snapshot.Entitlements {
		ip := canonicalIP(item.ClientIP)
		if ip == "" || !item.ExpiresAt.After(now) || !usableBandwidth(item) {
			continue
		}
		item.ClientIP = ip
		switch item.ConnectionMode {
		case "", "smart":
			item.ConnectionMode = "gaming"
		case "streaming":
			item.ConnectionMode = "developer"
		}
		if item.ConnectionMode != "gaming" && item.ConnectionMode != "developer" {
			continue // reject invalid policy modes rather than apply the wrong rule
		}
		if conflicted[ip] {
			continue
		}
		if previous, exists := items[ip]; exists && (previous.EntitlementID != item.EntitlementID || previous.UserID != item.UserID || previous.SubscriptionID != item.SubscriptionID || previous.ConnectionMode != item.ConnectionMode) {
			delete(items, ip)
			conflicted[ip] = true
			continue
		}
		items[ip] = item
	}

	s.mu.Lock()
	if s.accessStale || !sameAccessSet(s.byIP, items) {
		s.accessRevision++
	}
	s.byIP = items
	s.refreshedAt = now
	s.accessStale = false
	s.mu.Unlock()
}

func (s *Store) Allowed(ip net.IP) bool {
	_, allowed := s.Get(ip)
	return allowed
}

func (s *Store) Get(ip net.IP) (Item, bool) {
	if ip == nil {
		return Item{}, false
	}
	key := canonicalIP(ip.String())
	if key == "" {
		return Item{}, false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	if !s.freshLocked(now) {
		return Item{}, false
	}
	item, ok := s.byIP[key]
	if !ok || !item.ExpiresAt.After(now) || !usableBandwidth(item) {
		return Item{}, false
	}
	return item, true
}

func (s *Store) AccessSnapshot() (uint64, []Grant) {
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.freshLocked(now) {
		if !s.accessStale {
			s.accessRevision++
			s.accessStale = true
		}
		return s.accessRevision, []Grant{}
	}

	result := make([]Grant, 0, len(s.byIP))
	for _, item := range s.byIP {
		if !item.ExpiresAt.After(now) || !usableBandwidth(item) {
			continue
		}
		result = append(result, Grant{
			ConnectionMode: item.ConnectionMode,
			EntitlementID:  item.EntitlementID,
			SubscriptionID: item.SubscriptionID,
			ClientIP:       item.ClientIP,
			ExpiresAt:      item.ExpiresAt,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ClientIP < result[j].ClientIP
	})

	return s.accessRevision, result
}

// Unlimited bandwidth must be explicitly granted; zero quota is not unlimited.
func usableBandwidth(item Item) bool {
	return item.DataLimitBytes >= 0 && (item.UnlimitedBandwidth && item.DataLimitBytes == 0 || !item.UnlimitedBandwidth && item.DataLimitBytes > 0 && item.RemainingBytes > 0)
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byIP)
}

func (s *Store) RefreshedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.refreshedAt
}

func (s *Store) freshLocked(now time.Time) bool {
	if s.refreshedAt.IsZero() {
		return false
	}
	return s.maxStale <= 0 || now.Sub(s.refreshedAt) <= s.maxStale
}

func sameAccessSet(a, b map[string]Item) bool {
	if len(a) != len(b) {
		return false
	}

	for ip, left := range a {
		right, ok := b[ip]
		if !ok {
			return false
		}
		if left.EntitlementID != right.EntitlementID ||
			left.SubscriptionID != right.SubscriptionID ||
			left.ConnectionMode != right.ConnectionMode ||
			!left.ExpiresAt.Equal(right.ExpiresAt) {
			return false
		}
	}

	return true
}

func canonicalIP(value string) string {
	ip := net.ParseIP(value)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// InspectAccess returns a snapshot of effective, currently authorized client IPs.
func (s *Store) InspectAccess() (uint64, bool, []Grant) {
	revision, grants := s.AccessSnapshot()
	s.mu.RLock()
	fresh := s.freshLocked(time.Now().UTC())
	s.mu.RUnlock()
	return revision, fresh, grants
}
