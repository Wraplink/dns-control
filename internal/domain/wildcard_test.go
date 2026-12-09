package domain

import "testing"

func TestWildcardPolicies(t *testing.T) {
	s, err := NewStore([]Rule{
		{Domain: "*.playstation.net", Mode: ModeHijack},
		{Domain: "stun.*.playstation.net", Mode: ModeNormal},
		{Domain: "*.stun.playstation.net", Mode: ModeNormal},
		{Domain: "stun.ww.np.cn.s0.playstation.net", Mode: ModeHijack},
		{Domain: "blocked.*.playstation.net", Mode: ModeBlock},
		{Domain: "blocked.foo.playstation.net", Mode: ModeNormal},
	})
	if err != nil { t.Fatal(err) }
	for _, tc := range []struct { name string; mode Mode; ok bool }{
		{"us.np.stun.playstation.net", ModeNormal, true},
		{"STUN.foo.bar.playstation.net.", ModeNormal, true},
		{"stun.ww.np.cn.s0.playstation.net", ModeHijack, true},
		{"ps5.np.playstation.net", ModeHijack, true},
		{"playstation.net", "", false},
		{"foo.playstation.net.evil.org", "", false},
	} {
		r, ok := s.Match(tc.name)
		if ok != tc.ok || r.Mode != tc.mode { t.Errorf("%s: got %v, %v", tc.name, r.Mode, ok) }
	}
	if !s.IsBlocked("blocked.foo.playstation.net") { t.Fatal("wildcard block must override exact normal") }
	if s.IsBlocked("foo.playstation.net") { t.Fatal("unexpected block") }
}

func TestInvalidWildcardPolicies(t *testing.T) {
	for _, name := range []string{"*", "*.*", "stun*.example.com", "*..example.com"} {
		if _, err := NewStore([]Rule{{Domain: name, Mode: ModeNormal}}); err == nil {
			t.Errorf("accepted invalid wildcard %q", name)
		}
	}
}
