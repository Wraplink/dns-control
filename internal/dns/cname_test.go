package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

func cnameFixture(t testing.TB, on bool, rules ...domain.Rule) (*Handler, edgeRequest) {
	h, c := edgeFixture(t)
	c.settings.CNAME = on
	c.settings.Strategy = "session"
	c.settings.Depth = 2
	c.settings.Lifetime = 7
	h.domains, _ = domain.NewStore(nil)
	if err := h.domains.Publish(rules, nil, "selective", c.settings); err != nil {
		t.Fatal(err)
	}
	return h, c
}
func cnameReply(q *mdns.Msg, rows ...string) *mdns.Msg {
	m := new(mdns.Msg).SetReply(q)
	m.AuthenticatedData = true
	m.Authoritative = true
	for _, row := range rows {
		r, err := mdns.NewRR(row)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, r)
	}
	return m
}

const first = "TeSt.invalid. 21 IN CNAME mid.invalid."
const second = "MID.invalid. 3 IN CNAME shared.invalid."
const last = "shared.invalid. 8 IN A 192.0.2.8"

func TestAliasWire(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []string
		ttl  uint32
		fail bool
	}{
		{"partial", []string{first}, 7, false},
		{"ordered", []string{first, second, last}, 3, false},
		{"unordered", []string{last, second, first}, 3, false},
		{"zero", []string{first, second, "shared.invalid. 0 IN A 192.0.2.1"}, 0, false},
		{"loop", []string{first, "mid.invalid. 1 IN CNAME TEST.INVALID."}, 0, true},
		{"deep", []string{first, second, "shared.invalid. 1 IN CNAME other.invalid."}, 0, true},
		{"mixed", []string{first, "test.invalid. 1 IN AAAA 2001:db8::1"}, 0, true},
		{"ambiguous", []string{first, "test.invalid. 1 IN CNAME other.invalid."}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, c := cnameFixture(t, true)
			q := new(mdns.Msg).SetQuestion("test.invalid.", mdns.TypeA)
			m := cnameReply(q, tc.rows...)
			m.Extra = []mdns.RR{cnameReply(q, last).Answer[0]}
			w := new(capturingDNSWriter)
			if !h.rewriteHijackAnswer(w, q, m, c.name, c) {
				if !tc.fail || w.response.Rcode != mdns.RcodeServerFailure {
					t.Fatal(w.response)
				}
				return
			}
			wire, err := m.Pack()
			var got mdns.Msg
			if tc.fail || err != nil || got.Unpack(wire) != nil || len(got.Answer) != 1 || got.Answer[0].Header().Name != q.Question[0].Name || got.Answer[0].Header().Ttl != tc.ttl || got.Answer[0].(*mdns.A).A.String() != "11.1.1.1" || got.AuthenticatedData || got.Authoritative || len(got.Extra)+len(got.Ns) != 0 {
				t.Fatal(m)
			}
		})
	}
}

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func mockChain(h *Handler, count *atomic.Int64, rcode int) {
	h.resolver = NewResolver(nil)
	h.resolver.SetOriginAgent("https://origin.invalid", "fixture")
	h.resolver.httpClient = &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		count.Add(1)
		wire, _ := io.ReadAll(r.Body)
		var q mdns.Msg
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		if rcode < 0 {
			return nil, context.DeadlineExceeded
		}
		row := last
		if q.Question[0].Qtype == mdns.TypeAAAA {
			row = "shared.invalid. 8 IN AAAA 2001:db8::1"
		}
		m := cnameReply(&q, first, second, row)
		m.Rcode = rcode
		if rcode != 0 {
			m.Answer = nil
		}
		wire, err := m.Pack()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(wire))}, err
	})}
}

func TestTargetPolicies(t *testing.T) {
	for _, mode := range []domain.Mode{domain.ModeNormal, domain.ModeBlock, domain.ModeSpecificIP, domain.ModeHijack, domain.ModeRoute} {
		r := domain.Rule{Mode: mode, Domain: "shared.invalid"}
		if mode == domain.ModeSpecificIP {
			r.SpecificIP = "192.0.2.9"
		}
		if mode == domain.ModeRoute {
			r.Route = &domain.RoutePolicy{DestinationIP: "192.0.2.9", Protocol: "tcp"}
		}
		h, c := cnameFixture(t, true, r)
		mockChain(h, new(atomic.Int64), 0)
		for _, typ := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeCNAME} {
			w := new(capturingDNSWriter)
			h.handleHijack(w, new(mdns.Msg).SetQuestion("test.invalid.", typ), c.name, "gaming", c)
			m := w.response
			if mode == domain.ModeBlock {
				if m.Rcode != mdns.RcodeRefused {
					t.Fatal(m)
				}
				continue
			}
			if m.Rcode != 0 || (typ == mdns.TypeCNAME && len(m.Answer) != 0) || (typ != mdns.TypeCNAME && (len(m.Answer) != 1 || m.Answer[0].Header().Name != "test.invalid." || m.Answer[0].Header().Rrtype != typ)) {
				t.Fatal(mode, m)
			}
			if direct, ok, _ := h.domains.Lookup("SHARED.invalid.", "gaming"); !ok || direct.Mode != mode {
				t.Fatal(direct)
			}
		}
	}
}
func TestOriginStatus(t *testing.T) {
	for _, code := range []int{-1, mdns.RcodeNameError, mdns.RcodeServerFailure} {
		h, c := cnameFixture(t, true)
		mockChain(h, new(atomic.Int64), code)
		w := new(capturingDNSWriter)
		h.handleHijack(w, new(mdns.Msg).SetQuestion("test.invalid.", mdns.TypeA), c.name, "gaming", c)
		if code < 0 {
			code = mdns.RcodeServerFailure
		}
		if w.response.Rcode != code || len(w.response.Answer) != 0 || len(h.bindings.items) != 0 {
			t.Fatal(w.response)
		}
	}
}

func TestCNAMEWorkload(t *testing.T) {
	if testing.Short() {
		t.Skip("load")
	}
	const sessions = 1000
	const repeats = 10
	for _, on := range []bool{false, true} {
		h, c := cnameFixture(t, on)
		var calls, misses atomic.Int64
		mockChain(h, &calls, 0)
		h.SelectEdge = func(context.Context, []byte) (string, error) { misses.Add(1); return "a", nil }
		times := make([]time.Duration, sessions*repeats)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range sessions {
			wg.Add(1)
			go func() {
				defer wg.Done()
				local := c
				local.grant.EntitlementID = fmt.Sprint(i)
				<-start
				for j := range repeats {
					typ := []uint16{mdns.TypeA, mdns.TypeAAAA}[j%2]
					w := new(capturingDNSWriter)
					q := new(mdns.Msg).SetQuestion("test.invalid.", typ)
					now := time.Now()
					h.handleHijack(w, q, local.name, "gaming", local)
					times[i*repeats+j] = time.Since(now)
					if w.response.Rcode != 0 || len(w.response.Answer) == 0 || on && len(w.response.Answer) != 1 || !on && len(w.response.Answer) != 3 {
						t.Error(w.response)
						return
					}
				}
			}()
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		now := time.Now()
		close(start)
		wg.Wait()
		elapsed := time.Since(now)
		runtime.ReadMemStats(&after)
		slices.Sort(times)
		var total time.Duration
		for _, v := range times {
			total += v
		}
		n := len(times)
		if calls.Load() != int64(n) || len(h.bindings.items) != sessions {
			t.Fatal(calls.Load(), len(h.bindings.items))
		}
		t.Logf("enabled=%t mean=%s p50=%s p95=%s p99=%s qps=%.0f bytes/query=%d hits=%.2f%% upstream=%d", on, total/time.Duration(n), times[n/2], times[n*95/100], times[n*99/100], float64(n)/elapsed.Seconds(), (after.TotalAlloc-before.TotalAlloc)/uint64(n), 100*(1-float64(misses.Load())/float64(n)), calls.Load())
	}
}

func TestSessionAliasIsolation(t *testing.T) {
	rules := []domain.Rule{{Domain: "test.invalid", Mode: domain.ModeHijack}, {Domain: "*.invalid", Mode: domain.ModeNormal}}
	h, c := cnameFixture(t, true, rules...)
	other, _ := cnameFixture(t, true, rules...)
	var calls atomic.Int64
	for _, server := range []*Handler{h, other} {
		mockChain(server, &calls, 0)
		server.entitlements = entitlement.NewStore(time.Minute)
		server.entitlements.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
			{EntitlementID: "a", ClientIP: "192.0.2.1", ConnectionMode: "gaming", RemainingBytes: 100, DataLimitBytes: 100, ExpiresAt: time.Now().Add(time.Hour)},
			{EntitlementID: "b", ClientIP: "192.0.2.2", ConnectionMode: "developer", RemainingBytes: 100, DataLimitBytes: 100, ExpiresAt: time.Now().Add(time.Hour)},
		}})
	}
	query := func(server *Handler, user int, name string, typ uint16) *mdns.Msg {
		w := &memoryDNSWriter{clientIP: net.IPv4(192, 0, 2, byte(user))}
		server.ServeDNS(w, new(mdns.Msg).SetQuestion(name, typ))
		return w.response
	}
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			user := 1 + i%2
			server := []*Handler{h, other}[i/2%2]
			typ := []uint16{mdns.TypeA, mdns.TypeAAAA}[i/4%2]
			m := query(server, user, "test.invalid.", typ)
			if m.Rcode != 0 || len(m.Answer) != 1 || m.Answer[0].Header().Name != "test.invalid." {
				t.Error(m)
				return
			}
			if typ == mdns.TypeA && m.Answer[0].(*mdns.A).A.String() != fmt.Sprintf("11.1.1.%d", user) || typ == mdns.TypeAAAA && m.Answer[0].(*mdns.AAAA).AAAA.String() != fmt.Sprintf("2600:abcd::%d", user) {
				t.Error(m)
			}
		}()
	}
	wg.Wait()
	// A fresh direct request must use normal resolution, even after both
	// controllers synthesized an answer for the alias.
	h.resolver.httpClient.Transport = fixtureTransport(func(r *http.Request) (*http.Response, error) {
		wire, _ := io.ReadAll(r.Body)
		var q mdns.Msg
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		wire, err := cnameReply(&q, last).Pack()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(wire))}, err
	})
	if m := query(h, 1, "shared.invalid.", mdns.TypeA); len(m.Answer) != 1 || m.Answer[0].(*mdns.A).A.String() != "192.0.2.8" {
		t.Fatal(m)
	}
	c.settings.Revision++
	rules[0].Mode = domain.ModeBlock
	if err := h.domains.Publish(rules, nil, "selective", c.settings); err != nil {
		t.Fatal(err)
	}
	if m := query(h, 1, "test.invalid.", mdns.TypeA); m.Rcode != mdns.RcodeRefused {
		t.Fatal(m)
	}
	other.entitlements.Replace(entitlement.Snapshot{})
	if m := query(other, 1, "test.invalid.", mdns.TypeA); m.Rcode != mdns.RcodeRefused {
		t.Fatal(m)
	}
}

func TestDynamicAliasCacheAndFailover(t *testing.T) {
	h, c := cnameFixture(t, true)
	if err := h.domains.Publish(nil, nil, "hijack_all", c.settings); err != nil {
		t.Fatal(err)
	}
	mockChain(h, new(atomic.Int64), 0)
	h.bindings.items = make(map[bindingKey]binding)
	for i := range 8192 {
		h.bindings.items[bindingKey{entitlement: fmt.Sprint(i)}] = binding{}
	}
	expect := func(typ uint16, ip string) {
		w := new(capturingDNSWriter)
		h.handleGaming(w, new(mdns.Msg).SetQuestion("test.invalid.", typ), c)
		m := w.response
		if m.Rcode != 0 || len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 3 || m.Answer[0].Header().Name != "test.invalid." {
			t.Fatal(m)
		}
		if typ == mdns.TypeA && m.Answer[0].(*mdns.A).A.String() != ip || typ == mdns.TypeAAAA && m.Answer[0].(*mdns.AAAA).AAAA.String() != ip {
			t.Fatal(m)
		}
	}
	expect(mdns.TypeA, "11.1.1.1")
	if len(h.bindings.items) != 1 {
		t.Fatal("cache did not reset")
	}
	agents := h.agents.List()
	h.agents.ReplaceSnapshot(agents[1:])
	h.SelectEdge = func(context.Context, []byte) (string, error) { return "b", nil }
	expect(mdns.TypeAAAA, "2600:abcd::2")
	h.agents.ReplaceSnapshot(agents)
	h.SelectEdge = func(context.Context, []byte) (string, error) { return "", context.DeadlineExceeded }
	expect(mdns.TypeA, "11.1.1.2")
}

func TestDynamicTXTDoesNotCacheAlias(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		h, c := cnameFixture(t, enabled)
		h.resolver = NewResolver(nil)
		h.resolver.SetOriginAgent("https://origin.invalid", "fixture")
		h.resolver.httpClient = &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			wire, _ := io.ReadAll(r.Body)
			var q mdns.Msg
			if err := q.Unpack(wire); err != nil {
				return nil, err
			}
			m := cnameReply(&q, first, `mid.invalid. 60 IN TXT "upstream"`)
			m.Extra = []mdns.RR{m.Answer[0]}
			wire, err := m.Pack()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(wire))}, err
		})}
		w := new(capturingDNSWriter)
		h.handleGaming(w, new(mdns.Msg).SetQuestion("test.invalid.", mdns.TypeTXT), c)
		m := w.response
		if m.Rcode != 0 || m.AuthenticatedData || (enabled && (len(m.Answer)+len(m.Extra) != 0 || m.Authoritative)) || (!enabled && len(m.Answer) != 2) {
			t.Fatal(enabled, m)
		}
	}
}

func TestAliasInvalidatedDuringResolution(t *testing.T) {
	for _, change := range []string{"disconnect", "policy", "stale"} {
		t.Run(change, func(t *testing.T) {
			h, c := cnameFixture(t, true, domain.Rule{Domain: "test.invalid", Mode: domain.ModeHijack})
			mockChain(h, new(atomic.Int64), 0)
			h.entitlements = entitlement.NewStore(time.Minute)
			c.grant.ExpiresAt = time.Now().Add(time.Hour)
			c.grant.UnlimitedBandwidth = true
			h.entitlements.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{c.grant}})
			query := func() *mdns.Msg {
				w := &memoryDNSWriter{clientIP: net.ParseIP(c.grant.ClientIP)}
				h.ServeDNS(w, new(mdns.Msg).SetQuestion("test.invalid.", mdns.TypeA))
				return w.response
			}
			if m := query(); len(m.Answer) != 1 {
				t.Fatal(m)
			}
			upstream := h.resolver.httpClient.Transport
			h.resolver.httpClient.Transport = fixtureTransport(func(r *http.Request) (*http.Response, error) {
				switch change {
				case "disconnect":
					h.entitlements.Replace(entitlement.Snapshot{})
				case "policy":
					next := c.settings
					next.Revision++
					if err := h.domains.Publish([]domain.Rule{{Domain: "test.invalid", Mode: domain.ModeBlock}}, nil, "selective", next); err != nil {
						t.Fatal(err)
					}
				case "stale":
					h.policiesAvailable = func() bool { return false }
				}
				return upstream.RoundTrip(r)
			})
			if m := query(); m.Rcode != mdns.RcodeServerFailure || len(m.Answer) != 0 {
				t.Fatal(m)
			}
		})
	}
}
