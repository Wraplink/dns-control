package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
)

type hopContextKey struct{}

const MaxParentHops = 4

// WithParentHopCount propagates the verified HTTP DNS hop count.
func WithParentHopCount(ctx context.Context, hops int) context.Context {
	return context.WithValue(ctx, hopContextKey{}, hops)
}

func parentHopCount(ctx context.Context) int {
	hops, _ := ctx.Value(hopContextKey{}).(int)
	return hops
}

type Resolver struct {
	client           *mdns.Client
	upstreams        []string
	parentURL        string
	parentToken      string
	originAgentURL   string
	originAgentToken string
	originPool       edgePool
	gamingPool       edgePool
	httpClient       *http.Client
}

type edgePool struct {
	endpoints  []string
	next       atomic.Uint64
	mu         sync.Mutex
	retryAfter map[string]time.Time
}

func (p *edgePool) configure(endpoints []string) {
	p.endpoints = nil
	seen := make(map[string]bool)
	for _, endpoint := range endpoints {
		endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
		if endpoint != "" && !seen[endpoint] {
			p.endpoints = append(p.endpoints, endpoint)
			seen[endpoint] = true
		}
	}
}

func NewResolver(upstreams []string) *Resolver {
	return &Resolver{
		client: &mdns.Client{
			Timeout: 5 * time.Second,
		},
		upstreams:  append([]string(nil), upstreams...),
		httpClient: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// SetParent configures an authenticated upstream DNS Control over HTTPS.
// Parent resolution is used only when all local DNS upstreams fail.
func (r *Resolver) SetParent(url, token string) {
	r.parentURL = strings.TrimRight(strings.TrimSpace(url), "/")
	r.parentToken = token
}

// SetOriginAgent enables authenticated agent-based DNS resolution for origin
// management lookups and ordinary client queries that are not overridden by a
// managed domain policy. When configured, the configured pool is the sole upstream.
func (r *Resolver) SetOriginAgent(url, token string) {
	r.originAgentURL = strings.TrimSpace(url)
	r.originPool.configure(strings.Split(url, ","))
	r.originAgentToken = token
}

// ResolveOrigin resolves an unmodified upstream answer, never a managed DNS
// policy. When enabled, agent resolution is authoritative: errors and NXDOMAIN
// are returned without falling back to a different network vantage point.
func (r *Resolver) ResolveOrigin(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	if r.originAgentURL == "" {
		return r.ResolveContext(ctx, req)
	}
	return r.resolvePool(ctx, req, &r.originPool)
}

// resolveEdge sends a DNS wire request to one authenticated edge.
func (r *Resolver) resolveEdge(ctx context.Context, req *mdns.Msg, endpoint string) (*mdns.Msg, error) {
	if req == nil || len(req.Question) != 1 {
		return nil, fmt.Errorf("origin DNS request must have one question")
	}
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/api/v1/dns/resolve", bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Authorization", "Bearer "+r.originAgentToken)
	response, err := r.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("agent origin DNS request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agent origin DNS returned HTTP %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(payload) > 65536 {
		return nil, fmt.Errorf("invalid agent DNS response size")
	}
	var result mdns.Msg
	if err := result.Unpack(payload); err != nil {
		return nil, err
	}
	if !result.Response || result.Id != req.Id || len(result.Question) != 1 || result.Question[0] != req.Question[0] {
		return nil, fmt.Errorf("agent origin DNS response does not match question")
	}
	return &result, nil
}

// SetGamingEdges configures trusted edge endpoints before serving requests.
func (r *Resolver) SetGamingEdges(endpoints []string, token string) {
	r.originAgentToken = token
	r.gamingPool.configure(endpoints)
}

// ResolveGaming never falls back to local or parent DNS.
func (r *Resolver) ResolveGaming(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	pool := &r.gamingPool
	if len(pool.endpoints) == 0 {
		pool = &r.originPool
	}
	return r.resolvePool(ctx, req, pool)
}

func (r *Resolver) resolvePool(ctx context.Context, req *mdns.Msg, pool *edgePool) (*mdns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	endpoints := pool.endpoints
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("no configured origin DNS edge")
	}
	// Prefer recently responsive edges, but probe all if every edge is cooling down.
	pool.mu.Lock()
	healthy := make([]string, 0, len(endpoints))
	now := time.Now()
	for _, endpoint := range endpoints {
		if !now.Before(pool.retryAfter[endpoint]) {
			healthy = append(healthy, endpoint)
		}
	}
	pool.mu.Unlock()
	if len(healthy) > 0 {
		endpoints = healthy
	}
	start := int((pool.next.Add(1) - 1) % uint64(len(endpoints)))
	if preferred, ok := ctx.Value(preferredOrigin{}).(net.IP); ok {
		for i, endpoint := range endpoints {
			u, err := url.Parse(endpoint)
			if err == nil && u.Scheme == "https" && preferred.Equal(net.ParseIP(u.Hostname())) {
				start = i
				break
			}
		}
	}
	var lastErr error
	for i := range endpoints {
		endpoint := endpoints[(start+i)%len(endpoints)]
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attempt := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(endpoints)-i))
		}
		resp, err := r.resolveEdge(attempt, req, endpoint)
		cancel()
		if err == nil && resp.Rcode != mdns.RcodeServerFailure && resp.Rcode != mdns.RcodeRefused {
			pool.mu.Lock()
			delete(pool.retryAfter, endpoint)
			if p, ok := ctx.Value(probeKey{}).(*probeWriter); ok {
				for index, configured := range pool.endpoints {
					if endpoint == configured {
						p.fields["resolver_index"] = index
						break
					}
				}
				p.fields["resolver_pool"] = "origin"
				if pool == &r.gamingPool {
					p.fields["resolver_pool"] = "gaming"
				}
			}
			pool.mu.Unlock()
			return resp, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("origin DNS returned rcode %d", resp.Rcode)
		}
		if ctx.Err() == nil {
			pool.mu.Lock()
			if pool.retryAfter == nil {
				pool.retryAfter = make(map[string]time.Time)
			}
			pool.retryAfter[endpoint] = time.Now().Add(10 * time.Second)
			pool.mu.Unlock()
		}
	}
	return nil, fmt.Errorf("no available origin DNS edge: %w", lastErr)
}

func (r *Resolver) resolveParent(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	hops := parentHopCount(ctx)
	if hops >= MaxParentHops {
		return nil, fmt.Errorf("parent DNS maximum hop count exceeded")
	}
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.parentURL+"/api/v1/dns/resolve", bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Authorization", "Bearer "+r.parentToken)
	request.Header.Set("X-Wraplink-DNS-Hop", fmt.Sprint(hops+1))
	response, err := r.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("parent resolver returned HTTP %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	if err != nil {
		return nil, err
	}
	var result mdns.Msg
	if err := result.Unpack(payload); err != nil {
		return nil, err
	}
	if result.Id != req.Id || !result.Response {
		return nil, fmt.Errorf("parent DNS response does not match request")
	}
	return &result, nil
}

func (r *Resolver) Resolve(req *mdns.Msg) (*mdns.Msg, error) {
	return r.ResolveContext(context.Background(), req)
}

func (r *Resolver) ResolveContext(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	// The DNS handler applies managed domain policies and client entitlements
	// before reaching this fallback resolver. Keep the agent pool as the sole
	// upstream when configured; never bypass it on transport failures.
	if r.originAgentURL != "" {
		return r.ResolveOrigin(ctx, req)
	}
	if req == nil {
		return nil, fmt.Errorf("nil DNS request")
	}

	if len(req.Question) == 0 {
		return nil, fmt.Errorf("DNS request has no questions")
	}

	if len(r.upstreams) == 0 && r.parentURL == "" {
		return nil, fmt.Errorf("no upstream DNS servers configured")
	}

	var lastErr error

	for index, upstream := range r.upstreams {
		resp, _, err := r.client.ExchangeContext(ctx, req, upstream)
		if err == nil && resp.Truncated {
			tcp := *r.client
			tcp.Net = "tcp"
			resp, _, err = tcp.ExchangeContext(ctx, req, upstream)
		}

		if err == nil {
			if p, ok := ctx.Value(probeKey{}).(*probeWriter); ok {
				p.fields["resolver_pool"] = "upstream"
				p.fields["resolver_index"] = index
			}
			return resp, nil
		}

		lastErr = err

		log.Printf(
			"dns: upstream %s failed: %v",
			upstream,
			err,
		)
	}

	if r.parentURL != "" {
		response, err := r.resolveParent(ctx, req)
		if err == nil {
			return response, nil
		}
		return nil, fmt.Errorf("parent DNS resolution failed: %w", err)
	}
	return nil, fmt.Errorf("all upstream DNS servers failed: %w", lastErr)
}
