package dns

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestOriginAndGamingPool(t *testing.T) {
	for _, gaming := range []bool{false, true} {
		t.Run(map[bool]string{false: "origin", true: "gaming"}[gaming], func(t *testing.T) {
			var calls [2]atomic.Int32
			var failed atomic.Bool
			makeServer := func(i int) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls[i].Add(1)
					if i == 0 && failed.Load() {
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
						return
					}
					wire, err := io.ReadAll(r.Body)
					var q mdns.Msg
					if err != nil || q.Unpack(wire) != nil {
						http.Error(w, "invalid query", http.StatusBadRequest)
						return
					}
					reply := new(mdns.Msg)
					reply.SetRcode(&q, mdns.RcodeNameError)
					data, _ := reply.Pack()
					_, _ = w.Write(data)
				}))
			}
			a, b := makeServer(0), makeServer(1)
			defer a.Close()
			defer b.Close()
			r := NewResolver(nil)
			resolve := r.ResolveOrigin
			if gaming {
				r.SetGamingEdges([]string{a.URL, b.URL}, "token")
				resolve = r.ResolveGaming
			} else {
				r.SetOriginAgent(a.URL+","+b.URL, "token")
			}
			q := new(mdns.Msg)
			q.SetQuestion("test.example.", mdns.TypeA)
			check := func() {
				t.Helper()
				resp, err := resolve(context.Background(), q)
				if err != nil || resp.Rcode != mdns.RcodeNameError {
					t.Fatalf("expected NXDOMAIN, got %v, %v", resp, err)
				}
			}
			check()
			check()
			if calls[0].Load() != 1 || calls[1].Load() != 1 {
				t.Fatal("expected round robin without retrying NXDOMAIN")
			}
			failed.Store(true)
			check()
			check()
			if calls[0].Load() != 2 || calls[1].Load() != 3 {
				t.Fatal("expected failover and cooldown")
			}
		})
	}
}
