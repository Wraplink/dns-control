package dns

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	mdns "github.com/miekg/dns"
)

func wireOrigin(t *testing.T, token string, answer func(*mdns.Msg) *mdns.Msg) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dns/resolve" || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		b, err := io.ReadAll(r.Body)
		var q mdns.Msg
		if err != nil || q.Unpack(b) != nil {
			w.WriteHeader(400)
			return
		}
		b, err = answer(&q).Pack()
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(b)
	}))
}
