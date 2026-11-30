package api

import (
	"encoding/json"
	"net/http"
	"strings"

	mdns "github.com/miekg/dns"
)

const originIPv4Path = "/api/v1/dns/origin-ipv4"

// resolveOriginIPv4 bypasses managed WrapLink policies. Keep it on the private management API.
func (h *Handler) resolveOriginIPv4(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.resolver == nil {
		http.Error(w, "resolver unavailable", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Domain)), ".")
	_, valid := mdns.IsDomainName(domain)
	if domain == "" || len(domain) > 253 || !valid {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
	answer, err := h.resolver.ResolveOrigin(r.Context(), msg)
	if err != nil || answer == nil || answer.Rcode != mdns.RcodeSuccess {
		http.Error(w, "origin resolution failed", http.StatusBadGateway)
		return
	}
	addresses := make([]string, 0, len(answer.Answer))
	seen := make(map[string]bool)
	for _, record := range answer.Answer {
		if a, ok := record.(*mdns.A); ok && a.A.To4() != nil {
			ip := a.A.To4().String()
			if !seen[ip] {
				addresses = append(addresses, ip)
				seen[ip] = true
			}
		}
	}
	if len(addresses) == 0 {
		http.Error(w, "no original IPv4 address", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Domain         string   `json:"domain"`
		DestinationIP  string   `json:"destination_ip"`
		DestinationIPs []string `json:"destination_ips"`
	}{domain, addresses[0], addresses})
}
