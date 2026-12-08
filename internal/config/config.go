package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DNS     DNSConfig     `yaml:"dns"`
	API     APIConfig     `yaml:"api"`
	Agent   AgentConfig   `yaml:"agent"`
	Backend BackendConfig `yaml:"backend"`
	Node    NodeConfig    `yaml:"node"`
}

type DNSConfig struct {
	TLSListen            string   `yaml:"tls_listen"`
	TLSCertFile          string   `yaml:"tls_cert_file"`
	TLSKeyFile           string   `yaml:"tls_key_file"`
	Listen               string   `yaml:"listen"`
	Upstream             []string `yaml:"upstream"`
	TTL                  uint32   `yaml:"ttl"`
	AllowLoopbackQueries bool     `yaml:"allow_loopback_queries"`
	ParentURL            string   `yaml:"parent_url"`
	ParentToken          string   `yaml:"parent_token"`
	OriginAgentURL       string   `yaml:"origin_agent_url"`
	OriginAgentToken     string   `yaml:"origin_agent_token"`
	GamingEdgeURLs       []string `yaml:"gaming_edge_urls"`
}

type APIConfig struct {
	Listen          string `yaml:"listen"`
	OriginIPv4Token string `yaml:"origin_ipv4_token"`
}

type AgentConfig struct {
	Token             string        `yaml:"token"`
	LeaseDuration     time.Duration `yaml:"lease_duration"`
	OfflineAfter      time.Duration `yaml:"offline_after"`
	ReconcileInterval time.Duration `yaml:"reconcile_interval"`
}

type BackendConfig struct {
	URL                        string        `yaml:"url"`
	ControlKey                 string        `yaml:"control_key"`
	EntitlementRefreshInterval time.Duration `yaml:"entitlement_refresh_interval"`
	EntitlementMaxStale        time.Duration `yaml:"entitlement_max_stale"`
}

type NodeConfig struct {
	ID               string        `yaml:"id"`
	Region           string        `yaml:"region"`
	PublicDNS        []string      `yaml:"public_dns"`
	RegisterInterval time.Duration `yaml:"register_interval"`
}

func (c BackendConfig) Enabled() bool {
	return strings.TrimSpace(c.URL) != ""
}

func (c NodeConfig) Enabled() bool {
	return strings.TrimSpace(c.ID) != "" || len(c.PublicDNS) > 0
}

func Load(filename string) (Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", filename, err)
	}

	data = []byte(os.ExpandEnv(string(data)))

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", filename, err)
	}

	if raw, ok := os.LookupEnv("DNS_GAMING_EDGE_URLS"); ok && strings.TrimSpace(raw) != "" {
		cfg.DNS.GamingEdgeURLs = nil
		seen := make(map[string]bool)
		for _, endpoint := range strings.Split(raw, ",") {
			endpoint = strings.TrimSpace(endpoint)
			if endpoint == "" {
				return Config{}, fmt.Errorf("DNS_GAMING_EDGE_URLS contains an empty endpoint")
			}
			if !seen[endpoint] {
				cfg.DNS.GamingEdgeURLs = append(cfg.DNS.GamingEdgeURLs, endpoint)
				seen[endpoint] = true
			}
		}
	}

	cfg.Backend.URL = strings.TrimRight(strings.TrimSpace(cfg.Backend.URL), "/")
	cfg.Backend.ControlKey = strings.TrimSpace(cfg.Backend.ControlKey)
	cfg.Node.ID = strings.TrimSpace(cfg.Node.ID)
	cfg.Node.Region = strings.TrimSpace(cfg.Node.Region)

	if cfg.Agent.LeaseDuration == 0 {
		cfg.Agent.LeaseDuration = 30 * time.Second
	}
	if cfg.Agent.OfflineAfter == 0 {
		cfg.Agent.OfflineAfter = 45 * time.Second
	}
	if cfg.Agent.ReconcileInterval == 0 {
		cfg.Agent.ReconcileInterval = 5 * time.Second
	}
	if cfg.Backend.EntitlementRefreshInterval == 0 {
		cfg.Backend.EntitlementRefreshInterval = 10 * time.Second
	}
	if cfg.Backend.EntitlementMaxStale == 0 {
		cfg.Backend.EntitlementMaxStale = time.Minute
	}
	if cfg.Node.RegisterInterval == 0 {
		cfg.Node.RegisterInterval = 15 * time.Second
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if c.DNS.Listen == "" {
		return fmt.Errorf("dns.listen is required")
	}
	if c.DNS.TLSListen != "" || c.DNS.TLSCertFile != "" || c.DNS.TLSKeyFile != "" {
		if c.DNS.TLSListen == "" || c.DNS.TLSCertFile == "" || c.DNS.TLSKeyFile == "" {
			return fmt.Errorf("dns.tls_listen, dns.tls_cert_file and dns.tls_key_file must be configured together")
		}
		if _, port, err := net.SplitHostPort(c.DNS.TLSListen); err != nil || port == "" {
			return fmt.Errorf("dns.tls_listen must be a host:port address")
		}
	}
	for i, upstream := range c.DNS.Upstream {
		if upstream == "" {
			return fmt.Errorf("dns.upstream[%d] cannot be empty", i)
		}
	}
	if c.DNS.ParentURL != "" {
		u, err := url.Parse(c.DNS.ParentURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("dns.parent_url must be an HTTPS URL without credentials or query")
		}
		if len(c.DNS.ParentToken) < 32 {
			return fmt.Errorf("dns.parent_token must contain at least 32 characters")
		}
	}
	if c.DNS.OriginAgentURL != "" {
		endpoints := strings.Split(c.DNS.OriginAgentURL, ",")
		for _, endpoint := range endpoints {
			u, err := url.Parse(strings.TrimSpace(endpoint))
			if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || len(endpoints) > 1)) || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" {
				return fmt.Errorf("dns.origin_agent_url must contain comma-separated HTTPS origins without path, credentials or query (legacy single HTTP origin supported)")
			}
		}
		if len(endpoints) > 1 && len(c.DNS.OriginAgentToken) < 32 {
			return fmt.Errorf("origin DNS pool requires an origin agent token of at least 32 characters")
		}
		if c.DNS.OriginAgentToken != "" && len(c.DNS.OriginAgentToken) < 32 {
			return fmt.Errorf("dns.origin_agent_token must contain at least 32 characters")
		}
	} else if c.DNS.OriginAgentToken != "" && len(c.DNS.GamingEdgeURLs) == 0 {
		return fmt.Errorf("dns.origin_agent_token requires dns.origin_agent_url")
	}
	if len(c.DNS.GamingEdgeURLs) > 0 {
		if len(c.DNS.OriginAgentToken) < 32 {
			return fmt.Errorf("gaming edge DNS requires an origin agent token of at least 32 characters")
		}
		for _, endpoint := range c.DNS.GamingEdgeURLs {
			u, err := url.Parse(endpoint)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
				return fmt.Errorf("gaming edge URL must be an HTTPS origin")
			}
		}
	}
	if c.DNS.TTL == 0 {
		return fmt.Errorf("dns.ttl must be greater than zero")
	}
	if c.API.Listen == "" {
		return fmt.Errorf("api.listen is required")
	}
	if c.Agent.LeaseDuration <= 0 {
		return fmt.Errorf("agent.lease_duration must be greater than zero")
	}
	if c.Agent.OfflineAfter <= 0 {
		return fmt.Errorf("agent.offline_after must be greater than zero")
	}
	if c.Agent.OfflineAfter < c.Agent.LeaseDuration {
		return fmt.Errorf("agent.offline_after must be greater than or equal to lease_duration")
	}
	if c.Agent.ReconcileInterval <= 0 {
		return fmt.Errorf("agent.reconcile_interval must be greater than zero")
	}

	backendURL := strings.TrimSpace(c.Backend.URL)
	backendKey := strings.TrimSpace(c.Backend.ControlKey)
	if (backendURL == "") != (backendKey == "") {
		return fmt.Errorf("backend.url and backend.control_key must be configured together")
	}
	if backendURL != "" {
		if len(backendKey) < 32 {
			return fmt.Errorf("backend.control_key must contain at least 32 characters")
		}
		if c.Backend.EntitlementRefreshInterval <= 0 {
			return fmt.Errorf("backend.entitlement_refresh_interval must be greater than zero")
		}
		if c.Backend.EntitlementMaxStale < c.Backend.EntitlementRefreshInterval {
			return fmt.Errorf("backend.entitlement_max_stale must be greater than or equal to entitlement_refresh_interval")
		}
	}

	if c.Node.Enabled() {
		if backendURL == "" {
			return fmt.Errorf("node registration requires backend.url and backend.control_key")
		}
		if c.Node.ID == "" || len(c.Node.ID) > 128 {
			return fmt.Errorf("node.id is required and must contain at most 128 characters")
		}
		if len(c.Node.PublicDNS) == 0 {
			return fmt.Errorf("node.public_dns must contain at least one DNS IP address")
		}
		for i, address := range c.Node.PublicDNS {
			address = strings.TrimSpace(address)
			if address == "" || net.ParseIP(address) == nil {
				return fmt.Errorf("node.public_dns[%d] must be a valid IP address", i)
			}
		}
		if c.Node.RegisterInterval <= 0 {
			return fmt.Errorf("node.register_interval must be greater than zero")
		}
	}

	return nil
}
