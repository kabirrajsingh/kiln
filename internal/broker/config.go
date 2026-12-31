package broker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultListenPort        = 80
	DefaultCASDir            = "/var/lib/virtax/services/host/kiln-host/cas"
	DefaultProvenanceLimit   = 5000
	DefaultMaxCASObjectBytes = 128 << 20 // 128 MiB
	DefaultMaxProxyBodyBytes = 64 << 20  // 64 MiB
	DefaultProxyTimeoutSec   = 60
)

// UpstreamConfig defines one upstream registry or API exposed through /v1/proxy/<name>/.
type UpstreamConfig struct {
	BaseURL         string   `json:"base_url"`
	SecretEnv       string   `json:"secret_env"`
	AuthHeader      string   `json:"auth_header"`
	AuthPrefix      string   `json:"auth_prefix"`
	AllowedMethods  []string `json:"allowed_methods"`
	AllowedPrefixes []string `json:"allowed_prefixes"`
	Cacheable       bool     `json:"cacheable"`
}

// Config configures the kiln-host broker HTTP server.
type Config struct {
	ListenPort        int                       `json:"listen_port"`
	Upstreams         map[string]UpstreamConfig `json:"upstreams"`
	CASDir            string                    `json:"cas_dir"`
	ProvenanceLimit   int                       `json:"provenance_limit"`
	MaxCASObjectBytes int64                     `json:"max_cas_object_bytes"`
	MaxProxyBodyBytes int64                     `json:"max_proxy_body_bytes"`
	ProxyTimeoutSec   int                       `json:"proxy_timeout_sec"`
}

func defaultCASDir() string {
	if d := strings.TrimSpace(os.Getenv("VIRTAX_DATA")); d != "" {
		return filepath.Join(d, "cas")
	}
	return DefaultCASDir
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig() *Config {
	return &Config{
		ListenPort:        DefaultListenPort,
		Upstreams:         make(map[string]UpstreamConfig),
		CASDir:            defaultCASDir(),
		ProvenanceLimit:   DefaultProvenanceLimit,
		MaxCASObjectBytes: DefaultMaxCASObjectBytes,
		MaxProxyBodyBytes: DefaultMaxProxyBodyBytes,
		ProxyTimeoutSec:   DefaultProxyTimeoutSec,
	}
}

// LoadConfig reads a JSON configuration file and applies defaults.
// An empty path, empty file, or "null" file returns DefaultConfig.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	cfg.applyDefaults()
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.ListenPort <= 0 {
		c.ListenPort = DefaultListenPort
	}
	if c.Upstreams == nil {
		c.Upstreams = make(map[string]UpstreamConfig)
	}
	if strings.TrimSpace(c.CASDir) == "" {
		c.CASDir = defaultCASDir()
	}
	if c.ProvenanceLimit <= 0 {
		c.ProvenanceLimit = DefaultProvenanceLimit
	}
	if c.MaxCASObjectBytes <= 0 {
		c.MaxCASObjectBytes = DefaultMaxCASObjectBytes
	}
	if c.MaxProxyBodyBytes <= 0 {
		c.MaxProxyBodyBytes = DefaultMaxProxyBodyBytes
	}
	if c.ProxyTimeoutSec <= 0 {
		c.ProxyTimeoutSec = DefaultProxyTimeoutSec
	}

	for name, u := range c.Upstreams {
		u.BaseURL = strings.TrimRight(strings.TrimSpace(u.BaseURL), "/")
		if strings.TrimSpace(u.AuthHeader) == "" {
			u.AuthHeader = "Authorization"
			if u.AuthPrefix == "" {
				u.AuthPrefix = "Bearer "
			}
		}
		for i, m := range u.AllowedMethods {
			u.AllowedMethods[i] = strings.ToUpper(strings.TrimSpace(m))
		}
		c.Upstreams[name] = u
	}
}
