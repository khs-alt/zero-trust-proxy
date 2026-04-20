package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	TUN    TUNConfig    `yaml:"tun"`
	CA     CAConfig     `yaml:"ca"`
	Policy PolicyConfig `yaml:"policy"`
	Log    LogConfig    `yaml:"log"`
	Proxy  ProxyConfig  `yaml:"proxy"`
}

type TUNConfig struct {
	IP   string `yaml:"ip"`   // e.g., "10.0.0.1"
	Name string `yaml:"name"` // optional fixed device name, e.g., "ztun0"
	MTU  int    `yaml:"mtu"`  // e.g., 1500
}

type CAConfig struct {
	CertPath     string `yaml:"cert_path"`
	KeyPath      string `yaml:"key_path"`
	AutoGenerate bool   `yaml:"auto_generate"`
}

type PolicyConfig struct {
	RulesPath     string `yaml:"rules_path"`
	DefaultAction string `yaml:"default_action"` // "allow" or "deny"
}

type LogConfig struct {
	Level  string `yaml:"level"`  // "debug", "info", "warn", "error"
	Format string `yaml:"format"` // "text" or "json"
}

type ProxyConfig struct {
	Mode           string `yaml:"mode"`            // "tun" or "local" (default: local)
	ListenAddr     string `yaml:"listen_addr"`     // local mode: e.g., ":8080"
	ConnectTimeout string `yaml:"connect_timeout"` // e.g., "10s"
	CertCacheTTL   string `yaml:"cert_cache_ttl"`  // e.g., "1h"
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

func Defaults() *Config {
	return &Config{
		TUN: TUNConfig{IP: "10.0.0.1", MTU: 1500},
		CA: CAConfig{
			CertPath:     "/tmp/ztproxy-certs/ca.crt",
			KeyPath:      "/tmp/ztproxy-certs/ca.key",
			AutoGenerate: true,
		},
		Policy: PolicyConfig{
			RulesPath:     "./configs/policies.yaml",
			DefaultAction: "allow",
		},
		Log:   LogConfig{Level: "info", Format: "text"},
		Proxy: ProxyConfig{Mode: "local", ListenAddr: ":8080", ConnectTimeout: "10s", CertCacheTTL: "1h"},
	}
}
