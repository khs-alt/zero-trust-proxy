package policy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type policyFile struct {
	Rules []Rule `yaml:"rules"`
}

// LoadRules loads policy rules from a YAML file.
func LoadRules(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}

	var pf policyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}

	for i := range pf.Rules {
		err := validateRule(&pf.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("invalid rule format: %w", err)
		}
	}

	return pf.Rules, nil
}

func validateRule(r *Rule) error {
	if r.Name == "" {
		return errors.New("name is required")
	}

	switch strings.ToLower(r.Action) {
	case "allow", "deny", "log":
	default:
		return fmt.Errorf("unknown action %q (want allow/deny/log)", r.Action)
	}
	c := &r.Conditions
	for _, cidr := range c.SourceCIDRs {
		err := validateCIDR(cidr)
		if err != nil {
			return fmt.Errorf("source_ips: %w", err)
		}
	}
	for _, cidr := range c.DestinationCIDRs {
		err := validateCIDR(cidr)
		if err != nil {
			return fmt.Errorf("destination_ips: %w", err)
		}
	}
	for _, port := range c.DestPorts {
		if !(port >= 1 && port <= 65535) {
			return fmt.Errorf("dest_ports: invalid port %d", port)
		}
	}
	for _, sni := range c.SNIs {
		if _, err := filepath.Match(sni, ""); err != nil {
			return fmt.Errorf("snis: invalid glob %q: %w", sni, err)
		}
		if len(sni) > 253 {
			return fmt.Errorf("snis: %q exceeds DNS hostname length limit (253)", sni)
		}
	}
	for _, host := range c.Hosts {
		if _, err := filepath.Match(host, ""); err != nil {
			return fmt.Errorf("hosts: invalid glob %q: %w", host, err)
		}
	}
	for _, p := range c.Paths {
		if _, err := filepath.Match(p, ""); err != nil {
			return fmt.Errorf("paths: invalid glob %q: %w", p, err)
		}
	}
	for i, m := range c.Methods {
		upper := strings.ToUpper(m)
		if !validMethods[upper] {
			return fmt.Errorf("methods: unknown %q", m)
		}
		c.Methods[i] = upper
	}
	for k, pat := range c.Headers {
		if _, err := filepath.Match(pat, ""); err != nil {
			return fmt.Errorf("headers[%s]: invalid glob %q: %w", k, pat, err)
		}
	}

	return nil
}

var validMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodDelete:  true,
	http.MethodPatch:   true,
	http.MethodHead:    true,
	http.MethodOptions: true,
	http.MethodConnect: true,
	http.MethodTrace:   true,
}

func validateCIDR(s string) error {
	_, _, err := net.ParseCIDR(s)
	if err != nil {
		return err
	}
	return nil
}

// ParseDecision converts a string to a Decision.
func ParseDecision(s string) Decision {
	switch strings.ToLower(s) {
	case "allow":
		return Allow
	case "deny":
		return Deny
	case "log":
		return Log
	default:
		return Deny
	}
}
