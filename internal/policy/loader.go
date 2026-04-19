package policy

import (
	"fmt"
	"os"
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

	return pf.Rules, nil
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
