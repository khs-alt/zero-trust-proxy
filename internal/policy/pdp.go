package policy

import (
	"net"
	"path/filepath"
	"sort"
	"strings"
)

// PDP (Policy Decision Point) evaluates rules against a request context.
type PDP struct {
	rules      []Rule
	defaultAct Decision
}

func NewPDP(rules []Rule, defaultAction Decision) *PDP {
	sorted := make([]Rule, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Priority < sorted[j].Priority
	})
	return &PDP{rules: sorted, defaultAct: defaultAction}
}

func (p *PDP) Evaluate(input PolicyInput) Decision {
	for _, rule := range p.rules {
		if matchRule(rule, input) {
			switch strings.ToLower(rule.Action) {
			case "allow":
				return Allow
			case "deny":
				return Deny
			case "log":
				return Log
			}
		}
	}
	return p.defaultAct
}

func matchRule(rule Rule, input PolicyInput) bool {
	c := rule.Conditions

	if len(c.SNIs) > 0 && !matchGlobs(c.SNIs, input.SNI) {
		return false
	}
	if len(c.Hosts) > 0 && !matchGlobs(c.Hosts, input.Host) {
		return false
	}
	if len(c.Paths) > 0 && !matchGlobs(c.Paths, input.Path) {
		return false
	}
	if len(c.Methods) > 0 && !containsStr(c.Methods, input.Method) {
		return false
	}
	if len(c.DestPorts) > 0 && !containsInt(c.DestPorts, input.DestPort) {
		return false
	}
	if len(c.SourceIPs) > 0 && !matchCIDRs(c.SourceIPs, input.SourceIP) {
		return false
	}
	if len(c.DestinationIPs) > 0 && !matchCIDRs(c.DestinationIPs, input.DestinationIP) {
		return false
	}
	for key, pattern := range c.Headers {
		vals := input.Headers.Values(key)
		if len(vals) == 0 {
			return false
		}
		matched := false
		for _, v := range vals {
			if ok, _ := filepath.Match(pattern, v); ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	return true
}

func matchGlobs(patterns []string, value string) bool {
	for _, p := range patterns {
		if matched, _ := filepath.Match(p, value); matched {
			return true
		}
	}
	return false
}

func matchCIDRs(cidrs []string, ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, cidr := range cidrs {
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

func containsStr(list []string, val string) bool {
	for _, s := range list {
		if strings.EqualFold(s, val) {
			return true
		}
	}
	return false
}

func containsInt(list []int, val int) bool {
	for _, n := range list {
		if n == val {
			return true
		}
	}
	return false
}
