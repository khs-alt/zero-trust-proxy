package policy

import (
	"net"
	"net/http"
	"time"
)

type Decision int

const (
	Allow Decision = iota
	Deny
	Log // allow but flag for extra logging
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "ALLOW"
	case Deny:
		return "DENY"
	case Log:
		return "LOG"
	default:
		return "UNKNOWN"
	}
}

// PolicyInput is gathered by PIP and evaluated by PDP.
type PolicyInput struct {
	// Network layer
	SourceIP      string
	DestinationIP string
	DestPort      int

	// TLS layer
	SNI          string
	TLSVersion   uint16
	ALPNProtocol string

	// HTTP layer
	Method        string
	Host          string
	Path          string
	Headers       http.Header
	ContentType   string
	ContentLength int64

	Timestamp time.Time
}

// Rule defines a single policy rule loaded from config.
type Rule struct {
	Name       string         `yaml:"name"`
	Action     string         `yaml:"action"`   // "allow", "deny", "log"
	Priority   int            `yaml:"priority"` // lower = higher priority
	Conditions RuleConditions `yaml:"conditions"`
}

type RuleConditions struct {
	SourceCIDRs      []string          `yaml:"source_cidrs"`      // CIDR
	DestinationCIDRs []string          `yaml:"destination_cidrs"` // CIDR
	DestPorts        []int             `yaml:"dest_ports"`
	SNIs             []string          `yaml:"snis"`    // glob
	Hosts            []string          `yaml:"hosts"`   // glob
	Paths            []string          `yaml:"paths"`   // glob
	Methods          []string          `yaml:"methods"` // exact
	Headers          map[string]string `yaml:"headers"` // key=glob pattern

	// pre-parse
	SourceNetworks      []*net.IPNet `yaml:"-"`
	DestinationNetworks []*net.IPNet `yaml:"-"`
}

func (r *Rule) PreParseCIDR() {
	r.Conditions.SourceNetworks = parseCIDRs(r.Conditions.SourceCIDRs)
	r.Conditions.DestinationNetworks = parseCIDRs(r.Conditions.DestinationCIDRs)
}

func parseCIDRs(cidrs []string) []*net.IPNet {
	var result []*net.IPNet
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		result = append(result, network)
	}
	return result
}
