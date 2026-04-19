package policy

import (
	"net/http"
)

// PEP (Policy Enforcement Point) sits in the proxy pipeline.
type PEP struct {
	pip *PIP
	pdp *PDP
}

func NewPEP(pdp *PDP) *PEP {
	return &PEP{pip: &PIP{}, pdp: pdp}
}

// EvaluateHTTP checks policy for an HTTP request.
// srcAddr/dstAddr accept net.Addr, *net.TCPAddr, or string.
func (p *PEP) EvaluateHTTP(
	req *http.Request,
	srcAddr, dstAddr interface{},
	sni string,
	tlsVer uint16,
	alpn string,
) (Decision, RequestContext) {
	ctx := p.pip.BuildContext(req, srcAddr, dstAddr, sni, tlsVer, alpn)
	decision := p.pdp.Evaluate(ctx)
	return decision, ctx
}

// EvaluateConnection checks policy at connection level (before HTTP parsing).
func (p *PEP) EvaluateConnection(
	srcAddr, dstAddr interface{},
	sni string,
) (Decision, RequestContext) {
	ctx := p.pip.BuildContext(nil, srcAddr, dstAddr, sni, 0, "")
	decision := p.pdp.Evaluate(ctx)
	return decision, ctx
}
