package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

type CertCache struct {
	ca    *CA
	cache sync.Map // map[string]*cachedCert
	ttl   time.Duration
}

type cachedCert struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

func NewCertCache(ca *CA, ttl time.Duration) *CertCache {
	return &CertCache{ca: ca, ttl: ttl}
}

// GetOrCreate returns a cached TLS certificate for the hostname,
// generating and CA-signing a new one if needed.
func (c *CertCache) GetOrCreate(hostname string) (*tls.Certificate, error) {
	if val, ok := c.cache.Load(hostname); ok {
		cc := val.(*cachedCert)
		if time.Now().Before(cc.expiresAt) {
			return cc.cert, nil
		}
		c.cache.Delete(hostname)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if ip := net.ParseIP(hostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{hostname}
	}

	leafDER, err := x509.CreateCertificate(
		rand.Reader, template, c.ca.Certificate, &leafKey.PublicKey, c.ca.PrivateKey,
	)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{leafDER, c.ca.Certificate.Raw},
		PrivateKey:  leafKey,
	}
	tlsCert.Leaf, _ = x509.ParseCertificate(leafDER)

	c.cache.Store(hostname, &cachedCert{
		cert:      tlsCert,
		expiresAt: time.Now().Add(c.ttl),
	})

	return tlsCert, nil
}
