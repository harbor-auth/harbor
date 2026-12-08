// Package transporttls configures TLS for Harbor's controlled service links.
package transporttls

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// RequireHybrid pins TLS 1.3 and its standardized X25519 + ML-KEM-768 group.
// The caller's certificate and hostname verification policy remains in effect.
func RequireHybrid(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
}

// PrivateRoots loads a PEM trust bundle for a private TLS service.
func PrivateRoots(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("private CA bundle has no certificates")
	}
	return roots, nil
}
