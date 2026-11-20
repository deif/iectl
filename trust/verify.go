package trust

import (
	"crypto/tls"
	"crypto/x509"
	"net"
)

func verifyOptions(cs tls.ConnectionState, host string) x509.VerifyOptions {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	return x509.VerifyOptions{DNSName: name, Intermediates: intermediates}
}
