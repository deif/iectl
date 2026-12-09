package trust

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
)

func verifyOptions(cs tls.ConnectionState, host string) x509.VerifyOptions {
	name, _ := splitAuthority(host)
	if ip, err := netip.ParseAddr(name); err == nil {
		// A zone selects the local route; it is not part of the IP SAN.
		name = ip.WithZone("").String()
	}
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	return x509.VerifyOptions{DNSName: name, Intermediates: intermediates}
}
