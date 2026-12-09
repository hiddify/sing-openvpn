package openvpn

import (
	"crypto/x509"
	"strings"
)

// UntrustedPeerCertificateError is a server certificate the client does not trust: it does not
// chain to the certificate authority, or it is not one of the pinned peer fingerprints. It carries
// the certificate's SHA-256 fingerprint, so that a user who trusts the server anyway can pin it with
// a peer-fingerprint directive instead of the certificate authority, as OpenVPN 2.6 allows.
//
// It is returned inside ErrPeerCertificateVerification and ends the client as that does.
type UntrustedPeerCertificateError struct {
	// Fingerprint is the SHA-256 of the server's leaf certificate, in canonical lowercase hex.
	Fingerprint string
	// Pinned is true when the client pins peer fingerprints and this certificate is not one of them:
	// the server's certificate changed since it was pinned.
	Pinned bool
	// Cause is why the certificate is not trusted.
	Cause error
}

func (e *UntrustedPeerCertificateError) Error() string {
	return "peer certificate not trusted: " + e.Cause.Error() + "; to trust it: peer-fingerprint " + PeerFingerprintDirective(e.Fingerprint)
}

func (e *UntrustedPeerCertificateError) Unwrap() error {
	return e.Cause
}

// PeerFingerprintDirective writes a canonical fingerprint as OpenVPN's peer-fingerprint directive
// takes it: upper case byte pairs separated by colons.
func PeerFingerprintDirective(fingerprint string) string {
	upper := strings.ToUpper(fingerprint)
	var builder strings.Builder
	for i := 0; i+1 < len(upper); i += 2 {
		if i > 0 {
			builder.WriteByte(':')
		}
		builder.WriteString(upper[i : i+2])
	}
	return builder.String()
}

func untrustedPeerCertificate(peerCertificate *x509.Certificate, pinned bool, cause error) error {
	return &UntrustedPeerCertificateError{
		Fingerprint: computeCertificateFingerprint(peerCertificate.Raw),
		Pinned:      pinned,
		Cause:       cause,
	}
}
