package openvpn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func hServerFingerprint(t *testing.T, pki hTestPKI) string {
	t.Helper()
	block, _ := pem.Decode(pki.serverCrt)
	digest := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(digest[:])
}

// hDialTrust starts a client of the server at listenAddress with tlsOptions and returns the error it
// ended with, or nil once it is ready.
func hDialTrust(t *testing.T, listenAddress string, tlsOptions ClientTLSOptions) error {
	t.Helper()
	host, portString, err := net.SplitHostPort(listenAddress)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientOptions{
		Context: context.Background(),
		Mode:    ModeTLS,
		Transport: ClientTransportOptions{
			Remotes:  []Remote{{Host: host, Port: uint16(port), Protocol: "tcp"}},
			Protocol: "tcp",
		},
		TLS:            tlsOptions,
		Pull:           ClientPullOptions{Enabled: true},
		Authentication: ClientAuthenticationOptions{Username: "user", Password: "pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return client.WaitReady(ctx)
}

// A server certificate that does not chain to the profile's certificate authority ends the client
// with an error that carries its fingerprint; pinning that fingerprint instead of the certificate
// authority connects.
func TestH_UntrustedServerCertificateCarriesFingerprint(t *testing.T) {
	serverPKI := hNewTestPKI(t, "client")
	otherPKI := hNewTestPKI(t, "client")
	_, listenAddress := hStartTestServer(t, serverPKI, "tcp", map[string]string{"user": "pass"}, "none")
	fingerprint := hServerFingerprint(t, serverPKI)

	err := hDialTrust(t, listenAddress, ClientTLSOptions{CertificateAuthority: Material{Content: otherPKI.ca}})
	untrusted, isUntrusted := E.Cast[*UntrustedPeerCertificateError](err)
	if !isUntrusted {
		t.Fatalf("expected an untrusted certificate error, got %v", err)
	}
	if untrusted.Fingerprint != fingerprint || untrusted.Pinned {
		t.Fatalf("fingerprint %s pinned %v, expected %s not pinned", untrusted.Fingerprint, untrusted.Pinned, fingerprint)
	}
	if !E.IsMulti(err, ErrPeerCertificateVerification) {
		t.Fatalf("expected it inside ErrPeerCertificateVerification: %v", err)
	}
	if !strings.Contains(err.Error(), "peer-fingerprint "+PeerFingerprintDirective(fingerprint)) {
		t.Fatalf("expected the directive in %q", err.Error())
	}

	err = hDialTrust(t, listenAddress, ClientTLSOptions{PeerFingerprint: []string{fingerprint}})
	if err != nil {
		t.Fatalf("pinned fingerprint: %v", err)
	}
}

// A pinned fingerprint the server's certificate no longer matches tells the new one, marked pinned.
func TestH_ChangedServerCertificateCarriesFingerprint(t *testing.T) {
	serverPKI := hNewTestPKI(t, "client")
	_, listenAddress := hStartTestServer(t, serverPKI, "tcp", map[string]string{"user": "pass"}, "none")
	stale := strings.Repeat("ab", 32)

	err := hDialTrust(t, listenAddress, ClientTLSOptions{PeerFingerprint: []string{stale}})
	untrusted, isUntrusted := E.Cast[*UntrustedPeerCertificateError](err)
	if !isUntrusted {
		t.Fatalf("expected an untrusted certificate error, got %v", err)
	}
	if untrusted.Fingerprint != hServerFingerprint(t, serverPKI) || !untrusted.Pinned {
		t.Fatalf("fingerprint %s pinned %v", untrusted.Fingerprint, untrusted.Pinned)
	}
}

func TestH_PeerFingerprintDirective(t *testing.T) {
	if got := PeerFingerprintDirective("0a1b2c"); got != "0A:1B:2C" {
		t.Fatalf("got %q", got)
	}
}
