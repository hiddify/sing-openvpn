package openvpn

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// hStartOneSessionServer starts a server that refuses every login while refuse is set, as one that
// allows an account a single session does while it still counts the last one.
func hStartOneSessionServer(t *testing.T, protocol string) (*Server, hTestPKI, string, *atomic.Bool) {
	t.Helper()
	pki := hNewTestPKI(t, "client")
	server, address := hStartTestServer(t, pki, protocol, map[string]string{"user": "pass"}, "none")
	refuse := &atomic.Bool{}
	accepted := server.options.Authentication.Authenticator
	server.options.Authentication.Authenticator = func(ctx context.Context, username string, password string) error {
		if refuse.Load() {
			return ErrAuthenticationFailed
		}
		return accepted(ctx, username, password)
	}
	return server, pki, address, refuse
}

func hHoldClient(t *testing.T, pki hTestPKI, protocol, address, password string, grace time.Duration, exitNotify uint32) *Client {
	t.Helper()
	host, portString, err := net.SplitHostPort(address)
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
			Remotes:            []Remote{{Host: host, Port: uint16(port), Protocol: protocol}},
			Protocol:           protocol,
			ExplicitExitNotify: exitNotify,
		},
		TLS:            ClientTLSOptions{CertificateAuthority: Material{Content: pki.ca}},
		Pull:           ClientPullOptions{Enabled: true},
		Authentication: ClientAuthenticationOptions{Username: "user", Password: password, RefusedGrace: grace},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func hWaitReady(client *Client, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return client.WaitReady(ctx)
}

// A client whose predecessor's session the server still counts is refused, waits and connects.
func TestH_RefusedWhileSessionHeldIsRetried(t *testing.T) {
	_, pki, address, refuse := hStartOneSessionServer(t, "udp")
	first := hHoldClient(t, pki, "udp", address, "pass", 0, 0)
	if err := hWaitReady(first, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	first.Close()
	second := hHoldClient(t, pki, "udp", address, "pass", 0, 0)
	time.AfterFunc(2*time.Second, func() { refuse.Store(false) })
	if err := hWaitReady(second, 20*time.Second); err != nil {
		t.Fatalf("the second client gave up: %v", err)
	}
}

// Credentials no session was opened with are refused for good at once, another password of the same
// user included, and so are the right ones once the grace is over or turned off.
func TestH_RefusedWithoutHeldSessionIsFinal(t *testing.T) {
	_, pki, address, refuse := hStartOneSessionServer(t, "udp")
	expectFinal := func(name string, client *Client) {
		t.Helper()
		err := hWaitReady(client, 10*time.Second)
		if _, isTerminal := E.Cast[*AuthFailedTerminalError](err); !isTerminal {
			t.Fatalf("%s: expected a final refusal, got %v", name, err)
		}
	}
	expectFinal("never accepted", hHoldClient(t, pki, "udp", address, "wrong", 0, 0))
	first := hHoldClient(t, pki, "udp", address, "pass", 0, 0)
	if err := hWaitReady(first, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	expectFinal("other password while a session is open", hHoldClient(t, pki, "udp", address, "wrong", 0, 0))
	refuse.Store(true)
	first.Close()
	expectFinal("turned off", hHoldClient(t, pki, "udp", address, "pass", -1, 0))
	time.Sleep(20 * time.Millisecond)
	expectFinal("grace over", hHoldClient(t, pki, "udp", address, "pass", 10*time.Millisecond, 0))
}

// With explicit_exit_notify the server is told over UDP that the client left, and drops the session.
func TestH_ExitNotifyEndsServerSession(t *testing.T) {
	server, pki, address, _ := hStartOneSessionServer(t, "udp")
	client := hHoldClient(t, pki, "udp", address, "pass", 0, 1)
	if err := hWaitReady(client, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	local := client.TunnelConfiguration().LocalIPv4[0].Addr()
	if username := server.AuthenticatedUsername(local); username != "user" {
		t.Fatalf("no session on the server: %q", username)
	}
	started := time.Now()
	client.Close()
	if elapsed := time.Since(started); elapsed > 1500*time.Millisecond {
		t.Fatalf("closing took %s", elapsed)
	}
	deadline := time.Now().Add(8 * time.Second)
	for server.AuthenticatedUsername(local) != "" {
		if time.Now().After(deadline) {
			t.Fatal("the server still has the session")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("the server dropped the session after %s", time.Since(started))
}
