package openvpn

import (
	"net/netip"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

// The users of a server can change while it runs. The authenticator is the caller's and can change by
// itself; it is asked again only when a session renews its keys, so EndSessions ends the sessions of
// those it would refuse now.

// restartDelivery is how long an ended session may take to tell its client.
const restartDelivery = time.Second

// SetUserAddressPools replaces the address pools of single users (ServerTunnelOptions.UserAddressPools).
// A pool that cannot be used is an error and changes nothing. A session keeps its address until EndSessions.
func (s *Server) SetUserAddressPools(pools map[string][]netip.Prefix) error {
	if s.ipPool == nil {
		if len(pools) > 0 {
			return E.New("the server has no address pool")
		}
		return nil
	}
	return s.ipPool.setUserPools(pools)
}

// EndSessions ends the sessions of the users gone names, and those whose address is not theirs any more.
// It returns the users of the latter. Nothing passes through an ended session from now on; its client is
// told to connect again, as OpenVPN does with client-kill.
func (s *Server) EndSessions(gone func(username string) bool) (moved []string) {
	if s.tls == nil {
		return nil
	}
	misplaced := s.routes.misplacedSessions(s.ipPool)
	var ended []*tlsServerSession
	s.tls.sessionAccess.RLock()
	for _, session := range s.tls.sessionByPeer {
		username := session.claimedUsername.Load()
		if username == nil {
			continue
		}
		if !gone(*username) {
			if !misplaced[session.tlsPeerSession] {
				continue
			}
			moved = append(moved, *username)
		}
		ended = append(ended, session)
	}
	s.tls.sessionAccess.RUnlock()
	for _, session := range ended {
		session.ended.Store(true) // first: a session that gets its address now looks at it afterwards
		s.routes.unregisterSession(session.tlsPeerSession)
		go session.restartClient()
	}
	return moved
}

func (s *tlsServerSession) restartClient() {
	timer := time.AfterFunc(restartDelivery, func() { _ = s.Close() }) // a write can hang with the client
	defer timer.Stop()
	_ = s.control.writePayload(tlsControlStringPayload([]byte("RESTART")), time.Now().Add(restartDelivery))
	if channel := s.control.currentChannel(); channel != nil {
		channel.waitForReliableDelivery(restartDelivery)
	}
	_ = s.Close()
}

// checkAddresses is asked by a session that got its addresses: the users may have changed since it signed in.
func (s *tlsServerSession) checkAddresses() error {
	pool := s.server.parent.ipPool
	if s.ended.Load() || s.ifconfigInet4.IsValid() && !pool.allows(s.authenticatedUsername, s.ifconfigInet4) ||
		s.ifconfigInet6.IsValid() && !pool.allows(s.authenticatedUsername, s.ifconfigInet6) {
		return ErrAuthenticationFailed
	}
	return nil
}

// misplacedSessions are those with an address that is not their user's any more.
func (r *peerRouteRegistry) misplacedSessions(pool *ipPool) map[*tlsPeerSession]bool {
	misplaced := make(map[*tlsPeerSession]bool)
	r.access.RLock()
	defer r.access.RUnlock()
	for address, route := range r.routes {
		if !pool.allows(route.username, address) {
			misplaced[route.session] = true
		}
	}
	return misplaced
}

func (r *peerRouteRegistry) unregisterSession(session *tlsPeerSession) {
	r.access.Lock()
	defer r.access.Unlock()
	for address, route := range r.routes {
		if route.session == session {
			delete(r.routes, address)
		}
	}
}

func (p *ipPool) setUserPools(pools map[string][]netip.Prefix) error {
	next := &ipPool{
		ipv4Prefix: p.ipv4Prefix, ipv4Topology: p.ipv4Topology, ipv4Server: p.ipv4Server, ipv4Start: p.ipv4Start, ipv4End: p.ipv4End,
		ipv6Prefix: p.ipv6Prefix, ipv6Server: p.ipv6Server,
	}
	if err := next.configureAddressRanges(pools); err != nil {
		return err
	}
	p.access.Lock()
	p.ranges = next.ranges
	p.access.Unlock()
	return nil
}

func (p *ipPool) allows(username string, address netip.Addr) bool {
	p.access.Lock()
	defer p.access.Unlock()
	ranges := p.ranges[poolKey{username: username, ipv4: address.Is4()}]
	if len(ranges) == 0 {
		ranges = p.ranges[poolKey{ipv4: address.Is4()}]
	}
	return slices.ContainsFunc(ranges, func(r netipx.IPRange) bool { return r.Contains(address) })
}
