package openvpn

import (
	"crypto/sha256"
	"slices"
	"strconv"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// Many servers allow an account one session at a time and answer a second login with AUTH_FAILED,
// the same answer a wrong password gets. A client that connects again (after a hot reload, a
// disconnect, a change of network) meets it while the server still counts its last session: over UDP
// a server that was not told of the end keeps the session until its ping-restart, 120 seconds with
// the usual "keepalive 10 60". The user name and password are right then, as this process just used
// them, so within RefusedGrace of that session the refusal is a temporary one and is retried with the
// usual backoff. Later, or for credentials no session was opened with, it is final as before.

// DefaultRefusedGrace is the RefusedGrace of a client that sets none: the 120 seconds a server keeps
// a lost session, and the time of a retry more.
const DefaultRefusedGrace = 150 * time.Second

// refusedRetryBackoffSeconds is the least wait before the login is tried again.
const refusedRetryBackoffSeconds = 3

type sessionHoldKey [sha256.Size]byte

type sessionHold struct {
	open  int
	ended time.Time // when the last session ended
	grace time.Duration
}

// sessionHolds is shared by the clients of the process: the session in the way is usually that of
// another client, the one this client replaced. The credentials are kept as a hash only.
var sessionHolds = struct {
	access sync.Mutex
	holds  map[sessionHoldKey]*sessionHold
}{holds: make(map[sessionHoldKey]*sessionHold)}

// sessionHoldKey identifies the account on its server; false when there is none, when its password
// is a one-time answer, or when a refusal is always final.
func (c *Client) sessionHoldKey() (sessionHoldKey, bool) {
	authentication := c.options.Authentication
	if c.mode != ModeTLS || authentication.Username == "" || authentication.StaticChallenge != "" || c.refusedGrace() == 0 {
		return sessionHoldKey{}, false
	}
	parts := make([]string, 0, len(c.remotes)+2)
	for _, remote := range c.remotes {
		parts = append(parts, remote.address)
	}
	slices.Sort(parts) // remote-random orders them anew in every client
	parts = append(parts, authentication.Username, authentication.Password)
	var content []byte
	for _, part := range parts {
		content = strconv.AppendQuote(content, part)
	}
	return sha256.Sum256(content), true
}

// refusedGrace is 0 when a refusal is always final.
func (c *Client) refusedGrace() time.Duration {
	grace := c.options.Authentication.RefusedGrace
	if grace == 0 {
		return DefaultRefusedGrace
	}
	return max(grace, 0)
}

// holdSession notes that the server accepted the credentials and has a session of them, until the
// returned function is called.
func (c *Client) holdSession() func() {
	key, loaded := c.sessionHoldKey()
	if !loaded {
		return func() {}
	}
	sessionHolds.access.Lock()
	defer sessionHolds.access.Unlock()
	hold := sessionHolds.holds[key]
	if hold == nil {
		hold = &sessionHold{}
		sessionHolds.holds[key] = hold
	}
	hold.open++
	hold.grace = c.refusedGrace()
	return func() {
		sessionHolds.access.Lock()
		defer sessionHolds.access.Unlock()
		hold.open--
		hold.ended = time.Now()
		for otherKey, other := range sessionHolds.holds {
			if other.open == 0 && time.Since(other.ended) > other.grace {
				delete(sessionHolds.holds, otherKey)
			}
		}
	}
}

// refusedWhileHeld turns a final AUTH_FAILED into a temporary one while the server may still have a
// session of the same credentials.
func (c *Client) refusedWhileHeld(sessionErr error) error {
	terminal, isTerminal := E.Cast[*AuthFailedTerminalError](sessionErr)
	if !isTerminal {
		return sessionErr
	}
	key, loaded := c.sessionHoldKey()
	if !loaded {
		return sessionErr
	}
	sessionHolds.access.Lock()
	hold := sessionHolds.holds[key]
	held := hold != nil && (hold.open > 0 || time.Since(hold.ended) < c.refusedGrace())
	sessionHolds.access.Unlock()
	if !held {
		return sessionErr
	}
	return &AuthFailedTemporaryError{
		BackoffSeconds: refusedRetryBackoffSeconds,
		Advance:        AuthFailedAdvanceStay,
		Reason:         terminal.Reason,
	}
}
