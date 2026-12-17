package openvpn

import (
	"errors"
	"io"
	"net"
	"testing"
)

func TestControlChannelCloseCause(t *testing.T) {
	c := &tlsControlChannel{closed: make(chan struct{}), readChunks: make(chan []byte)}
	c.shutdownWithError(io.ErrUnexpectedEOF)
	c.shutdown()
	_, err := c.Read(make([]byte, 1))
	if !errors.Is(err, net.ErrClosed) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read error lost the cause: %v", err)
	}
	_, err = c.Write([]byte{1})
	if !errors.Is(err, net.ErrClosed) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("write error lost the cause: %v", err)
	}
}
