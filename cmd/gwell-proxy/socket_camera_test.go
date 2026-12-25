package main

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestSocketFixedOnly(t *testing.T) {
	fastControl(t)
	for _, pan := range []int{0, 1, 2} {
		conn := newFakeConn(0x0100|pan, 1)
		b := newControlBroker((&fakeOpener{conns: []*fakeConn{conn}}).open)
		var ready atomic.Bool
		ready.Store(true)
		c := &socketCamera{b, "CAM", &ready}
		r := c.Control(context.Background(), socketControlRequest{Op: socketOpSet, Lens: socketLensFixed, Mode: 2})
		b.shutdown()
		if !r.Confirmed || r.Accepted != "yes" || len(conn.writes) != 1 || conn.writes[0] != 0x0200|pan {
			t.Fatal("fixed write affected pan or was not confirmed")
		}
	}
}
