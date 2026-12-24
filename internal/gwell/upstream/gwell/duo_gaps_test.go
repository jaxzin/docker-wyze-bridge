package gwell

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestGapHistoryMultipleHolesAndWrap(t *testing.T) {
	var udp uint64
	now := time.Now().Add(-time.Second)
	g := &gapHistory{high: ^uint32(0) - 1, udp: func() uint64 { return udp }}
	g.push(1, 1, now) // Three missing, including zero.
	udp = 1
	g.push(1, 1, now.Add(time.Millisecond))
	g.old(false)
	g.old(true)
	g.sent(true, true, now.Add(2*time.Millisecond), now.Add(3*time.Millisecond))
	g.sent(false, false, now.Add(5*time.Millisecond), now.Add(7*time.Millisecond))
	g.push(0, 2, now.Add(8*time.Millisecond))
	g.push(3, 3, now.Add(10*time.Millisecond)) // Another gap overlaps the first.
	g.push(2, 4, now.Add(11*time.Millisecond))
	rows, _, trim := g.snapshot(now.UnixMilli())
	if trim || len(rows) != 1 || rows[0][1] != 0 || rows[0][4] != 2 {
		t.Fatal("active coverage")
	}
	udp = 6
	g.push(^uint32(0)-1, 4, now.Add(40*time.Millisecond))
	g.push(^uint32(0), 0, now.Add(50*time.Millisecond))
	rows, ack, trim := g.snapshot(now.UnixMilli())
	want := []int64{now.UnixMilli(), now.Add(50 * time.Millisecond).UnixMilli(), 50000, 4, 0, 50000, 4, 6, 2, 1, 1, 0, 2000, 1000, 1, 1, 5000, 2000}
	if trim || len(rows) != 1 || !reflect.DeepEqual(rows[0], want) {
		t.Fatal("gap accounting", rows)
	}
	if !reflect.DeepEqual(ack[2:], []int64{1, 0, 1000, 1, 1, 2000}) {
		t.Fatal("ack accounting")
	}
	after, _, _ := g.snapshot(now.Add(51 * time.Millisecond).UnixMilli())
	if len(after) != 0 {
		t.Fatal("expired gap")
	}
}

func TestGapHistoryBoundAndNoInventedGap(t *testing.T) {
	t0 := time.Now().Add(-20 * time.Second)
	g := &gapHistory{udp: func() uint64 { return 0 }}
	g.push(0, 0, t0)
	g.old(false)
	rows, _, trim := g.snapshot(t0.UnixMilli())
	if trim || len(rows) != 0 {
		t.Fatal("silent tail or duplicate reported as a gap")
	}
	for i := 0; i < 10; i++ {
		start := t0.Add(time.Duration(i) * time.Second)
		g.push(uint32(2*i+2), 1, start)
		g.push(uint32(2*i+1), 0, start.Add(time.Duration(i+1)*time.Millisecond))
	}
	g.push(532, 1, t0.Add(11*time.Second)) // high=21, 511 missing.
	rows, _, trim = g.snapshot(t0.UnixMilli())
	if !trim || len(rows) != 9 || rows[0][1] != 0 || rows[0][4] != 511 || rows[1][2] != 10000 || rows[8][2] != 3000 {
		t.Fatal("live and longest closed gaps must survive overflow")
	}
}

type gapWire struct {
	sessionUDP
	packets [][]byte
}

func (w *gapWire) WriteToUDP(p []byte, _ *net.UDPAddr) (int, error) {
	w.packets = append(w.packets, bytes.Clone(p))
	switch len(w.packets) {
	case 1:
		return len(p) - 1, nil
	case 2:
		return 0, errors.New("synthetic write failure")
	}
	return len(p), nil
}

func TestGapHistoryDoesNotAlterMediaOrACKs(t *testing.T) {
	run := func(enable bool) ([][]byte, []byte) {
		wire := &gapWire{}
		route := mtpRoute{routeLAN, netip.MustParseAddrPort("192.0.2.1:9000")}
		s := &Session{pc: wire, convData: 17, convCtrl: 18}
		s.selectRoute(route)
		k := NewKCPConn(17, func(p []byte, n int) { s.sendMTP(BuildMTPFrame(p[:n], false)) })
		s.dataKCP = k
		k.SetWndSize(64, 512)
		if enable {
			k.gaps = &gapHistory{udp: func() uint64 { return 0 }}
		}
		var got []byte
		for i, sn := range []uint32{1, 1, 0, 2} {
			frame := BuildMTPFrame(BuildKCPPushSegment(17, sn, 5, []byte{byte(sn)}), false)
			s.receiveMTP(frame, route)
			s.directACKs(frame, func(p []byte) { s.sendObserved(route, BuildMTPFrame(p, false), true) })
			k.Flush()
			for p := k.Recv(); p != nil; p = k.Recv() {
				got = append(got, p...)
			}
			if i < 2 && len(got) > 0 {
				t.Fatal("gap bypassed")
			}
		}
		if enable {
			rows, ack, trim := k.gaps.snapshot(time.Now().Add(-3 * time.Second).UnixMilli())
			if trim || len(rows) != 1 || rows[0][3] != 1 || rows[0][8] != 1 ||
				rows[0][10] != 2 || rows[0][11] != 1 || rows[0][14] != 2 || rows[0][15] != 1 ||
				ack[2] != 4 || ack[3] != 1 || ack[5] != 4 || ack[6] != 1 {
				t.Fatal("send results", rows, ack)
			}
		}
		return wire.packets, got
	}
	control, first := run(false)
	observed, second := run(true)
	if len(control) != 8 || !reflect.DeepEqual(control, observed) || !bytes.Equal(first, second) ||
		!bytes.Equal(second, []byte{0, 1, 2}) {
		t.Fatal("instrumentation changed delivery")
	}
}

func TestGapHistoryConcurrentRead(t *testing.T) {
	g := &gapHistory{udp: func() uint64 { return 0 }}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := uint32(0); i < 1000; i += 2 {
			g.push(i+1, 1, time.Now())
			g.push(i, 0, time.Now())
		}
	}()
	for i := 0; i < 500; i++ {
		g.sent(false, true, time.Now(), time.Now())
		rows, _, _ := g.snapshot(time.Now().Add(-time.Second).UnixMilli())
		if len(rows) > 9 {
			t.Fatal("unbounded")
		}
	}
	<-done
}
