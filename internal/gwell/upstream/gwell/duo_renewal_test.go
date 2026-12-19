package gwell

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestDuoCumulativeProgress(t *testing.T) {
	s := new(Session)
	var got []string
	s.cfg.OnStage = func(label string) { got = append(got, label) }
	c := NewKCPConn(1, func([]byte, int) {})
	s.ctrlKCP = c
	s.dataKCP = NewKCPConn(2, func([]byte, int) {})
	c.SyncSendState(2)
	tr := renewalTrace{session: s}
	// Both renewals fit the queue even with the send window closed.
	for range 2 {
		tr.sent(c.Send([]byte{1}))
	}
	if tr.samples[0].target != 3 || tr.samples[1].target != 4 {
		t.Fatal("wrong queued boundaries")
	}
	c.NoDelay(1, 10, 2, 1)
	c.Update(1)
	ack := func(sn, una uint32) {
		b := make([]byte, IKCP_OVERHEAD)
		encodeSeg(b, &kcpSeg{conv: 1, cmd: IKCP_CMD_ACK, sn: sn, una: una, wnd: 128})
		if c.Input(b) != 0 {
			t.Fatal("invalid test segment")
		}
		tr.observe(false)
	}
	ack(2, 1)
	ack(3, 1)
	if !slices.Equal(got, []string{"renewal_queued", "second_renewal_queued", "renewal_ack", "second_renewal_ack"}) {
		t.Fatalf("selective %v", got)
	}
	ack(3, 4)
	ack(3, 1)
	s.dataKCP.Input(BuildKCPPushSegment(2, 0, 1, []byte{1}))
	tr.observe(false)
	tr.observe(true)
	if !slices.Equal(got[4:], []string{"peer_first_ordered", "peer_second_ordered", "data_after_second"}) {
		t.Fatalf("cumulative %v", got)
	}
}

func TestDuoRegistrationAndMeter(t *testing.T) {
	s := new(Session)
	var got []string
	s.cfg.OnStage = func(stage string) { got = append(got, stage) }
	r := mtpRoute{routeUDP, netip.MustParseAddrPort("192.0.2.2:1010")}
	s.selectRoute(r)
	target := func(octet byte, port int) UDPRelayTarget {
		return UDPRelayTarget{Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, octet), Port: port}}
	}
	a, b := target(2, 1011), target(2, 1010)
	for _, tc := range []struct {
		list        []UDPRelayTarget
		match, port string
	}{
		{nil, "relay_target_missing", "relay_port_missing"},
		{[]UDPRelayTarget{a}, "relay_target_missing", "relay_port_missing"},
		{[]UDPRelayTarget{target(3, 1010)}, "relay_target_missing", "relay_port_listed"},
		{[]UDPRelayTarget{a, a, a, a, b}, "relay_target_match", "relay_port_missing"},
		{[]UDPRelayTarget{b}, "relay_target_match", "relay_port_listed"},
	} {
		got = nil
		tr := renewalTrace{session: s}
		for range 3 {
			tr.registration(r, tc.list)
			tr.meterAck(mtpRoute{routeLAN, r.peer})
			tr.meterAck(r)
		}
		if !slices.Equal(got, []string{tc.match, tc.port, "meter_ack_relay"}) {
			t.Errorf("stages %v", got)
		}
	}
}
