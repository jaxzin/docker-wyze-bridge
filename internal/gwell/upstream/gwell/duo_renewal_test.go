package gwell

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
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
		want := []string{tc.match, tc.port, "meter_ack_relay"}
		if tc.match == "relay_target_missing" {
			want = append(want, "relay_second_missing")
		}
		want = append(want, "meter_after_round_two")
		if !slices.Equal(got, want) {
			t.Errorf("stages %v", got)
		}
	}
}

func TestCutoffControlFrames(t *testing.T) {
	for action, label := range map[uint32]string{1: "control_initreq", 2: "control_accept", 3: "control_reject", 4: "control_stop", 5: "control_close", 6: "control_start", 255: "control_other"} {
		s := new(Session)
		s.ctrlKCP = NewKCPConn(1, func([]byte, int) {})
		s.dataKCP = NewKCPConn(2, func([]byte, int) {})
		var got []string
		s.cfg.OnStage = func(name string) { got = append(got, name) }
		tr := renewalTrace{session: s}
		msg := make([]byte, 76)
		msg[0] = 3
		binary.LittleEndian.PutUint16(msg[2:], 76)
		binary.LittleEndian.PutUint32(msg[8:], action)
		for sn := uint32(0); sn < 4; sn++ {
			if sn == 1 {
				tr.attempts = 1
			}
			if sn == 3 {
				tr.attempts = 2
			}
			if s.ctrlKCP.Input(BuildKCPPushSegment(1, sn, 1, msg)) != 0 {
				t.Fatal("input")
			}
			s.drainKCPRecv(&tr)
			if sn == 0 && len(got) > 0 {
				t.Fatal("initial control reported as renewal")
			}
		}
		if !slices.Equal(got, []string{label}) {
			t.Errorf("action %d: %v", action, got)
		}
	}
}

func TestCutoffProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := new(Session)
		var got []string
		s.cfg.OnStage = func(name string) { got = append(got, name) }
		r := mtpRoute{routeUDP, netip.MustParseAddrPort("192.0.2.2:1010")}
		s.selectRoute(r)
		targets := []UDPRelayTarget{{Addr: net.UDPAddrFromAddrPort(r.peer)}}
		tr := renewalTrace{session: s, attempts: 1, registrationRound: 1}
		tr.meterAck(r)
		tr.registration(r, targets)
		tr.registered(nil)
		tr.meterAck(mtpRoute{routeLAN, r.peer})
		tr.meterRequest(mtpRoute{routeLAN, r.peer})
		tr.videoWrite(0, nil)
		if !slices.Equal(got, []string{"meter_ack_relay", "meter_after_first_renewal", "relay_target_match", "relay_port_listed", "relay_second_written"}) {
			t.Fatalf("false evidence %v", got)
		}
		got = nil
		for range 2 {
			tr.meterAck(r)
			tr.meterRequest(r)
			tr.dataMessage()
			tr.videoWrite(1, nil)
		}
		time.Sleep(3 * time.Second)
		tr.observe(false)
		tr.observe(false)
		tr.dataMessage()
		tr.meterAck(r)
		tr.videoWrite(0, io.ErrClosedPipe)
		tr.videoWrite(1, nil)
		want := []string{"meter_after_round_two", "request_after_first_renewal", "request_after_round_two", "data_after_first_renewal", "data_after_round_two", "video_after_first_renewal", "video_after_round_two", "cutoff_check", "data_after_cutoff", "meter_after_cutoff", "video_write_error", "video_after_cutoff"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
	})
}

func TestCutoffLocalFailure(t *testing.T) {
	s := new(Session)
	var stages []string
	s.cfg.OnStage = func(name string) { stages = append(stages, name) }
	tr := renewalTrace{session: s, registrationRound: 2}
	tr.registered(io.ErrClosedPipe)
	tr.registered(io.ErrClosedPipe)
	if !slices.Equal(stages, []string{"relay_second_error", "relay_registration_error"}) {
		t.Fatal(stages)
	}
}

func TestDuoRelayControlPhases(t *testing.T) {
	s := new(Session)
	var got []string
	s.cfg.OnStage = func(name string) { got = append(got, name) }
	relay := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1001}
	other := &net.UDPAddr{IP: relay.IP, Port: 1002}
	s.udpRelayTargets = []UDPRelayTarget{{Addr: relay}, {Addr: other}}
	active := mtpRoute{kind: routeUDP, peer: netip.MustParseAddrPort("192.0.2.1:1001")}
	s.selectRoute(active)
	tr := renewalTrace{session: s}
	control := func(cmd byte) []byte {
		b := make([]byte, 40)
		b[1], b[2] = cmd, 40
		return BuildMTPFrame(b, true)
	}
	cmd := control(0x21)
	tr.relayControl(cmd, nil)
	tr.relayControl(cmd, &net.UDPAddr{IP: other.IP, Port: 1003})
	tr.relayControl(control(0x25), relay)
	for j := range len(cmd) {
		tr.relayControl(cmd[:j], relay)
	}
	if len(got) > 0 {
		t.Fatal("unrelated or incomplete control accepted")
	}
	for range 2 {
		tr.relayControl(cmd, other)
	}
	tr.attempts = 1
	tr.registrationRound = 2
	tr.relayControl(cmd, relay)
	tr.pastCutoff = true
	tr.relayControl(control(0x24), other)
	tr.meterRequest(active)
	tr.attempts = 2
	tr.relayControl(cmd, relay)
	tr.meterRequest(active)
	want := []string{"relay_21_candidate_early", "relay_21_active_round_two", "relay_24_candidate_cutoff", "request_after_first_renewal", "request_after_round_two", "request_after_cutoff", "relay_21_active_later", "request_after_second"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected controls %v", got)
	}
	if r, _ := s.routeSnapshot(); r != active {
		t.Error("diagnostics changed the selected route")
	}
}
