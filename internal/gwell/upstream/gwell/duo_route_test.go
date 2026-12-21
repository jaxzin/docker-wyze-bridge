package gwell

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type simWire struct {
	replies           []*net.UDPAddr
	meterFrames       [][]byte
	controlsSent      bool
	start             time.Time
	calls             int
	mode              string
	cam, probe, relay *net.UDPAddr
	s                 *Session
	mu                sync.Mutex
	routes            map[string]int
	ack               []byte
	first             time.Duration
}

func (w *simWire) Close() error                     { return nil }
func (w *simWire) SetWriteDeadline(time.Time) error { return nil }
func (w *simWire) SetReadDeadline(time.Time) error  { return nil }
func (w *simWire) WriteToUDP(frame []byte, dst *net.UDPAddr) (int, error) {
	if len(frame) < 6 || frame[0] != 0xc0 {
		return len(frame), nil
	}
	off := MTPPayloadOffset(frame[1])
	h := frame[off:]
	if len(h) == 68 && h[0] == 0 && h[1] == 2 {
		w.mu.Lock()
		w.replies = append(w.replies, dst)
		w.meterFrames = append(w.meterFrames, slices.Clone(frame))
		w.mu.Unlock()
		return len(frame), nil
	}
	for len(h) >= 24 {
		n := int(binary.LittleEndian.Uint32(h[20:]))
		if n > len(h)-24 {
			break
		}
		if h[4] == 81 && binary.LittleEndian.Uint32(h) == (w.s.linkID|0x80000000) && n >= 12 && h[24] == 3 && binary.LittleEndian.Uint32(h[32:]) == 1 && binary.LittleEndian.Uint32(h[12:]) > 0 {
			route := "other"
			switch dst.Port {
			case w.cam.Port:
				if off == 6 {
					route = "media"
				}
			case w.probe.Port:
				route = "probe"
			case w.relay.Port:
				if off == 14 {
					route = "relay"
				}
			}
			w.mu.Lock()
			if w.first == 0 {
				w.first = time.Since(w.start)
			}
			w.routes[route]++
			if w.mode == "relay-ack" && route == "relay" {
				ack := make([]byte, IKCP_OVERHEAD)
				sn := binary.LittleEndian.Uint32(h[12:])
				encodeSeg(ack, &kcpSeg{conv: w.s.convCtrl, cmd: IKCP_CMD_ACK, ts: binary.LittleEndian.Uint32(h[8:]), sn: sn, una: sn + 1, wnd: 128})
				w.ack = BuildExtendedMTPFrame(ack, 2, false)
			}
			w.mu.Unlock()
		}
		h = h[24+n:]
	}
	return len(frame), nil
}
func (w *simWire) ReadFromUDP(buf []byte) (int, *net.UDPAddr, error) {
	w.calls++
	id := w.s.linkID
	meter := BuildMTPFrame(BuildMeterAckFromRequest(BuildMeterProbe(id, 1, 2, 1)), true)
	if w.mode == "probe-before-accept" && w.calls == 1 {
		return copy(buf, meter), w.probe, nil
	}
	offset := 0
	if w.mode == "probe-before-accept" {
		offset = 1
	}
	i := w.calls - offset
	var data []byte
	if i == 1 {
		w.start = time.Now()
		accept := make([]byte, 76)
		accept[0] = 3
		accept[8] = 2
		data = BuildKCPPushSegment(id|0x80000000, 0, 1, accept)
	} else if i == 2 || i == 4 {
		data = BuildKCPPushSegment(id, uint32(i/2-1), 2, []byte{1, 2, 3, 4})
	} else if i == 5 && w.mode == "probe-before-accept" {
		return copy(buf, BuildMTPFrame(BuildMeterProbe(id, 1, 2, 1), true)), w.probe, nil
	} else if i == 5 && w.mode == "direct-first" {
		return copy(buf, BuildMTPFrame(BuildMeterProbe(id, 1, 2, 1), true)), w.cam, nil
	} else if i == 3 && w.mode == "relay-ack" {
		return copy(buf, BuildExtendedMTPFrame(BuildMeterProbe(id, 1, 2, 1), 2, true)), w.relay, nil
	} else if i == 3 && w.mode != "relay-only" && w.mode != "relay-with-pins" {
		time.Sleep(1900 * time.Millisecond)
		return copy(buf, meter), w.probe, nil
	} else {
		time.Sleep(10 * time.Millisecond)
		w.mu.Lock()
		ack := w.ack
		w.ack = nil
		w.mu.Unlock()
		if ack != nil {
			return copy(buf, ack), w.relay, nil
		}
		if w.mode == "relay-ack" && !w.controlsSent && time.Since(w.start) > 21*time.Second {
			w.controlsSent = true
			control := make([]byte, 40)
			control[1], control[2] = 0x24, 40
			return copy(buf, BuildMTPFrame(control, true)), w.relay, nil
		}
		limit := 16 * time.Second
		if w.mode == "relay-ack" {
			limit = 32 * time.Second
		}
		if time.Since(w.start) > limit {
			w.s.Close()
		}
		return 0, nil, io.EOF
	}
	if w.mode == "relay-ack" || w.mode == "relay-first" || w.mode == "relay-no-candidates" || w.mode == "relay-only" || w.mode == "relay-with-pins" {
		return copy(buf, BuildExtendedMTPFrame(data, 2, false)), w.relay, nil
	}
	return copy(buf, BuildMTPFrame(data, false)), w.cam, nil
}

// Use the actual handshake, renewal and retransmission timers on a virtual clock.
func TestDuoRoute(t *testing.T) {

	for _, mode := range []string{"relay-ack", "direct-first", "probe-before-accept", "relay-first", "relay-no-candidates", "relay-only", "relay-with-pins"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &simWire{mode: mode, routes: map[string]int{},
					cam:   &net.UDPAddr{IP: net.IPv4(192, 168, 44, 22), Port: 1001},
					probe: &net.UDPAddr{IP: net.IPv4(192, 168, 44, 22), Port: 1002},
					relay: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1003}}
				s := NewSession(SessionConfig{Token: &AccessToken{}})
				w.s = s
				var events, stages []string
				s.cfg.OnStage = func(stage string) {
					stages = append(stages, stage)
					if strings.HasPrefix(stage, "accept_") || strings.HasPrefix(stage, "renewal_") {
						events = append(events, stage)
					}
				}
				s.pc = w
				s.linkID = 23
				s.targetDev.TID = 1
				s.pwdKey = NewRC5Key(make([]byte, 32))
				s.mtpRC5Ctx = NewRC5Key(make([]byte, 32))
				s.certResult = &CertifyResult{SessionKey: NewRC5Key(make([]byte, 32))}
				s.serverUDPAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1004}
				if mode != "relay-no-candidates" && mode != "relay-only" {
					s.lanMTPAddrs = []*net.UDPAddr{w.cam, w.probe}
				}
				s.udpRelayTargets = []UDPRelayTarget{{Addr: w.relay}}
				if s.streamLoop() != nil {
					t.Fatal("unexpected termination")
				}
				w.mu.Lock()
				defer w.mu.Unlock()
				t.Logf("route-case=%s data_accepted=%d first_renew_ms=%d via_media=%d via_probe=%d via_relay=%d", mode, s.streamPkts, w.first.Milliseconds(), w.routes["media"], w.routes["probe"], w.routes["relay"])
				want := "relay"
				if mode == "direct-first" || mode == "probe-before-accept" {
					want = "media"
				}
				expected := []string{"accept_udp_relay", "renewal_queued", "renewal_unconfirmed"}
				if want == "media" {
					expected[0] = "accept_lan"
				}
				if mode == "relay-ack" {
					expected[2] = "renewal_ack"
					for _, wantStage := range []string{"meter_extended_reply_extended", "relay_target_match", "relay_port_listed", "peer_first_ordered", "second_renewal_queued", "second_renewal_ack", "peer_second_ordered", "relay_check_after_second", "relay_first_written", "relay_second_written", "relay_third_written", "cutoff_check"} {
						if !slices.Contains(stages, wantStage) {
							t.Errorf("missing %s from %v", wantStage, stages)
						}
					}
					if slices.Contains(stages, "data_after_second") {
						t.Error("ACK reported as data")
					}
				}
				if mode == "direct-first" || mode == "relay-ack" || mode == "probe-before-accept" {
					sender := w.cam
					if mode == "probe-before-accept" {
						sender = w.probe
					}
					if mode == "relay-ack" {
						sender = w.relay
						if !slices.Contains(stages, "relay_24_active_round_two") {
							t.Error("missing short relay control")
						}
					}
					if len(w.replies) != 1 || w.replies[0].AddrPort() != sender.AddrPort() {
						t.Fatalf("expected one reply to the sender, got %d replies", len(w.replies))
					}
					reply := w.meterFrames[0]
					off := MTPPayloadOffset(reply[1])
					if mode == "relay-ack" {
						if off != 14 || binary.LittleEndian.Uint64(reply[6:14]) != s.targetDev.TID {
							t.Fatal("relay reply must route to the camera")
						}
					} else if off != 6 || !slices.Contains(stages, "meter_plain_reply") {
						t.Fatal("LAN probe must get a plain reply")
					}
					payload := reply[off:]
					if reply[1]&0x80 == 0 || binary.LittleEndian.Uint64(payload[12:20]) != 2 || binary.LittleEndian.Uint64(payload[20:28]) != 1 {
						t.Fatal("expected urgent reply with swapped peers")
					}
				}
				if !slices.Equal(events, expected) {
					t.Errorf("events %v, want %v", events, expected)
				}
				if len(w.routes) != 1 || w.routes[want] < 1 {
					t.Error("wrong path")
				}
				if mode == "relay-ack" && (s.ctrlKCP.Stats().SndUna < 3 || w.routes[want] != 2) {
					t.Error("renewal not acknowledged")
				}
				if w.first < 15*time.Second || s.streamPkts != 2 {
					t.Fatal("incomplete observation")
				}
			})
		})
	}
}

func TestDuoRouteProgress(t *testing.T) {
	s := NewSession(SessionConfig{})
	s.convData = 123
	s.convCtrl = s.convData | 0x80000000
	discard := func([]byte, int) {}
	s.dataKCP = NewKCPConn(s.convData, discard)
	s.ctrlKCP = NewKCPConn(s.convCtrl, discard)
	relay := mtpRoute{kind: routeTCP}
	lan := mtpRoute{kind: routeLAN, peer: (&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}).AddrPort()}
	check := func(want mtpRoute) {
		t.Helper()
		if got, _ := s.routeSnapshot(); got != want {
			t.Fatalf("route %v, want %v", got, want)
		}
	}
	push := func(conv, sn uint32, data []byte) []byte {
		return BuildMTPFrame(BuildKCPPushSegment(conv, sn, 1, data), false)
	}
	accept := make([]byte, 76)
	accept[0] = 3
	accept[8] = 2
	s.acceptMTP(push(999, 0, accept), lan)
	check(mtpRoute{})
	s.acceptMTP(push(s.convCtrl, 0, accept), relay)
	check(relay)
	s.receiveMTP(push(s.convData, 0, []byte{1}), lan)
	check(lan)
	for _, b := range [][]byte{push(s.convData, 0, []byte{1}), push(s.convData, 2, []byte{1}), push(999, 1, []byte{1}), push(s.convCtrl, 1, accept), {0xc0}} {
		s.receiveMTP(b, relay)
		check(lan)
	}
	s.receiveMTP(push(s.convData, 1, []byte{1}), mtpRoute{kind: routePass})
	check(mtpRoute{kind: routePass})
}

func TestDuoRouteConcurrent(t *testing.T) {
	s := NewSession(SessionConfig{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 1; i <= 100; i++ {
			addr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: i}
			s.addLanMTPAddr(addr)
			s.selectRoute(mtpRoute{routeLAN, addr.AddrPort()})
		}
	})
	wg.Go(func() {
		for range 500 {
			r, addrs := s.routeSnapshot()
			if r.kind == routeLAN && (len(addrs) == 0 || int(r.peer.Port()) > len(addrs)) {
				t.Error("inconsistent snapshot")
			}
		}
	})
	wg.Wait()
}

func TestDuoStartupStages(t *testing.T) {
	ip := net.IPv4(192, 0, 2, 1)
	if portStage(nil, 1, 1) != "port_unadvertised" || portStage(ip, 0, 1) != "port_unadvertised" ||
		portStage(ip, 1, 1) != "port_retained" || portStage(ip, 1, 2) != "port_changed" {
		t.Error("incorrect port classification")
	}
	if acceptStage(routeTCP) != "accept_tcp_relay" || acceptStage(routePass) != "accept_passthrough" || acceptStage(routePending) != "accept_unknown" {
		t.Error("incorrect accept classification")
	}
}
