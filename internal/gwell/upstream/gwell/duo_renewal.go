package gwell

import (
	"encoding/binary"
	"net"
	"time"
)

// Only the session loop writes this trace. Never log an endpoint, wire
// identifier or payload. Each label appears at most once per session.
type renewalTrace struct {
	session           *Session
	seen              map[string]bool
	attempts          int
	registrationRound int
	secondRound       time.Time
	pastCutoff        bool
	samples           [2]renewalSample
	dataBefore        uint32
	dataAdvanced      bool
}

type renewalSample struct {
	target               uint32
	queued, ack, ordered bool
}

func (t *renewalTrace) once(name string) {
	if t.seen == nil {
		t.seen = make(map[string]bool)
	}
	if !t.seen[name] {
		t.seen[name] = true
		t.session.stage(name)
	}
}

// After Send, the end of this renewal is either in flight or still
// queued. The update goroutine can move it between those states.
func (t *renewalTrace) sent(rc int) {
	if t.attempts >= len(t.samples) {
		return
	}
	i := t.attempts
	t.attempts++
	if rc != 0 {
		t.once([2]string{"renewal_failed", "second_renewal_failed"}[i])
		return
	}
	k := t.session.ctrlKCP
	k.mu.Lock()
	target := k.sndNxt + uint32(len(k.sndQueue))
	k.mu.Unlock()
	t.samples[i] = renewalSample{queued: true, target: target}
	if i == 1 {
		t.dataBefore = t.session.dataKCP.RcvNxt()
	}
	t.once([2]string{"renewal_queued", "second_renewal_queued"}[i])
}

func (t *renewalTrace) observe(final bool) {
	// One checkpoint on the existing session loop. No extra timers or I/O
	// on the network. The event time records when the loop actually ran.
	if !final && t.inRoundTwo() && !t.pastCutoff && time.Since(t.secondRound) >= 3*time.Second {
		t.pastCutoff = true
		t.once("cutoff_check")
	}
	if t.attempts == 0 {
		return
	}
	if t.samples[1].queued && !t.dataAdvanced && t.session.dataKCP.RcvNxt() != t.dataBefore {
		t.dataAdvanced = true
		t.once("data_after_second")
	}
	for i := range t.samples {
		x := &t.samples[i]
		if !x.queued || (x.ack && x.ordered) {
			continue
		}
		k := t.session.ctrlKCP
		k.mu.Lock()
		local, peer := k.sndUna, k.peerUna
		k.mu.Unlock()
		if !x.ack && itimediff(local, x.target) >= 0 {
			x.ack = true
			t.once([2]string{"renewal_ack", "second_renewal_ack"}[i])
		}
		if !x.ordered && itimediff(peer, x.target) >= 0 {
			x.ordered = true
			t.once([2]string{"peer_first_ordered", "peer_second_ordered"}[i])
		}
		if final && !x.ack {
			t.once([2]string{"renewal_unconfirmed", "second_renewal_unconfirmed"}[i])
		}
	}
}

func sameEndpoint(active mtpRoute, rt UDPRelayTarget) bool {
	if rt.Addr == nil {
		return false
	}
	p := rt.Addr.AddrPort()
	return p.Port() == active.peer.Port() && p.Addr().Unmap() == active.peer.Addr().Unmap()
}

// The relay gets a direct registration. The server gets only the first
// four ports. These are two distinct checks and neither proves delivery.
func (t *renewalTrace) registration(active mtpRoute, targets []UDPRelayTarget) {
	t.registrationRound++
	if t.registrationRound == 2 {
		t.secondRound = time.Now()
		switch active.kind {
		case routeLAN:
			t.once("round_two_lan")
		case routeUDP: // The matching write below reports the outcome.
		default:
			t.once("round_two_other")
		}
	}
	if active.kind != routeUDP {
		return
	}
	matched, listed := false, false
	for i, rt := range targets {
		if rt.Addr == nil {
			continue
		}
		matched = matched || sameEndpoint(active, rt)
		listed = listed || (i < 4 && rt.Addr.AddrPort().Port() == active.peer.Port())
	}
	if matched {
		t.once("relay_target_match")
	} else {
		t.once("relay_target_missing")
		if t.registrationRound == 2 {
			t.once("relay_second_missing")
		}
	}
	if listed {
		t.once("relay_port_listed")
	} else {
		t.once("relay_port_missing")
	}
	if t.attempts >= 2 {
		t.once("relay_check_after_second")
	}
}

// A successful local UDP write does not establish remote receipt.
func (t *renewalTrace) registered(err error) {
	if err != nil {
		if t.registrationRound == 2 {
			t.once("relay_second_error")
		}
		t.once("relay_registration_error")
		return
	}
	switch t.registrationRound {
	case 1:
		t.once("relay_first_written")
	case 2:
		t.once("relay_second_written")
	case 3:
		t.once("relay_third_written")
	}
}

func (t *renewalTrace) reply(request, reply byte, err error) {
	if err != nil {
		t.once("meter_reply_error")
		return
	}
	if MTPPayloadOffset(request) == 14 {
		if MTPPayloadOffset(reply) == 14 {
			t.once("meter_extended_reply_extended")
		} else {
			t.once("meter_extended_reply_plain")
		}
	} else {
		t.once("meter_plain_reply")
	}
}

func (t *renewalTrace) meterAck(from mtpRoute) {
	active, _ := t.session.routeSnapshot()
	if active != from || from.kind == routePending {
		return
	}
	if from.kind == routeUDP {
		t.once("meter_ack_relay")
	} else {
		t.once("meter_ack_lan")
	}
	if t.attempts == 1 {
		t.once("meter_after_first_renewal")
	}
	if t.inRoundTwo() {
		t.once("meter_after_round_two")
		if t.pastCutoff {
			t.once("meter_after_cutoff")
		}
	}
	if t.attempts >= 2 {
		t.once("meter_ack_after_second")
	}
}

// Short relay controls have no extended route tag. Match the UDP source
// directly, without treating a control packet as a media route change.
// Stage names are bounded, independent of identifiers on the wire.
func (t *renewalTrace) relayControl(frame []byte, from *net.UDPAddr) {
	if from == nil || len(frame) < 6 || frame[0] != 0xc0 {
		return
	}
	off := MTPPayloadOffset(frame[1])
	if len(frame) < off+4 {
		return
	}
	b := frame[off:]
	size := int(binary.LittleEndian.Uint16(b[2:]))
	if size < 4 || size > len(b) || b[0] != 0 {
		return
	}
	var name string
	switch b[1] {
	case 0x21:
		name = "relay_21"
	case 0x24:
		name = "relay_24"
	default:
		return
	}
	active, _ := t.session.routeSnapshot()
	sender := UDPRelayTarget{Addr: from}
	if active.kind == routeUDP && sameEndpoint(active, sender) {
		name += "_active"
	} else {
		peer := mtpRoute{kind: routeUDP, peer: from.AddrPort()}
		known := false
		for _, target := range t.session.udpRelayTargets {
			if sameEndpoint(peer, target) {
				known = true
				break
			}
		}
		if !known {
			return
		}
		name += "_candidate"
	}
	switch {
	case t.attempts >= 2 || t.registrationRound > 2:
		t.once(name + "_later")
	case t.inRoundTwo() && t.pastCutoff:
		t.once(name + "_cutoff")
	case t.inRoundTwo():
		t.once(name + "_round_two")
	default:
		t.once(name + "_early")
	}
}

// Registration runs every 10 s. Round two normally starts near 20 s,
// between the two 15 s renewals. End these observations at renewal two.
func (t *renewalTrace) inRoundTwo() bool {
	return t.registrationRound == 2 && t.attempts < 2
}

func (t *renewalTrace) meterRequest(from mtpRoute) {
	if t.attempts == 0 || from.kind == routePending {
		return
	}
	if active, _ := t.session.routeSnapshot(); active != from {
		return
	}
	if t.attempts >= 2 {
		t.once("request_after_second")
		return
	}
	t.once("request_after_first_renewal")
	if t.inRoundTwo() {
		t.once("request_after_round_two")
		if t.pastCutoff {
			t.once("request_after_cutoff")
		}
	}
}

// Count ordered KCP messages independently from writes to the publisher.
func (t *renewalTrace) dataMessage() {
	if t.attempts == 1 {
		t.once("data_after_first_renewal")
	}
	if !t.inRoundTwo() {
		return
	}
	t.once("data_after_round_two")
	if t.pastCutoff {
		t.once("data_after_cutoff")
	}
}

func (t *renewalTrace) videoWrite(n int, err error) {
	if t.attempts != 1 {
		return
	}
	if err != nil {
		t.once("video_write_error")
	}
	if n > 0 {
		t.once("video_after_first_renewal")
		if !t.inRoundTwo() {
			return
		}
		t.once("video_after_round_two")
		if t.pastCutoff {
			t.once("video_after_cutoff")
		}
	}
}

// Exclude the initial ACCEPT. Only fixed labels leave the helper.
func (t *renewalTrace) control(action uint32) {
	if t.attempts != 1 {
		return
	}
	switch action {
	case 1:
		t.once("control_initreq")
	case 2:
		t.once("control_accept")
	case 3:
		t.once("control_reject")
	case 4:
		t.once("control_stop")
	case 5:
		t.once("control_close")
	case 6:
		t.once("control_start")
	default:
		t.once("control_other")
	}
}
