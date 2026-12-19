package gwell

// Only the session loop writes this trace. Never log an endpoint, wire
// identifier or payload. Each label appears at most once per session.
type renewalTrace struct {
	session           *Session
	seen              map[string]bool
	attempts          int
	registrationRound int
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
		t.once("relay_registration_error")
		return
	}
	switch t.registrationRound {
	case 1:
		t.once("relay_first_written")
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
	if t.attempts >= 2 {
		t.once("meter_ack_after_second")
	}
}
