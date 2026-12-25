package main

import (
	"context"
	"errors"
	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
	"sync/atomic"
	"time"
)

type socketControlOp int

const (
	socketOpGet socketControlOp = iota
	socketOpSet
)

// socketControlLens selects the lens(es) a set changes.
type socketControlLens int

const (
	socketLensBoth socketControlLens = iota
	socketLensPan
	socketLensFixed
)

// socketControlRequest is one get or set. Mode: 0 auto, 1 off, 2 on.
type socketControlRequest struct {
	Op   socketControlOp
	Lens socketControlLens
	Mode uint8
}

// socketControlResult is the outcome. Err == "" means ok. Err and Detail use
// the socket-contract vocabulary. Raw and BeforeRaw are -1 when unknown;
// once the 0xAE went out, BeforeRaw is the value the set read first.
// Accepted is "" for a get and "no" | "yes" | "unknown" for a set.
// Target is the value the 0xAE carried, or -1 when no 0xAE was sent; the
// registry uses it to tell a read that shows the write landed from a
// stale one.
type socketControlResult struct {
	Err    string
	Detail string
	Code   int

	Raw, BeforeRaw, Target int

	Accepted string

	Changed, Confirmed bool
}

var socketCameras = newRegistry()

type socketCamera struct {
	broker    *controlBroker
	id        string
	streaming *atomic.Bool
}

func (c *socketCamera) ControlReady() bool { return c.streaming.Load() }

// Use the HTTP broker's per-camera lock, handshake gate and session. Its
// retry applies only before a write. Never replay a write with a lost reply.
func (c *socketCamera) Control(ctx context.Context, req socketControlRequest) socketControlResult {
	r := socketControlResult{BeforeRaw: -1, Raw: -1, Target: -1}
	if req.Op == socketOpSet {
		r.Accepted = "no"
	}
	if !c.ControlReady() {
		r.Err, r.Detail = "not-streaming", "connecting"
		return r
	}
	err := c.broker.do(ctx, c.id, func(s controlConn, tid uint64) error {
		if r.Target >= 0 {
			return errUnconfirmed
		}
		js, err := readWithin(ctx, s, tid, ctlReadWait)
		if err != nil {
			return err
		}
		before, err := gwell.NightView(js)
		if err != nil {
			return err
		}
		r.Raw = before
		if req.Op == socketOpGet {
			return nil
		}
		if !c.ControlReady() {
			return gwell.ErrControlClosed
		}
		if until, ok := ctx.Deadline(); ctx.Err() != nil || (ok && time.Until(until) < ctlWriteWait+ctlConfirmWindow) {
			return context.DeadlineExceeded
		}
		r.BeforeRaw = before
		mode := int(req.Mode)
		switch req.Lens {
		case socketLensFixed:
			r.Target = (before & 0xff) | (mode << 8)
		case socketLensPan:
			r.Target = gwell.SetLensModes(before, 1, mode)
		case socketLensBoth:
			r.Target = gwell.SetLensModes(before, 2, mode)
		}
		if r.Target == before {
			r.Accepted = "yes"
			r.Confirmed = true
			return nil
		}
		r.Accepted = "unknown"
		wctx, cancel := context.WithTimeout(ctx, ctlWriteWait)
		err = s.WriteNightView(wctx, tid, r.Target)
		cancel()
		if err != nil {
			return err
		}
		r.Accepted = "yes"
		confirm, stop := context.WithTimeout(ctx, ctlConfirmWindow)
		defer stop()
		for {
			select {
			case <-confirm.Done():
				return errUnconfirmed
			case <-time.After(ctlConfirmDelay):
			}
			js, err = readWithin(confirm, s, tid, ctlConfirmReadMax)
			if errors.Is(err, gwell.ErrNoAck) || errors.Is(err, gwell.ErrControlClosed) {
				return err
			}
			if err != nil {
				continue
			}
			if v, e := gwell.NightView(js); e == nil {
				r.Raw = v
				if v == r.Target {
					r.Confirmed = true
					r.Changed = true
					return nil
				}
			}
		}
	})
	if err != nil {
		switch {
		case r.Accepted == "unknown":
			r.Err, r.Detail = "write-unanswered", "no-af"
		case r.Accepted == "yes":
			r.Err, r.Detail = "unconfirmed", "value-not-seen"
		case errors.Is(err, context.DeadlineExceeded):
			r.Err, r.Detail = "internal", "timeout"
		case errors.Is(err, gwell.ErrNoDevice):
			r.Err, r.Detail = "device-not-exact", "fallback-device"
		case errors.Is(err, gwell.ErrNoAck):
			r.Err, r.Detail = "read-failed", "no-b7-ack"
		default:
			r.Err, r.Detail = "read-failed", "no-reply"
		}
	}
	return r
}
