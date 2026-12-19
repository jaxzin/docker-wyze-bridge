package main

import (
	"fmt"
	"io"
	"os"
	"time"
)

// Descriptor 3 is a separate deployment pipe. Never forward the shim,
// FFmpeg or helper logs. Even the camera names use a fixed vocabulary.
var duoOutput io.Writer = io.Discard

type duoEvents struct {
	out    io.Writer
	camera string
	start  time.Time
}

func enableDuoEvents() {
	if os.Getenv("DUO_EVENT_PIPE") == "3" {
		if f := os.NewFile(3, "duo-events"); f != nil {
			duoOutput = f
		}
	}
}

func newDuoEvents(out io.Writer, name string, start time.Time) duoEvents {
	label := "unknown"
	switch name {
	case "north_sky_cam":
		label = "north"
	case "east_sky_cam":
		label = "east"
	}
	return duoEvents{out, label, start}
}

func (d duoEvents) event(stage string) {
	switch stage {
	case "waiting", "connect", "certified", "subscribed", "transport", "accepted", "first_lan", "first_video", "session_error", "publisher_error", "no_video", "video_stalled", "retry",
		"port_retained", "port_changed", "port_unadvertised",
		"accept_lan", "accept_udp_relay", "accept_tcp_relay", "accept_passthrough", "accept_unknown",
		"renewal_queued", "renewal_ack", "renewal_unconfirmed",
		"renewal_failed", "second_renewal_failed", "second_renewal_queued",
		"data_after_second", "second_renewal_ack", "peer_first_ordered",
		"peer_second_ordered", "second_renewal_unconfirmed", "relay_target_match",
		"relay_target_missing", "relay_port_listed", "relay_port_missing",
		"relay_registration_error", "relay_first_written", "relay_third_written",
		"relay_check_after_second", "meter_reply_error", "meter_extended_reply_extended",
		"meter_extended_reply_plain", "meter_plain_reply", "meter_ack_relay",
		"meter_ack_lan", "meter_ack_after_second", "init_retried":
		fmt.Fprintf(d.out, "duo camera=%s stage=%s elapsed_ms=%d\n", d.camera, stage, time.Since(d.start).Milliseconds())
	}
}

// The serialized wait must not count against the new session.
func (w *writeTracker) remaining(start, now time.Time, limit time.Duration) time.Duration {
	last := w.lastWriteTime()
	if last.IsZero() {
		last = start
	}
	return limit - now.Sub(last)
}
