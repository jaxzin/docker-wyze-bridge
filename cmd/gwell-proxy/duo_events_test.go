package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestDuoEventsAndTimeout(t *testing.T) {
	var out bytes.Buffer
	start := time.Unix(1000, 0)
	d := newDuoEvents(&out, "east_sky_cam", start)
	d.event("connect")
	d.event("raw string must never pass through")
	newDuoEvents(&out, "not-a-camera", start).event("first_video")
	if !strings.Contains(out.String(), "camera=east stage=connect ") || strings.Contains(out.String(), "raw") || strings.Contains(out.String(), "not-a-camera") || strings.Count(out.String(), "\n") != 2 {
		t.Fatal("unexpected diagnostic output")
	}
	var w writeTracker
	limit := 30 * time.Second
	if w.remaining(start, start.Add(29*time.Second), limit) != time.Second || w.remaining(start, start.Add(limit), limit) > 0 {
		t.Fatal("startup timer")
	}
	w.lastWrite.Store(start.Add(10 * time.Second).UnixNano())
	if w.remaining(start, start.Add(limit), limit) != 10*time.Second || w.remaining(start, start.Add(40*time.Second), limit) > 0 {
		t.Fatal("silent after first video")
	}
}

func TestDuoStartupEvents(t *testing.T) {
	var out bytes.Buffer
	d := newDuoEvents(&out, "north_sky_cam", time.Now())
	for _, stage := range []string{"port_retained", "port_changed", "port_unadvertised",
		"accept_lan", "accept_udp_relay", "accept_tcp_relay", "accept_passthrough", "accept_unknown",
		"renewal_queued", "renewal_ack", "renewal_unconfirmed",
		"renewal_failed", "second_renewal_failed", "second_renewal_queued",
		"data_after_second", "second_renewal_ack", "peer_first_ordered",
		"peer_second_ordered", "second_renewal_unconfirmed", "relay_target_match",
		"relay_target_missing", "relay_port_listed", "relay_port_missing",
		"relay_registration_error", "relay_first_written", "relay_third_written",
		"relay_check_after_second", "meter_reply_error", "meter_extended_reply_extended",
		"meter_extended_reply_plain", "meter_plain_reply", "meter_ack_relay",
		"meter_ack_lan", "meter_ack_after_second", "init_retried",
		"data_after_first_renewal", "video_after_first_renewal", "request_after_first_renewal",
		"relay_second_written", "relay_second_error", "relay_second_missing",
		"round_two_lan", "round_two_other", "control_accept",
		"control_reject", "control_stop", "control_close",
		"control_initreq", "control_start", "control_other",
		"meter_after_first_renewal", "meter_after_round_two", "request_after_round_two",
		"data_after_round_two", "video_after_round_two", "video_write_error",
		"cutoff_check", "data_after_cutoff", "video_after_cutoff",
		"meter_after_cutoff",
		"request_after_cutoff", "request_after_second",
		"relay_21_active_early", "relay_21_active_round_two",
		"relay_21_active_cutoff", "relay_21_active_later",
		"relay_24_active_early", "relay_24_active_round_two",
		"relay_24_active_cutoff", "relay_24_active_later",
		"relay_21_candidate_early", "relay_21_candidate_round_two",
		"relay_21_candidate_cutoff", "relay_21_candidate_later",
		"relay_24_candidate_early", "relay_24_candidate_round_two",
		"relay_24_candidate_cutoff", "relay_24_candidate_later"} {
		out.Reset()
		d.event(stage)
		d.event(stage + " extra")
		if !strings.HasPrefix(out.String(), "duo camera=north stage="+stage+" elapsed_ms=") || strings.Count(out.String(), "\n") != 1 {
			t.Errorf("unexpected output for %s", stage)
		}
	}
}
