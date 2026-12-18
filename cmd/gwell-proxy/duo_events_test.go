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
		"renewal_queued", "renewal_ack", "renewal_unconfirmed"} {
		out.Reset()
		d.event(stage)
		d.event(stage + " extra")
		if !strings.HasPrefix(out.String(), "duo camera=north stage="+stage+" elapsed_ms=") || strings.Count(out.String(), "\n") != 1 {
			t.Errorf("unexpected output for %s", stage)
		}
	}
}
