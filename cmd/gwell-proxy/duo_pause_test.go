package main

import (
	"bytes"
	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
	"io"
	"strings"
	"testing"
	"time"
)

func TestDuoPausePipe(t *testing.T) {
	var b bytes.Buffer
	d := newDuoEvents(&b, "east_sky_cam", time.Time{})
	if _, ok := d.observe(io.Discard).(observedVideo); !ok {
		t.Fatal("observer disabled")
	}
	unknown := newDuoEvents(&b, "private-name", time.Time{})
	if unknown.observe(io.Discard) != io.Discard || newDuoEvents(io.Discard, "north_sky_cam", time.Time{}).observe(io.Discard) != io.Discard {
		t.Fatal("observer on unmonitored session")
	}
	last := map[string]time.Time{}
	t0 := time.Unix(100, 0)
	record := pauseRecord{d, 1200, []gwell.PauseSample{{AtMS: 100000, Drops: -1, WritingMS: 400}}}
	record.emit(last, t0)
	record.emit(last, t0.Add(29*time.Second))
	record.events.camera = "north"
	record.emit(last, t0)
	record.events.camera = "unexpected\nvalue"
	record.emit(last, t0)
	s := b.String()
	if strings.Count(s, "\n") != 2 || !strings.HasPrefix(s, "duo camera=east stage=video_pause utc=1970-01-01T00:01:40Z gap_ms=1200 history=[") || !strings.Contains(s, "camera=north ") || !strings.Contains(s, "\"Drops\":-1") || strings.Contains(s, "unexpected") {
		t.Fatal("unsafe or incomplete event")
	}
}
func TestDuoPauseFullQueue(t *testing.T) {
	l := pauseLog{}
	l.once.Do(func() { l.queue = make(chan pauseRecord, 1) })
	l.submit(pauseRecord{})
	done := make(chan struct{})
	go func() { l.submit(pauseRecord{}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full log queue blocked sampler")
	}
}
