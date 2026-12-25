package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

type observedVideo struct {
	io.Writer
	events duoEvents
}

// One bounded queue for both cameras. Slow log consumers cannot stall
// packet reception or accumulate goroutines across session retries.
type pauseLog struct {
	once  sync.Once
	queue chan pauseRecord
}
type pauseRecord struct {
	events  duoEvents
	gap     int64
	samples []gwell.PauseSample
}

var sitePauses pauseLog

func (d duoEvents) observe(w io.Writer) io.Writer {
	if d.out == io.Discard || (d.camera != "north" && d.camera != "east") {
		return w
	}
	v := observedVideo{w, d}
	if t, ok := w.(*writeTracker); ok && d.camera == "east" && t.cleaner != nil {
		t.cleaner.evidence = &eastEvidence{}
		return &eastVideo{observedVideo: v, counts: t.cleaner.evidence}
	}
	return v
}
func (v observedVideo) DuoPause(gap int64, samples []gwell.PauseSample) {
	sitePauses.submit(pauseRecord{v.events, gap, samples})
}

func (l *pauseLog) submit(r pauseRecord) {
	l.once.Do(func() {
		l.queue = make(chan pauseRecord, 4)
		go func() {
			last := make(map[string]time.Time)
			for record := range l.queue {
				record.emit(last, time.Now())
			}
		}()
	})
	select {
	case l.queue <- r:
	default:
	}
}

func (r pauseRecord) emit(last map[string]time.Time, now time.Time) {
	c := r.events.camera
	if (c != "east" && c != "north") || len(r.samples) == 0 || len(r.samples) > 6 {
		return
	}
	if t, ok := last[c]; ok && now.Sub(t) < 30*time.Second {
		return
	}
	last[c] = now
	b, err := json.Marshal(r.samples)
	if err != nil {
		return
	}
	stamp := time.UnixMilli(r.samples[len(r.samples)-1].AtMS).UTC().Format(time.RFC3339Nano)
	fmt.Fprintf(r.events.out, "duo camera=%s stage=video_pause utc=%s gap_ms=%d history=%s\n", c, stamp, r.gap, b)
}
