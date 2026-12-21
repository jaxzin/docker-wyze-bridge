package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

func testInputClock(ms uint64) []byte {
	body := bytes.Repeat([]byte{42}, 54)
	copy(body, "gwell-sei: 1.0.1")
	binary.LittleEndian.PutUint64(body[20:], ms)
	data := []byte{0, 0, 0, 1, 6, 5, 54}
	for _, b := range body {
		if b <= 3 && data[len(data)-1] == 0 && data[len(data)-2] == 0 {
			data = append(data, 3)
		}
		data = append(data, b)
	}
	return append(data, 128)
}

func TestEastPictureIntervalsAndIsolation(t *testing.T) {
	var out bytes.Buffer
	src := testInputClock(1000)
	// Two slices of the IDR picture and one following picture.
	src = append(src, 0, 0, 1, 0x65, 0x80, 0, 0, 1, 0x65, 0x40, 0, 0, 1, 0x41, 0x80)
	src = append(src, testInputClock(5296)...)
	for _, cam := range []string{"east", "north"} {
		var video bytes.Buffer
		w := newVideoTracker(&video, cam)
		v := (duoEvents{out: &out, camera: cam}).observe(w)
		for i := range src {
			if _, err := v.Write(src[i : i+1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.flushVideo(); err != nil || !bytes.Equal(video.Bytes(), src) {
			t.Fatal("changed video")
		}
		if cam == "north" {
			if _, ok := v.(*eastVideo); ok || w.cleaner.evidence != nil {
				t.Fatal("instrumented North")
			}
			continue
		}
		e := v.(*eastVideo).counts
		x := e.recent[0]
		if e.used != 1 || x.DeltaMS != 4296 || x.Pictures != 2 || x.Keyframes != 1 {
			t.Fatal("wrong interval")
		}
	}
	if out.Len() != 0 {
		t.Fatal("logged without a pause")
	}
}

func TestEastPostPause(t *testing.T) {
	w := newVideoTracker(shortVideoWriter{}, "east")
	v := (duoEvents{out: &bytes.Buffer{}, camera: "east"}).observe(w).(*eastVideo)
	// Keep the existing immediate pause logger isolated from the test writer.
	v.events.out = io.Discard
	now := time.Now()
	ms := now.UnixMilli()
	v.DuoInputSample(ms, true, 17, 4)
	v.DuoPause(1200, []gwell.PauseSample{{AtMS: ms}})
	if _, err := w.Write([]byte{0, 0, 1, 0x41, 0x80}); err != io.ErrShortWrite {
		t.Fatal("missing short write")
	}
	for i := 1; i <= 25; i++ {
		v.counts.clock(testPayload(uint64(i * 4000)))
	}
	if v.summary(ms+27999) != nil {
		t.Fatal("premature report")
	}
	v.fragmented, v.partial = 21, 5
	r := v.summary(ms + 28000)
	if r == nil || r.Fragmented != 4 || r.Partial != 1 || r.FailedWrites != 1 || len(r.Intervals) != 16 || v.summary(ms+30001) != nil {
		t.Fatal("bad summary")
	}
	var out bytes.Buffer
	rec := inputRecord{&out, *r}
	last := rec.emit(time.Time{}, now)
	last = rec.emit(last, now.Add(29*time.Second))
	rec.emit(last, now.Add(30*time.Second))
	if strings.Count(out.String(), "\n") != 2 || out.Len() > 6400 || strings.Contains(out.String(), "camera=") || strings.Contains(out.String(), "gwell") {
		t.Fatal("unbounded or identifying log")
	}
	v.armed = ms
	v.ready = false
	if got := v.summary(ms + 29000); got.Fragmented != -1 || got.Partial != -1 {
		t.Fatal("unknown counted as zero")
	}
}

func testPayload(ms uint64) []byte {
	p := make([]byte, 54)
	copy(p, "gwell-sei: 1.0.1")
	binary.LittleEndian.PutUint64(p[20:], ms)
	return p
}
