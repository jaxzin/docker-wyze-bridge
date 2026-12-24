package main

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"testing"
	"time"
)

func TestKCPGapScopeAndReport(t *testing.T) {
	type receiver interface {
		DuoGapHistory(func(int64) ([][]int64, []int64, bool))
	}
	for _, name := range []string{"north", "east", "south", "west", "zenith", "unknown"} {
		v := (duoEvents{out: &bytes.Buffer{}, camera: name}).observe(newVideoTracker(io.Discard, name))
		if _, ok := v.(receiver); ok != (name == "east") {
			t.Fatal("incorrect observer scope", name)
		}
	}
	if _, ok := (duoEvents{out: io.Discard, camera: "east"}).observe(newVideoTracker(io.Discard, "east")).(receiver); ok {
		t.Fatal("observer enabled without a diagnostic output")
	}
	v := (duoEvents{out: &bytes.Buffer{}, camera: "east"}).observe(newVideoTracker(io.Discard, "east")).(*eastVideo)
	now := time.Now()
	v.armed = now.UnixMilli()
	start := v.armed
	calls := 0
	window := []int64{start / 1000, (start + 28000), 10, 1, 30, 20, 2, 40}
	rows := [][]int64{{start, 0, 4000, 1, 1, 0, 20, 21, 0, 0, 20, 1, 4, 20, 1, 0, 12, 30}}
	v.DuoGapHistory(func(from int64) ([][]int64, []int64, bool) {
		if from != start-4000 {
			t.Fatal("history bound")
		}
		calls++
		return rows, window, false
	})
	if v.summary(start+27999) != nil || calls != 0 {
		t.Fatal("early report")
	}
	got := v.summary(start + 28000)
	if got == nil || calls != 1 || got.KCP == nil || !reflect.DeepEqual(*got.KCP, rows) || !reflect.DeepEqual(got.ACK, window) || v.summary(start+30000) != nil {
		t.Fatal("timing or counters")
	}
	var buf bytes.Buffer
	emit := func() inputSummary {
		buf.Reset()
		rec := inputRecord{&buf, *got}
		if !rec.emit(time.Time{}, now).Equal(now) {
			t.Fatal("missing output")
		}
		size := buf.Len()
		rec.emit(now, now.Add(29*time.Second))
		if buf.Len() != size {
			t.Fatal("rate limit")
		}
		body := bytes.TrimSpace(bytes.TrimPrefix(buf.Bytes(), []byte("duo stage=input_after_pause summary=")))
		var s inputSummary
		if len(body) > 3072 || json.Unmarshal(body, &s) != nil {
			t.Fatal("report limit")
		}
		return s
	}
	if s := emit(); s.KCP == nil || s.KCPTrimmed || !reflect.DeepEqual(*s.KCP, rows) || !reflect.DeepEqual(s.ACK, window) {
		t.Fatal("numeric data")
	}
	// Force overflow. Never displace the original timing and AV evidence.
	for i := 0; i < 16; i++ {
		got.Intervals = append(got.Intervals, pictureInterval{AtMS: start, DeltaMS: 4000, Pictures: 60, Keyframes: 1})
	}
	got.AV = map[string][]uint64{"Headers": make([]uint64, 16)}
	for i := 0; i < 8; i++ {
		large := make([]int64, 18)
		for j := range large {
			large[j] = 1 << 60
		}
		rows = append(rows, large)
	}
	got.KCP = &rows
	s := emit()
	if !s.KCPTrimmed || s.KCP == nil || len(*s.KCP) >= len(rows) || len(*s.KCP) == 0 ||
		!reflect.DeepEqual((*s.KCP)[0], rows[0]) || !reflect.DeepEqual(s.Intervals, got.Intervals) ||
		!reflect.DeepEqual(s.AV, got.AV) || !reflect.DeepEqual(s.ACK, window) {
		t.Fatal("incorrect truncation")
	}
}
