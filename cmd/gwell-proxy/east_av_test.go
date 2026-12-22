package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
	"io"
	"reflect"
	"testing"
	"time"
)

func testAVHeader(pts uint64, size uint32) []byte {
	b := make([]byte, 28)
	copy(b, []byte{255, 255, 255, 136})
	binary.LittleEndian.PutUint32(b[8:], size)
	binary.LittleEndian.PutUint64(b[12:], pts)
	return b
}

func TestAVMeterPartitions(t *testing.T) {
	// Two audio lengths and payloads with an apparent picture in the audio.
	audio := []byte{5, 0, 1, 0, 0, 0, 1, 0x65, 0x80, 0}
	video := []byte{0, 0, 0, 1, 0x65, 0x80, 0, 0, 1, 0x41, 0x40, 0, 0, 1, 0x41, 0x80, 0, 0, 1, 0x85, 0x80}
	h := testAVHeader(8000, uint32(len(video)))
	h[6] = 2
	full := append(append(h, audio...), video...)
	original := bytes.Clone(full)
	for i := 28; i <= len(full); i++ {
		var a avMeter
		a.observe(full[:i], true, true)
		for j := i; j < len(full); j++ {
			a.observe(full[j:j+1], false, true)
		}
		n := uint64(len(video))
		want := avWindow{headers: 1, complete: 1, declared: n, received: n, starts: 2, idrs: 1, forbidden: 1}
		if got := a.take(); got != want {
			t.Fatalf("partition %d: %+v", i, got)
		}
		if !bytes.Equal(full, original) {
			t.Fatal("mutated input")
		}
	}
}

func TestAVAccounting(t *testing.T) {
	var a avMeter
	a.observe(append(testAVHeader(100, 5), 0, 0), true, true)
	if x := a.take(); x.pending != 3 || x.complete != 0 || x.received != 2 {
		t.Fatal(x)
	}
	a.observe([]byte{1, 0x41, 0x80}, false, true)
	// Audio-only records must not replace the video timestamp.
	audio := testAVHeader(199999, 0)
	audio[6] = 1
	a.observe(append(audio, 1, 0, 42), true, true)
	for _, pts := range []uint64{167, 4330, 4330, 0, 8, 4, 1 << 48} {
		a.observe(append(testAVHeader(pts, 1), 1), true, true)
	}
	x := a.take()
	if x.headers != 7 || x.complete != 8 || x.received != 10 || x.pending != 0 || x.other != 1 || x.starts != 1 || x.steps != 2 || x.ticks != 4230 || x.maxStep != 4163 || x.breaks != 4 || x.faults != 0 {
		t.Fatal(x)
	}
	if a.take() != (avWindow{}) {
		t.Fatal("state carried into next interval")
	}
}

func TestAVIncompleteAndUnknown(t *testing.T) {
	var a avMeter
	a.observe(testAVHeader(100, 100), true, true)
	a.observe(testAVHeader(4230, 1), true, true)
	a.observe([]byte{0, 1}, false, true)
	a.observe(testAVHeader(12, 1)[:27], true, true)
	a.observe(testAVHeader(13, 1), true, false)
	h := testAVHeader(14, 2)
	h[6] = 65
	a.observe(h, true, true)
	h[5] = 1
	a.observe(h, true, true)
	h = testAVHeader(15, 1)
	h[4] = 1
	a.observe(append(h, 7, 0, 0, 1, 0x65, 0x80), true, true)
	x := a.take()
	if x.steps != 0 || x.faults != 5 || x.other != 1 || x.unassigned != 6 || x.starts != 0 || x.headers != 3 || x.complete != 2 {
		t.Fatal(x)
	}
}

func TestAVScopeAndReport(t *testing.T) {
	type observer interface{ DuoAVChunk([]byte, bool, bool) }
	for _, cam := range []string{"north", "south", "west", "zenith", "east"} {
		sink := (duoEvents{out: &bytes.Buffer{}, camera: cam}).observe(newVideoTracker(io.Discard, cam))
		if _, ok := sink.(observer); ok != (cam == "east") {
			t.Fatalf("observer on %s", cam)
		}
	}
	if _, ok := (duoEvents{out: io.Discard, camera: "east"}).observe(newVideoTracker(io.Discard, "east")).(observer); ok {
		t.Fatal("disabled observer")
	}
	v := (duoEvents{out: &bytes.Buffer{}, camera: "east"}).observe(newVideoTracker(io.Discard, "east")).(*eastVideo)
	v.events.out = io.Discard
	now := time.Now()
	v.DuoPause(1100, []gwell.PauseSample{{AtMS: now.UnixMilli()}})
	const pts = uint64(770011229933)
	v.DuoAVChunk(append(testAVHeader(pts, 1), 0), true, true)
	v.counts.clock(testPayload(1000))
	for i := 1; i <= 18; i++ {
		for j := 0; j < 60; j++ {
			b := testAVHeader(pts+uint64((i-1)*60+j+1)*66667, 5)
			binary.LittleEndian.PutUint64(b[20:], 998877665544)
			v.DuoAVChunk(append(b, 0, 0, 1, 0x41, 0x80), true, true)
		}
		v.counts.clock(testPayload(uint64(1000 + i*4000)))
	}
	r := v.summary(now.UnixMilli() + 28000)
	if r == nil || len(r.Intervals) != 16 || len(r.AV["Steps"]) != 16 || r.AV["Steps"][0] != 60 || r.AV["Starts"][15] != 60 || r.AV["Ticks"][0] != 4000020 || r.AV["MaxStep"][0] != 66667 {
		t.Fatal("missing aligned counts")
	}
	var buf bytes.Buffer
	emit := func() inputSummary {
		buf.Reset()
		inputRecord{&buf, *r}.emit(time.Time{}, now)
		var got inputSummary
		body := bytes.TrimSpace(bytes.TrimPrefix(buf.Bytes(), []byte("duo stage=input_after_pause summary=")))
		if len(body) > 3072 || json.Unmarshal(body, &got) != nil || len(got.Intervals) != 16 {
			t.Fatal("invalid bounded summary")
		}
		for _, s := range []string{"770011229933", "998877665544", "east", "camera="} {
			if bytes.Contains(body, []byte(s)) {
				t.Fatal("unredacted field")
			}
		}
		return got
	}
	if !reflect.DeepEqual(emit().AV, r.AV) {
		t.Fatal("ordinary report lost columns")
	}
	r.AV["Ticks"] = make([]uint64, 2000)
	if emit().AV != nil {
		t.Fatal("oversize fallback")
	}
}
