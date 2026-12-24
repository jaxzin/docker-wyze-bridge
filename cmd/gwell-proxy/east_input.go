package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

// Numeric metadata only. Never retain the encoded data or absolute camera clock in a report.
type pictureInterval struct {
	av                  avWindow
	AtMS, DeltaMS       int64
	Pictures, Keyframes uint32
}
type eastEvidence struct {
	av avMeter
	// The single video writer owns these three values.
	previous       int64
	pictures, keys uint32
	failed         atomic.Uint64
	mu             sync.Mutex
	recent         [16]pictureInterval
	used           int
}

func (e *eastEvidence) picture(key bool) {
	e.pictures++
	if key {
		e.keys++
	}
}
func (e *eastEvidence) clock(payload []byte) {
	const tag = "gwell-sei: 1.0.1"
	i := bytes.Index(payload, []byte(tag))
	if i < 0 {
		return
	}
	start := i + len(tag) + 4
	if start+8 > len(payload) {
		return
	}
	ms := int64(binary.LittleEndian.Uint64(payload[start:]))
	if ms <= 0 {
		return
	}
	window := e.av.take()
	if e.previous != 0 {
		x := pictureInterval{av: window, AtMS: time.Now().UnixMilli(), DeltaMS: ms - e.previous, Pictures: e.pictures, Keyframes: e.keys}
		e.mu.Lock()
		if e.used == len(e.recent) {
			copy(e.recent[:], e.recent[1:])
			e.used--
		}
		e.recent[e.used] = x
		e.used++
		e.mu.Unlock()
	}
	e.previous = ms
	e.pictures, e.keys = 0, 0
}

type inputSummary struct {
	ACK                 []int64             `json:"ACK,omitempty"`
	KCP                 *[][]int64          `json:"KCP,omitempty"`
	KCPTrimmed          bool                `json:"KCPTrimmed,omitempty"`
	AV                  map[string][]uint64 `json:"AV,omitempty"`
	PauseMS, SampleMS   int64
	Fragmented, Partial int64 // -1 when either endpoint of the counter delta was unavailable
	FailedWrites        uint64
	Intervals           []pictureInterval
}
type eastVideo struct {
	gaps func(int64) ([][]int64, []int64, bool)
	observedVideo
	counts *eastEvidence
	// Only the existing pause sampler accesses this state.
	armed                                                         int64
	ready, baseReady                                              bool
	fragmented, partial, baseFragments, basePartial, baseFailures uint64
}

func (v *eastVideo) DuoGapHistory(snapshot func(int64) ([][]int64, []int64, bool)) { v.gaps = snapshot }

func (v *eastVideo) DuoPause(gap int64, samples []gwell.PauseSample) {
	v.observedVideo.DuoPause(gap, samples)
	if len(samples) == 0 || v.armed != 0 {
		return
	}
	v.armed = samples[len(samples)-1].AtMS
	v.baseReady, v.baseFragments, v.basePartial = v.ready, v.fragmented, v.partial
	v.baseFailures = v.counts.failed.Load()
}

func (v *eastVideo) DuoInputSample(now int64, ready bool, fragmented, partial uint64) {
	v.ready, v.fragmented, v.partial = ready, fragmented, partial
	if report := v.summary(now); report != nil {
		inputReports.submit(v.events.out, *report)
	}
}

func (v *eastVideo) summary(now int64) *inputSummary {
	// Allow catch-up bursts before the next eligible 30-second trigger.
	if v.armed == 0 || now-v.armed < 28000 {
		return nil
	}
	r := &inputSummary{PauseMS: v.armed, SampleMS: now, Fragmented: -1, Partial: -1, FailedWrites: v.counts.failed.Load() - v.baseFailures}
	if v.baseReady && v.ready && v.fragmented >= v.baseFragments && v.partial >= v.basePartial {
		r.Fragmented = int64(v.fragmented - v.baseFragments)
		r.Partial = int64(v.partial - v.basePartial)
	}
	e := v.counts
	r.Intervals = make([]pictureInterval, 0, len(e.recent))
	e.mu.Lock()
	for _, x := range e.recent[:e.used] {
		if x.AtMS >= v.armed-4000 && x.AtMS <= now {
			r.Intervals = append(r.Intervals, x)
		}
	}
	e.mu.Unlock()
	r.AV = avColumns(r.Intervals)
	if v.gaps != nil {
		rows, ack, trim := v.gaps(v.armed - 4000)
		r.KCP = &rows
		r.ACK = ack
		r.KCPTrimmed = trim
	}
	v.armed = 0
	return r
}

type inputRecord struct {
	out     io.Writer
	summary inputSummary
}
type inputLog struct {
	once  sync.Once
	queue chan inputRecord
}

var inputReports inputLog

func (l *inputLog) submit(w io.Writer, r inputSummary) {
	l.once.Do(func() {
		l.queue = make(chan inputRecord, 1)
		go func() {
			var last time.Time
			for x := range l.queue {
				last = x.emit(last, time.Now())
			}
		}()
	})
	select {
	case l.queue <- inputRecord{w, r}:
	default:
	}
}

func (x inputRecord) emit(last, now time.Time) time.Time {
	if !last.IsZero() && now.Sub(last) < 30*time.Second {
		return last
	}
	// Keep the pre-existing clock and AV evidence at its original priority.
	rows, ack, trimmed := x.summary.KCP, x.summary.ACK, x.summary.KCPTrimmed
	x.summary.ACK = nil
	x.summary.KCP = nil
	x.summary.KCPTrimmed = false
	b, err := json.Marshal(x.summary)
	if len(b) > 3072 && x.summary.AV != nil {
		// Keep the existing report if the additional series does not fit.
		x.summary.AV = nil
		b, err = json.Marshal(x.summary)
	}
	if err != nil || len(b) > 3072 {
		return last
	}
	if rows != nil {
		x.summary.ACK = ack
		for n := len(*rows); n >= 0; n-- {
			cut := (*rows)[:n]
			x.summary.KCP = &cut
			x.summary.KCPTrimmed = trimmed || n < len(*rows)
			if full, marshalErr := json.Marshal(x.summary); marshalErr == nil && len(full) <= 3072 {
				b = full
				break
			}
		}
	}
	fmt.Fprintf(x.out, "duo stage=input_after_pause summary=%s\n", b)
	return now
}
