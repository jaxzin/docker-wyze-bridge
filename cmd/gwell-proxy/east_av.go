package main

import "encoding/binary"

// One instance per East writer. Only the existing ordered receive loop updates
// this state. A snapshot crosses to the sampler under eastEvidence.mu.
type avMeter struct {
	window       avWindow
	previous     uint64
	video, audio uint64
	lengths      uint16
	low          byte
	odd, extra   bool
	zeros        int
	header       bool
	slice        byte
}

type avWindow struct {
	headers, complete, declared, received, pending uint64
	other, faults, unassigned                      uint64
	steps, ticks, maxStep, breaks                  uint64
	starts, idrs, forbidden                        uint64
}

// DuoAVChunk runs synchronously before the bridge removes its 28-byte header.
// The view belongs to the caller. Never store it, log it or change media flow.
func (v *eastVideo) DuoAVChunk(p []byte, marked, valid bool) {
	v.counts.av.observe(p, marked, valid)
}

func (a *avMeter) resetRecord() {
	a.video, a.audio, a.lengths = 0, 0, 0
	a.odd, a.extra = false, false
	a.low = 0
}

func (a *avMeter) fault() {
	a.window.faults++
	a.resetRecord()
	a.previous, a.zeros, a.header, a.slice = 0, 0, false, 0
}

func (a *avMeter) observe(p []byte, marked, valid bool) {
	if !valid || (marked && len(p) < 28) {
		a.fault()
		return
	}
	if marked {
		if a.video != 0 || a.audio != 0 || a.lengths != 0 {
			a.fault()
		}
		a.resetRecord()
		if p[5] != 0 {
			a.window.other++
			a.previous, a.zeros, a.header, a.slice = 0, 0, false, 0
			return
		}
		a.extra = p[4]&1 != 0
		a.lengths = binary.LittleEndian.Uint16(p[6:8])
		if a.lengths > 64 { // upper limit used by the reference player
			a.fault()
			return
		}
		a.video = uint64(binary.LittleEndian.Uint32(p[8:12]))
		if a.video != 0 {
			a.window.headers++
			a.window.declared += a.video
			a.timestamp(binary.LittleEndian.Uint64(p[12:20]))
		} else {
			a.window.other++
		}
		p = p[28:]
	}
	// The audio size table and audio data can each span multiple messages.
	for a.lengths != 0 && len(p) != 0 {
		if a.odd {
			a.audio += uint64(a.low) | uint64(p[0])<<8
			a.lengths--
			a.low = 0
		} else {
			a.low = p[0]
		}
		a.odd = !a.odd
		p = p[1:]
	}
	skip := min(uint64(len(p)), a.audio)
	a.audio -= skip
	p = p[skip:]
	if a.video != 0 {
		n := min(uint64(len(p)), a.video)
		a.window.received += n
		a.scan(p[:n])
		p = p[n:]
		a.video -= n
		if a.video == 0 {
			a.window.complete++
		}
	}
	if len(p) != 0 {
		// Possible extension, padding, or loss of record alignment. Never
		// classify unknown bytes as video, even if they contain a start code.
		a.window.unassigned += uint64(len(p))
		if !a.extra {
			a.fault()
		}
	}
}

// PTS is in unverified camera ticks. Exclude zero, resets and implausibly
// large steps. Never report an absolute value or assume a millisecond unit.
func (a *avMeter) timestamp(pts uint64) {
	prev := a.previous
	a.previous = pts
	switch {
	case pts == 0:
		a.window.breaks++
	case prev == 0:
	case pts <= prev || pts-prev > 0xffffffff:
		a.window.breaks++
	default:
		d := pts - prev
		a.window.steps++
		a.window.ticks += d
		a.window.maxStep = max(a.window.maxStep, d)
	}
}

// Count apparent first slices only within declared video bytes. This is not
// a decoder or a parameter-set check. Retain only prefix state across chunks.
func (a *avMeter) scan(p []byte) {
	for _, b := range p {
		if a.header {
			a.header = false
			if b&31 == 1 || b&31 == 5 {
				a.slice = b
			}
			continue
		}
		if a.slice != 0 {
			if b&0x80 != 0 {
				if a.slice&0x80 != 0 {
					a.window.forbidden++
				} else {
					a.window.starts++
					if a.slice&31 == 5 {
						a.window.idrs++
					}
				}
			}
			a.slice = 0
		}
		if b == 0 {
			a.zeros = min(a.zeros+1, 3)
		} else {
			a.header = b == 1 && a.zeros >= 2
			a.zeros = 0
		}
	}
}

func (a *avMeter) take() avWindow {
	x := a.window
	x.pending = a.video
	a.window = avWindow{}
	return x
}

// Named columns align by index with Intervals. Header arrival and record
// completion can fall on opposite sides of a clock tag. Pending is a gauge.
func avColumns(xs []pictureInterval) map[string][]uint64 {
	if len(xs) == 0 {
		return nil
	}
	m := make(map[string][]uint64)
	for _, x := range xs {
		v := x.av
		m["Headers"] = append(m["Headers"], v.headers)
		m["Complete"] = append(m["Complete"], v.complete)
		m["Declared"] = append(m["Declared"], v.declared)
		m["Received"] = append(m["Received"], v.received)
		m["Pending"] = append(m["Pending"], v.pending)
		m["Other"] = append(m["Other"], v.other)
		m["Faults"] = append(m["Faults"], v.faults)
		m["Unassigned"] = append(m["Unassigned"], v.unassigned)
		m["Steps"] = append(m["Steps"], v.steps)
		m["Ticks"] = append(m["Ticks"], v.ticks)
		m["MaxStep"] = append(m["MaxStep"], v.maxStep)
		m["Breaks"] = append(m["Breaks"], v.breaks)
		m["Starts"] = append(m["Starts"], v.starts)
		m["IDRs"] = append(m["IDRs"], v.idrs)
		m["Forbidden"] = append(m["Forbidden"], v.forbidden)
	}
	return m
}
