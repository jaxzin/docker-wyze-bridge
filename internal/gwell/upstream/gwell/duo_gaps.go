package gwell

import (
	"encoding/binary"
	"sort"
	"sync"
	"time"
)

// Internal East-only observation. The producer of an ACK cannot know whether
// its peer received it. Count local writes of data-ACK datagrams only.
type gapSink interface {
	DuoGapHistory(func(int64) ([][]int64, []int64, bool))
}

type ackSecond struct {
	second int64
	// For direct and scheduled sends: count, failures and max write time in us.
	stats [6]int64
}

type gapACK struct {
	count, failures, firstUS, maxWriteUS int64
}

type gapSpan struct {
	start, end                                            time.Time
	udpStart                                              uint64
	reads, holes, pending, peak, repeat, ahead, longestUS int64
	direct, queued                                        gapACK
}

// A span is the union of overlapping holes. Track each missing sequence
// separately so filling one never clears another. No sequence leaves memory.
type gapHistory struct {
	recent         [36]ackSecond
	mu             sync.Mutex
	udp            func() uint64
	high           uint32
	missing        [512]time.Time
	live           gapSpan
	past           [8]gapSpan
	omittedThrough int64
}

// Called under the data KCP lock. Only the receive loop updates the holes.
// The receive window is set to 512 before this observer is installed.
func (g *gapHistory) push(sn uint32, buffered int, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	x := &g.live
	delta := int32(sn - g.high)
	if delta == 0 && x.pending == 0 {
		g.high++
		return
	}
	if delta >= 0 {
		if delta > 0 {
			if x.pending == 0 {
				*x = gapSpan{start: now, udpStart: g.udp()}
			}
			// KCP already rejected anything at or beyond next + 512.
			for i := int32(0); i < delta; i++ {
				g.missing[(g.high+uint32(i))%512] = now
			}
			x.holes += int64(delta)
			x.pending += int64(delta)
		}
		g.high = sn + 1
	} else {
		slot := &g.missing[sn%512]
		if slot.IsZero() {
			if x.pending > 0 {
				x.repeat++
			}
			return
		}
		x.longestUS = max(x.longestUS, now.Sub(*slot).Microseconds())
		*slot = time.Time{}
		x.pending--
	}
	x.peak = max(x.peak, int64(buffered))
	if x.pending == 0 {
		x.end = now
		x.reads = int64(g.udp() - x.udpStart)
		g.retain(*x)
		*x = gapSpan{}
	}
}

func (g *gapHistory) old(ahead bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.live.pending > 0 {
		if ahead {
			g.live.ahead++
		} else {
			g.live.repeat++
		}
	}
}

// Keep the longest recent closures. Remember loss of coverage even when a
// small episode is immediately evicted. Live gaps always have a separate slot.
func (g *gapHistory) retain(x gapSpan) {
	j := 0
	for i, r := range g.past {
		if r.end.IsZero() || x.end.Sub(r.end) > 32*time.Second {
			if !r.end.IsZero() {
				g.omittedThrough = max(g.omittedThrough, r.end.UnixMilli())
			}
			g.past[i] = x
			return
		}
		if r.end.Sub(r.start) < g.past[j].end.Sub(g.past[j].start) {
			j = i
		}
	}
	if x.end.Sub(x.start) > g.past[j].end.Sub(g.past[j].start) {
		x, g.past[j] = g.past[j], x
	}
	g.omittedThrough = max(g.omittedThrough, x.end.UnixMilli())
}

func (g *gapHistory) sent(direct, ok bool, begin, end time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Include quiet and recovery periods, even when there is no known hole.
	second := end.Unix()
	b := &g.recent[uint64(second)%uint64(len(g.recent))]
	if b.second != second {
		*b = ackSecond{second: second}
	}
	pos := 0
	if !direct {
		pos = 3
	}
	b.stats[pos]++
	if !ok {
		b.stats[pos+1]++
	}
	b.stats[pos+2] = max(b.stats[pos+2], end.Sub(begin).Microseconds())
	x := &g.live
	if x.pending == 0 || begin.Before(x.start) {
		return
	}
	a := &x.queued
	if direct {
		a = &x.direct
	}
	if a.count == 0 {
		a.firstUS = begin.Sub(x.start).Microseconds()
	}
	a.count++
	if !ok {
		a.failures++
	}
	a.maxWriteUS = max(a.maxWriteUS, end.Sub(begin).Microseconds())
}

// Columns: observed open/close UTC ms (zero close means open), elapsed us,
// holes seen, still missing, longest completed hole us, peak buffered,
// UDP read delta, repeated and beyond-window segments, then for each of
// direct and scheduled: sends, failed/short, first offset us, max write us.
// A timing field with a zero count is unavailable.
func (g *gapHistory) snapshot(from int64) ([][]int64, []int64, bool) {
	g.mu.Lock()
	now := time.Now()
	active, past, trim := g.live, g.past, g.omittedThrough >= from && g.omittedThrough != 0
	// Aggregate whole wall-clock seconds, including the observed part of this second.
	lo := from / 1000
	if lo < now.Unix()-35 {
		lo = now.Unix() - 35
		trim = true
	}
	totals := []int64{lo, now.UnixMilli(), 0, 0, 0, 0, 0, 0}
	for i := range g.recent {
		b := &g.recent[i]
		if b.second < lo || b.second > now.Unix() {
			continue
		}
		for j, n := range b.stats {
			if j%3 == 2 {
				totals[j+2] = max(totals[j+2], n)
			} else {
				totals[j+2] += n
			}
		}
	}
	if active.pending > 0 {
		active.reads = int64(g.udp() - active.udpStart)
	}
	g.mu.Unlock()
	rows := make([][]int64, 0, len(past)+1)
	add := func(x gapSpan) {
		end := x.end
		var closeMS int64
		if end.IsZero() {
			end = now
		} else {
			closeMS = end.UnixMilli()
		}
		a, b := x.direct, x.queued
		rows = append(rows, []int64{x.start.UnixMilli(), closeMS, end.Sub(x.start).Microseconds(),
			x.holes, x.pending, x.longestUS, x.peak, x.reads, x.repeat, x.ahead,
			a.count, a.failures, a.firstUS, a.maxWriteUS, b.count, b.failures, b.firstUS, b.maxWriteUS})
	}
	if active.pending > 0 {
		add(active)
	}
	for _, x := range past {
		if !x.end.IsZero() && x.end.UnixMilli() >= from {
			add(x)
		}
	}
	// Drop shortest completed rows first if the log budget fills.
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i][1] == 0 || rows[j][1] == 0 {
			return rows[i][1] < rows[j][1]
		}
		return rows[i][2] > rows[j][2]
	})
	return rows, totals, trim
}

// The callback in flushLocked already holds the KCP lock. Do not acquire
// that lock here or hold the observer lock across network I/O.
func (s *Session) sendObserved(r mtpRoute, data []byte, direct bool) {
	k := s.dataKCP
	if k == nil || k.gaps == nil || len(data) < 6+IKCP_OVERHEAD ||
		data[10] != IKCP_CMD_ACK || binary.LittleEndian.Uint32(data[6:]) != k.conv {
		s.sendRoute(r, data)
		return
	}
	t := time.Now()
	ok := s.writeRoute(r, data)
	k.gaps.sent(direct, ok, t, time.Now())
}
