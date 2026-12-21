package gwell

import (
	"bufio"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Only numeric fields cross the diagnostic boundary. No payloads, peer
// identifiers, socket names or errors belong in a pause report.
type PauseSample struct {
	trackFragments                                              bool
	fragmented, partial                                         uint64
	AtMS                                                        int64
	UDP                                                         uint64
	Drops                                                       int64 // -1 when this socket is not visible in procfs
	KCPReady                                                    bool
	Next, Missing, Buffered, Ordered, Old, Ahead, ACKs, PeerUNA uint32
	VideoAgeMS, WritingMS, MaxWriteMS                           int64
	Bytes                                                       uint64
}

type pauseSink interface {
	DuoPause(gapMS int64, history []PauseSample)
}

type pauseWatch struct {
	udp atomic.Uint64
	// The writer never holds mu while calling the publisher or logging.
	mu               sync.Mutex
	last, writing    time.Time
	bytes            uint64
	longest, resumed time.Duration
}

func (p *pauseWatch) write(w io.Writer, b []byte) (int, error) {
	if p == nil {
		return w.Write(b)
	}
	p.begin(time.Now())
	n, err := w.Write(b)
	p.end(time.Now(), n)
	return n, err
}

func (p *pauseWatch) begin(now time.Time) {
	p.mu.Lock()
	p.writing = now
	p.mu.Unlock()
}

func (p *pauseWatch) end(now time.Time, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.longest = max(p.longest, now.Sub(p.writing))
	p.writing = time.Time{}
	if n > 0 {
		// Preserve pauses which ended between two observations.
		if !p.last.IsZero() {
			p.resumed = max(p.resumed, now.Sub(p.last))
		}
		p.last = now
		p.bytes += uint64(n)
	}
}

func (p *pauseWatch) progress(now time.Time, x *PauseSample) (time.Duration, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last.IsZero() {
		return 0, false
	}
	age := max(time.Duration(0), now.Sub(p.last))
	x.AtMS = now.UnixMilli()
	x.VideoAgeMS = age.Milliseconds()
	if !p.writing.IsZero() {
		x.WritingMS = max(int64(0), now.Sub(p.writing).Milliseconds())
	}
	x.MaxWriteMS = p.longest.Milliseconds()
	x.Bytes = p.bytes
	gap := max(age, p.resumed)
	p.resumed, p.longest = 0, 0
	return gap, true
}

func (k *KCPConn) pauseStats(x *PauseSample) {
	// A blocked KCP flush must not suppress evidence of the pause.
	if !k.mu.TryLock() {
		return
	}
	defer k.mu.Unlock()
	x.KCPReady = true
	if x.trackFragments {
		k.trackFragments = true
		x.fragmented, x.partial = k.fragmented, k.partial
	}
	x.Next, x.PeerUNA = k.rcvNxt, k.peerUna
	x.Buffered, x.Ordered = uint32(len(k.rcvBuf)), uint32(len(k.rcvQueue))
	x.Old, x.Ahead, x.ACKs = k.snDropOld, k.snDropAhead, k.directDataACKs
	if x.Buffered > 0 {
		// Unsigned subtraction handles wrap in the bounded receive window.
		x.Missing = k.rcvBuf[len(k.rcvBuf)-1].sn - k.rcvNxt + 1 - x.Buffered
	}
}

func socketInode(pc sessionUDP) string {
	u, ok := pc.(*net.UDPConn)
	if !ok {
		return ""
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return ""
	}
	var inode string
	_ = raw.Control(func(fd uintptr) {
		path, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10))
		if err == nil && strings.HasPrefix(path, "socket:[") && strings.HasSuffix(path, "]") {
			inode = path[8 : len(path)-1]
		}
	})
	return inode
}

func readDrops(r io.Reader, inode string) int64 {
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) >= 13 && f[9] == inode {
			if n, err := strconv.ParseInt(f[len(f)-1], 10, 64); err == nil && n >= 0 {
				return n
			}
			return -1
		}
	}
	return -1
}

func socketDrops(inode string) int64 {
	if inode == "" {
		return -1
	}
	// The streaming socket is opened with ListenUDP("udp4"). Match by
	// inode so an unrelated socket reusing the port cannot supply counts.
	f, err := os.Open("/proc/net/udp")
	if err != nil {
		return -1
	}
	defer f.Close()
	return readDrops(f, inode)
}

type pauseHistory struct {
	recent     []PauseSample
	reported   bool
	lastReport time.Time
}

func (h *pauseHistory) observe(now time.Time, x PauseSample, gap time.Duration, sink pauseSink) {
	if len(h.recent) == 6 {
		copy(h.recent, h.recent[1:])
		h.recent = h.recent[:5]
	}
	h.recent = append(h.recent, x)
	if gap < time.Second {
		h.reported = false
		return
	}
	if h.reported || (!h.lastReport.IsZero() && now.Sub(h.lastReport) < 30*time.Second) {
		return
	}
	h.reported = true
	h.lastReport = now
	sink.DuoPause(gap.Milliseconds(), append([]PauseSample(nil), h.recent...))
}

func (p *pauseWatch) run(stop <-chan struct{}, pc sessionUDP, k *KCPConn, sink pauseSink) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	inode := socketInode(pc)
	var h pauseHistory
	input, track := sink.(interface {
		DuoInputSample(int64, bool, uint64, uint64)
	})
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			now := time.Now()
			x := PauseSample{UDP: p.udp.Load()}
			gap, ok := p.progress(now, &x)
			if !ok {
				continue
			}
			x.trackFragments = track
			k.pauseStats(&x)
			if track {
				input.DuoInputSample(x.AtMS, x.KCPReady, x.fragmented, x.partial)
			}
			x.Drops = socketDrops(inode)
			h.observe(now, x, gap, sink)
		}
	}
}
