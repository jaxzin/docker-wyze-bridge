package gwell

import (
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

type pauses struct {
	gaps    []int64
	samples []PauseSample
}

func (p *pauses) DuoPause(gap int64, x []PauseSample) { p.gaps = append(p.gaps, gap); p.samples = x }

func TestDuoPauseWatch(t *testing.T) {
	var p pauseWatch
	t0 := time.Unix(100, 0)
	var x PauseSample
	p.begin(t0)
	p.end(t0, 0)
	if _, ok := p.progress(t0.Add(time.Minute), &x); ok {
		t.Fatal("no initial output")
	}
	p.begin(t0)
	p.end(t0, 128)
	p.begin(t0.Add(10 * time.Millisecond))
	if gap, ok := p.progress(t0.Add(time.Second), &x); !ok || gap != time.Second || x.WritingMS != 990 || x.Bytes != 128 {
		t.Fatal(gap, x)
	}
	p.end(t0.Add(1200*time.Millisecond), 512)
	x = PauseSample{}
	gap, _ := p.progress(t0.Add(1300*time.Millisecond), &x)
	if gap != 1200*time.Millisecond || x.MaxWriteMS != 1190 || x.VideoAgeMS != 100 || x.Bytes != 640 || x.WritingMS != 0 {
		t.Fatal(gap, x)
	}
	if g, _ := p.progress(t0.Add(1400*time.Millisecond), &x); g != 200*time.Millisecond || x.MaxWriteMS != 0 {
		t.Fatal(g, x)
	}
}

func TestDuoPauseHistory(t *testing.T) {
	var h pauseHistory
	var sink pauses
	start := time.Unix(100, 0)
	tick := func(i int, d time.Duration) {
		h.observe(start.Add(time.Duration(i)*time.Second), PauseSample{UDP: uint64(i)}, d, &sink)
	}
	for i := range 10 {
		tick(i, 999*time.Millisecond)
	}
	tick(10, time.Second)
	tick(11, 2*time.Second)
	if len(sink.gaps) != 1 || sink.gaps[0] != 1000 || len(sink.samples) != 6 || sink.samples[0].UDP != 5 || sink.samples[5].UDP != 10 {
		t.Fatal(sink)
	}
	tick(12, 0)
	tick(39, time.Second)
	if len(sink.gaps) != 1 {
		t.Fatal("repeated before cooldown")
	}
	tick(40, 2*time.Second)
	tick(75, 37*time.Second)
	if len(sink.gaps) != 2 {
		t.Fatal(sink.gaps)
	}
}

func TestDuoPauseKCP(t *testing.T) {
	k := &KCPConn{rcvNxt: ^uint32(0) - 1, rcvWnd: 512, rcvBuf: []*kcpSeg{{sn: 0}, {sn: 2}}, peerUna: 7}
	if k.immediateACK(0, 0) == nil {
		t.Fatal("expected ack")
	}
	var x PauseSample
	k.pauseStats(&x)
	if !x.KCPReady || x.Missing != 3 || x.Buffered != 2 || x.ACKs != 1 || x.PeerUNA != 7 {
		t.Fatal(x)
	}
	k.mu.Lock()
	x = PauseSample{}
	k.pauseStats(&x)
	k.mu.Unlock()
	if x.KCPReady {
		t.Fatal("busy connection reported as sampled")
	}
}

func TestDuoPauseSocketCounts(t *testing.T) {
	text := "0: x x x x x x x x 432 2 x 99\n1: x x x x x x x x 43 2 x 17\n"
	if readDrops(strings.NewReader(text), "43") != 17 || readDrops(strings.NewReader(text), "4") != -1 || socketDrops("") != -1 {
		t.Fatal("socket lookup")
	}
	if runtime.GOOS != "linux" {
		return
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if n := socketDrops(socketInode(pc)); n != 0 {
		t.Fatalf("new socket drops %d", n)
	}
}

type pauseBlock struct{ entered, release chan struct{} }

func (w pauseBlock) Write(b []byte) (int, error) { close(w.entered); <-w.release; return len(b), nil }
func TestDuoPauseBlockedWriter(t *testing.T) {
	var p pauseWatch
	if n, err := p.write(io.Discard, []byte{1}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	b := pauseBlock{make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() { p.write(b, []byte{2}); close(done) }()
	<-b.entered
	var x PauseSample
	gap, ok := p.progress(time.Now().Add(time.Second), &x)
	close(b.release)
	<-done
	if !ok || gap < time.Second || x.WritingMS < 1000 || x.Bytes != 1 {
		t.Fatal(gap, x)
	}
}
