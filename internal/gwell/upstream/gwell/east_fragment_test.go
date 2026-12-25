package gwell

import "testing"

func TestEastFragmentCountersOnly(t *testing.T) {
	for _, track := range []bool{true, false} {
		k := NewKCPConn(1, nil)
		x := PauseSample{trackFragments: track}
		k.pauseStats(&x)
		k.rcvQueue = []*kcpSeg{{frg: 1, data: []byte{1}}, {frg: 0, data: []byte{2}}, {frg: 2, data: []byte{3}}}
		if len(k.Recv()) != 2 || len(k.Recv()) != 1 {
			t.Fatal("delivery changed")
		}
		k.pauseStats(&x)
		if track && (x.fragmented != 2 || x.partial != 1) {
			t.Fatal("missed partial delivery")
		}
		if !track && (k.fragmented != 0 || k.partial != 0) {
			t.Fatal("enabled outside East")
		}
	}
}
