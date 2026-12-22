package gwell

import (
	"bytes"
	"testing"
)

type testAVSink struct {
	calls, length int
	marked, valid bool
}

func (a *testAVSink) DuoAVChunk(p []byte, marked, valid bool) {
	a.calls++
	a.length = len(p)
	a.marked = marked
	a.valid = valid
}

func TestStripAVPreservesMedia(t *testing.T) {
	for n := 0; n <= 70; n++ {
		for _, marker := range []bool{false, true} {
			p := bytes.Repeat([]byte{0x55}, n)
			if marker {
				copy(p, []byte{255, 255, 255, 136})
			}
			before := bytes.Clone(p)
			want := before
			if marker && n >= 28 {
				want = before[28:]
			}
			for _, valid := range []bool{false, true} {
				var sink testAVSink
				for _, o := range []avObserver{nil, &sink} {
					got := stripAV(p, valid, o)
					if !bytes.Equal(got, want) || (got == nil) != (len(want) == 0) || !bytes.Equal(before, p) {
						t.Fatalf("media changed at %d", n)
					}
				}
				if sink.calls != 1 || sink.length != n || sink.marked != (marker && n >= 4) || sink.valid != valid {
					t.Fatalf("bad observation at %d", n)
				}
			}
		}
	}
}
