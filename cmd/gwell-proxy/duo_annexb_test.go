package main

import (
	"bytes"
	"io"
	"testing"
)

func TestDuoAnnexB(t *testing.T) {
	clock := append([]byte{0, 0, 0, 1, 6, 5, 54}, []byte("gwell-sei: 1.0.1")...)
	clock = append(clock, 0, 0, 3, 1)
	clock = append(clock, bytes.Repeat([]byte{42}, 35)...)
	clock = append(clock, 128)
	video := []byte{0, 0, 1, 0x65, 14, 0, 0, 3, 1, 0x80, 0, 0, 0, 1, 0x41, 1, 2, 3}
	noise := []byte{0, 0, 1, 0, 5, 4, 3, 2}
	tail := bytes.Repeat([]byte{0x88}, 521)
	join := func(v ...[]byte) []byte { return bytes.Join(v, nil) }
	unknown := bytes.Clone(clock)
	unknown[8] = 'X'
	malformed := bytes.Clone(clock)
	malformed[len(clock)-1] = 0x81
	other := []byte{0, 0, 1, 6, 5, 3, 9, 8, 7, 128}
	for _, tc := range []struct {
		name      string
		src, want []byte
	}{
		{"mixed", join(video, noise, clock, tail, video, noise), join(video, clock, video)},
		{"clockOnly", clock, clock},
		{"foreign", join(unknown, tail, video), join(unknown, tail, video)},
		{"noStopBit", join(malformed, tail, video), join(malformed, tail, video)},
		{"other", join(video, other, video), join(video, other, video)},
		{"truncated", join(video, clock[:32]), join(video, clock[:32])},
		{"trailing", join(video, []byte{0, 0}), join(video, []byte{0, 0})},
		{"short", []byte{0, 0, 1, 0, 0, 0, 1, 0x41}, []byte{0, 0, 1, 0x41}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for size := 1; size <= len(tc.src); size++ {
				var f duoAnnexB
				var got []byte
				for p := tc.src; len(p) > 0; {
					n := min(len(p), size)
					got = append(got, f.filter(p[:n], false)...)
					p = p[n:]
				}
				got = append(got, f.filter(nil, true)...)
				if !bytes.Equal(got, tc.want) {
					t.Fatalf("chunk %d: got %d want %d", size, len(got), len(tc.want))
				}
			}
		})
	}
}

func TestDuoAnnexBBounded(t *testing.T) {
	var f duoAnnexB
	f.filter([]byte{0, 0, 1, 6, 5, 54}, false)
	for i := 0; i < 1024; i++ {
		f.filter(make([]byte, 1024), false)
		if len(f.sei) > 96 || f.zeros > 3 {
			t.Fatal("unbounded pending data")
		}
	}
}

func TestDuoAnnexBTracker(t *testing.T) {
	for _, cam := range []string{"east", "north", "unknown"} {
		var raw, out bytes.Buffer
		w := newVideoTracker(&out, cam)
		w.dump = nopDump{&raw}
		junk := []byte{0, 0, 1, 0, 7, 8}
		video := []byte{0, 0, 1, 0x65, 2, 3, 0, 0}
		if n, err := w.Write(junk); n != len(junk) || err != nil {
			t.Fatal("input accounting")
		}
		if cam != "unknown" && !w.lastWriteTime().IsZero() {
			t.Fatal("discarded packet reset deadline")
		}
		if _, err := w.Write(video); err != nil {
			t.Fatal(err)
		}
		if err := w.flushVideo(); err != nil {
			t.Fatal(err)
		}
		want := video
		if cam == "unknown" {
			want = append(junk, video...)
		}
		if !bytes.Equal(out.Bytes(), want) || !bytes.Equal(raw.Bytes(), append(junk, video...)) || w.bytesIn.Load() != uint64(raw.Len()) || w.bytesOut.Load() != uint64(out.Len()) {
			t.Fatal("publisher or raw dump mismatch")
		}
	}
	w := newVideoTracker(shortVideoWriter{}, "east")
	if _, err := w.Write([]byte{0, 0, 1, 0x41, 2}); err != io.ErrShortWrite {
		t.Fatal("short write not reported")
	}
}

type nopDump struct{ *bytes.Buffer }

func (nopDump) Close() error { return nil }

type shortVideoWriter struct{}

func (shortVideoWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
