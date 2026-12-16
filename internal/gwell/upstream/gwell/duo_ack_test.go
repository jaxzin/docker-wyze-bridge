package gwell

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDuoDirectACKs(t *testing.T) {
	var queued [][]byte
	output := func(b []byte, n int) { queued = append(queued, bytes.Clone(b[:n])) }
	s := &Session{convData: 17, convCtrl: 0x80000011}
	s.dataKCP = NewKCPConn(s.convData, output)
	s.ctrlKCP = NewKCPConn(s.convCtrl, output)
	s.dataKCP.SetWndSize(64, 512)
	s.ctrlKCP.SetWndSize(64, 128)
	s.dataKCP.rcvNxt = 5000
	data := BuildKCPPushSegment(s.convData, 5000, 10, []byte{1})
	ctrl := BuildKCPPushSegment(s.convCtrl, 0, 20, []byte{2})
	mixed := BuildMTPFrame(bytes.Join([][]byte{data, ctrl}, nil), false)
	FeedMTPToKCP(mixed, len(mixed), s.dataKCP, s.ctrlKCP, s.convData, s.convCtrl)
	var direct [][]byte
	emit := func(seg []byte) { direct = append(direct, seg) }
	s.directACKs(mixed, emit)
	s.dataKCP.Flush()
	s.ctrlKCP.Flush()
	if len(direct) != 2 || len(queued) != 2 {
		t.Fatalf("direct %d queued %d", len(direct), len(queued))
	}
	for i, expect := range []struct {
		una uint32
		wnd uint16
	}{{5001, 511}, {1, 127}} {
		if !bytes.Equal(direct[i], queued[i]) || binary.LittleEndian.Uint32(direct[i][16:]) != expect.una || binary.LittleEndian.Uint16(direct[i][6:]) != expect.wnd {
			t.Fatalf("channel %d ACK inconsistent", i)
		}
	}
	s.directACKs(BuildMTPFrame(ctrl, false), emit)
	if len(direct) != 3 || !bytes.Equal(direct[1], direct[2]) {
		t.Fatal("duplicate control ACK advanced")
	}
	for _, frame := range [][]byte{nil, mixed[:9], BuildMTPFrame(data[:24], false), BuildMTPFrame(BuildKCPPushSegment(7, 0, 1, nil), false), BuildMTPFrame(BuildKCPPushSegment(s.convCtrl, 129, 1, nil), false), BuildMTPFrame(direct[0], false)} {
		s.directACKs(frame, emit)
	}
	if len(direct) != 3 {
		t.Fatal("acknowledged incomplete, unknown, out-of-window or non-PUSH segment")
	}
}
