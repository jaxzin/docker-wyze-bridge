package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

// Synthetic test values only: none of these are real IDs or keys.
const (
	tRoutingID = uint64(0x1122334455667788)
	tDevID     = uint64(0x0102030405060708)
	tPeerID    = uint64(0x0A0B0C0D0E0F1011)
)

func testKeys() (*gwell.RC5Key, *gwell.RC5Key) {
	sk := make([]byte, 32)
	for i := range sk {
		sk[i] = byte(i*7 + 3)
	}
	return gwell.NewRC5Key(sk), gwell.NewPasswordKey()
}

func TestGDMReadReqLayout(t *testing.T) {
	for _, tc := range []struct {
		leaf string
		size int
	}{{"", 39}, {"ProWritable", 50}} {
		f, err := buildGDMReadPlain(tRoutingID, 3, tDevID, tc.leaf)
		if err != nil {
			t.Fatal(err)
		}
		if len(f) != tc.size || int(u16(f[2:4])) != tc.size {
			t.Fatalf("leaf %q: len=%d hdr=%d want %d", tc.leaf, len(f), u16(f[2:4]), tc.size)
		}
		if f[0] != 0x7E || f[1] != 0xB7 {
			t.Fatalf("proto/sub = %02x/%02x", f[0], f[1])
		}
		flags := u32(f[20:24])
		if encMode(flags) != 2 || sendType(flags) != 3 || flags&flagAck != 0 || flags&flagResp != 0 || flags&flagZip != 0 {
			t.Fatalf("flags = %08x", flags)
		}
		if u64(f[24:32]) != tDevID || u16(f[36:38]) != uint16(len(tc.leaf)) {
			t.Fatal("dst id / leaf length")
		}
		if string(f[38:38+len(tc.leaf)]) != tc.leaf || f[38+len(tc.leaf)] != 0 {
			t.Fatal("leaf bytes / NUL")
		}
	}
}

func TestGDMReadReqEncryptRoundTrip(t *testing.T) {
	sk, pk := testKeys()
	for _, leaf := range []string{"", "ProWritable"} {
		plain, _ := buildGDMReadPlain(tRoutingID, 77, tDevID, leaf)
		enc, err := buildGDMReadReq(tRoutingID, 77, tDevID, leaf, sk, pk)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(enc[4:20], plain[4:20]) {
			t.Fatal("ids/sqnum not encrypted")
		}
		if !bytes.Equal(enc[20:24], plain[20:24]) {
			t.Fatal("flags must stay cleartext")
		}
		dec := append([]byte(nil), enc...)
		if !gwell.DecryptFrameMode2(dec, sk, pk) {
			t.Fatal("chkval did not verify after round trip")
		}
		gwell.InitChkval(plain)
		if !bytes.Equal(dec, plain) {
			t.Fatalf("round trip mismatch leaf %q", leaf)
		}
	}
}

func TestBitAckRoundTrip(t *testing.T) {
	sk, pk := testKeys()
	enc := buildBitAck(0xB8, tRoutingID, 0xDEAD, 0, sk, pk)
	if len(enc) != 32 || enc[0] != 0x7E || enc[1] != 0xB8 {
		t.Fatal("ack header")
	}
	dec := append([]byte(nil), enc...)
	if !gwell.DecryptFrameMode2(dec, sk, pk) {
		t.Fatal("ack chkval")
	}
	if u64(dec[4:12]) != tRoutingID || u32(dec[12:16]) != 0xDEAD {
		t.Fatal("ack ids")
	}
	flags := u32(dec[20:24])
	if flags != 2<<16|1<<20 || u16(dec[24:26]) != 4 || u16(dec[26:28]) != 0 {
		t.Fatalf("ack body flags=%08x", flags)
	}
}

func TestAckRequired(t *testing.T) {
	cases := []struct {
		flags uint32
		want  bool
	}{
		{2<<16 | 3<<18 | flagResp, true},
		{2<<16 | 2<<18 | flagResp, true},
		{2<<16 | flagResp, false},
		{2<<16 | flagAck, false},
		{2<<16 | 1<<18, true},
		{2<<16 | 3<<18, true},
		{2<<16 | 2<<18, false},
	}
	for _, c := range cases {
		if got := ackRequired(c.flags); got != c.want {
			t.Errorf("ackRequired(%08x)=%v", c.flags, got)
		}
	}
}

func TestFragmentDecodeAndAck(t *testing.T) {
	payload := bytes.Repeat([]byte{0x55}, 100)
	d := buildFragment(tPeerID, 0x01020304, 2052, 3, 1, true, payload, 0xBEEF)
	h, p, err := decodeFragment(d)
	if err != nil {
		t.Fatal(err)
	}
	if h.PeerID != tPeerID || h.Sqnum != 0x01020304 || h.OrigLen != 2052 || h.Count != 3 || h.Index != 1 || !h.OptLAN {
		t.Fatalf("decoded %+v", h)
	}
	if !bytes.Equal(p, payload) {
		t.Fatal("payload")
	}
	// Corrupt the check word.
	bad := append([]byte(nil), d...)
	bad[22] ^= 0x01
	if _, _, err := decodeFragment(bad); err == nil {
		t.Fatal("bad check accepted")
	}
	// ACK: 24 bytes, echoes decoded [4:20], decodes under its own key.
	a := buildFragAck(h, 0x1234)
	if len(a) != 24 || a[0] != 0x70 || a[1] != 0x02 || u16(a[2:4]) != 24 {
		t.Fatal("ack header")
	}
	key := u16(a[20:22])
	var plain [16]byte
	for i := 0; i < 16; i += 2 {
		binary.LittleEndian.PutUint16(plain[i:], u16(a[4+i:])^key)
	}
	if plain != h.Decoded || key|fragPlainOR(plain[:]) != u16(a[22:24]) {
		t.Fatal("ack does not echo decoded header")
	}
	if u32(plain[8:12]) != 0x01020304 || plain[15] != 1 {
		t.Fatal("ack sqnum/index")
	}
}

func split(frame []byte, size int) [][]byte {
	var out [][]byte
	for off := 0; off < len(frame); off += size {
		end := off + size
		if end > len(frame) {
			end = len(frame)
		}
		out = append(out, frame[off:end])
	}
	return out
}

func TestReassemblyOutOfOrderWithDuplicates(t *testing.T) {
	frame := make([]byte, 2052)
	for i := range frame {
		frame[i] = byte(i * 31)
	}
	parts := split(frame, 1008) // 1008+1008+36, as observed
	var dgrams [][]byte
	for i, p := range parts {
		dgrams = append(dgrams, buildFragment(tPeerID, 9, 2052, uint8(len(parts)), uint8(i), false, p, uint16(0x100+i)))
	}
	order := []int{2, 0, 2, 0, 1, 1}
	r := newReassembler()
	now := time.Unix(1000, 0)
	var got []byte
	var states []string
	for _, i := range order {
		h, p, err := decodeFragment(dgrams[i])
		if err != nil {
			t.Fatal(err)
		}
		f, st := r.add(h, p, now)
		states = append(states, st)
		if f != nil {
			if got != nil {
				t.Fatal("delivered twice")
			}
			got = f
		}
	}
	want := []string{fragStored, fragStored, fragDup, fragDup, fragComplete, fragLate}
	if strings.Join(states, ",") != strings.Join(want, ",") {
		t.Fatalf("states %v want %v", states, want)
	}
	if !bytes.Equal(got, frame) {
		t.Fatal("reassembled bytes differ")
	}
}

func TestReassemblySingleFragmentAndBadLength(t *testing.T) {
	r := newReassembler()
	now := time.Unix(0, 0)
	frame := bytes.Repeat([]byte{7}, 40)
	h, p, _ := decodeFragment(buildFragment(tPeerID, 1, 40, 1, 0, false, frame, 1))
	if f, st := r.add(h, p, now); st != fragComplete || !bytes.Equal(f, frame) {
		t.Fatalf("1-of-1: %s", st)
	}
	// orig_len says 50, but the parts total 40.
	h, p, _ = decodeFragment(buildFragment(tPeerID, 2, 50, 2, 0, false, frame[:20], 1))
	r.add(h, p, now)
	h, p, _ = decodeFragment(buildFragment(tPeerID, 2, 50, 2, 1, false, frame[20:], 1))
	if f, st := r.add(h, p, now); f != nil || st != fragBadSize {
		t.Fatalf("bad total accepted: %s", st)
	}
}

// encryptRespMode2 encrypts like the sender does for a bit-21 frame:
// no chkval (the [16:20] word carries the request sqnum).
func encryptRespMode2(f []byte, sk, pk *gwell.RC5Key) {
	sk.EncryptBlock(f[12:20])
	end := 24 + gwell.GetEncryptDataLen(f)
	for off := 24; off+8 <= end; off += 8 {
		sk.EncryptBlock(f[off : off+8])
	}
	gwell.EncryptID(f, pk)
}

func buildB8Plain(reqSq uint32, js []byte) []byte {
	f := make([]byte, 40+len(js)+1)
	f[0], f[1] = 0x7E, 0xB8
	binary.LittleEndian.PutUint16(f[2:4], uint16(len(f)))
	binary.LittleEndian.PutUint64(f[4:12], tRoutingID)
	binary.LittleEndian.PutUint32(f[12:16], 5000)
	binary.LittleEndian.PutUint32(f[16:20], reqSq)
	binary.LittleEndian.PutUint32(f[20:24], 2<<16|3<<18|flagResp)
	binary.LittleEndian.PutUint64(f[24:32], tDevID)
	f[32] = 1
	binary.LittleEndian.PutUint16(f[38:40], uint16(len(js)))
	copy(f[40:], js)
	return f
}

// zipStored turns a plain frame into a "zipped" frame whose payload is
// a QuickLZ STORED block (valid QuickLZ, exercises the unzip plumbing).
func zipStored(plain []byte) []byte {
	pl := plain[24:]
	q := make([]byte, 9+len(pl))
	q[0] = 0x02 // long header, stored
	binary.LittleEndian.PutUint32(q[1:5], uint32(len(q)))
	binary.LittleEndian.PutUint32(q[5:9], uint32(len(pl)))
	copy(q[9:], pl)
	f := append(append([]byte(nil), plain[:24]...), q...)
	binary.LittleEndian.PutUint16(f[2:4], uint16(len(f)))
	flags := u32(f[20:24])&0xffff0000 | flagZip | uint32(len(pl))<<1
	binary.LittleEndian.PutUint32(f[20:24], flags)
	return f
}

func TestB8EndToEnd(t *testing.T) {
	sk, pk := testKeys()
	model := map[string]interface{}{
		"ProWritable": map[string]interface{}{
			"videoSetting": map[string]interface{}{"setVal": map[string]interface{}{
				"nightViewMode": 0x0102, "nightVisionCon": 1, "pad": strings.Repeat("x", 1900)}},
			"light": map[string]interface{}{"setVal": map[string]interface{}{"iRLight": 0}},
		},
		"Other": map[string]interface{}{"b": 1, "a": 2},
	}
	js, _ := json.Marshal(model)
	for _, zip := range []bool{false, true} {
		plain := buildB8Plain(3, js)
		if zip {
			plain = zipStored(plain)
		}
		enc := append([]byte(nil), plain...)
		encryptRespMode2(enc, sk, pk)

		// Fragment, shuffle, duplicate, reassemble.
		parts := split(enc, 1008)
		r := newReassembler()
		var got []byte
		for _, i := range []int{1, 0, 1, len(parts) - 1, 0} {
			if i >= len(parts) {
				continue
			}
			d := buildFragment(tPeerID, 5000, uint16(len(enc)), uint8(len(parts)), uint8(i), false, parts[i], 0x4242)
			h, p, err := decodeFragment(d)
			if err != nil {
				t.Fatal(err)
			}
			if f, _ := r.add(h, p, time.Unix(0, 0)); f != nil {
				got = f
			}
		}
		if !bytes.Equal(got, enc) {
			t.Fatalf("zip=%v: reassembly", zip)
		}
		dec := append([]byte(nil), got...)
		gwell.DecryptFrameMode2(dec, sk, pk)
		if u64(dec[4:12]) != tRoutingID || u32(dec[16:20]) != 3 {
			t.Fatalf("zip=%v: routing/sqnum after decrypt", zip)
		}
		uf, err := unzipFrame(dec)
		if err != nil {
			t.Fatalf("zip=%v: %v", zip, err)
		}
		resp, err := parseGDMResp(uf)
		if err != nil || resp.Err != 0 || resp.ReqSqnum != 3 || !bytes.Equal(resp.JSON, js) {
			t.Fatalf("zip=%v: parse err=%v", zip, err)
		}
		root, err := decodeJSON(resp.JSON)
		if err != nil {
			t.Fatal(err)
		}
		nv := extractNV(root)
		if nv.NightViewMode != "258" || nv.Pan != "on" || nv.Fixed != "off" || nv.NightVisionCon != "1" || nv.IRLight != "0" {
			t.Fatalf("nv = %+v", nv)
		}
		kl := keyLines(root)
		if kl[0] != `keys top: "Other","ProWritable"` || kl[1] != `keys Other: "a","b"` {
			t.Fatalf("keys = %v", kl)
		}
	}
}

func TestB8ErrorAndLengthChecks(t *testing.T) {
	f := buildB8Plain(3, []byte(`{}`))
	f[38] = 9 // json_len no longer matches frame length
	if _, err := parseGDMResp(f); err == nil {
		t.Fatal("bad json_len accepted")
	}
	f = buildB8Plain(3, []byte(`{}`))
	binary.LittleEndian.PutUint16(f[36:38], 0x1f6f)
	r, err := parseGDMResp(f)
	if err != nil || r.Err != 0x1f6f || r.JSON != nil {
		t.Fatal("error reply")
	}
}

func TestExtractBareLeaf(t *testing.T) {
	root, _ := decodeJSON([]byte(`{"videoSetting":{"setVal":{"nightViewMode":[0,2]}}}`))
	nv := extractNV(root)
	if nv.Pan != "auto" || nv.Fixed != "on" || nv.NightViewMode != "array(len=2)" || nv.IRLight != "absent" {
		t.Fatalf("%+v", nv)
	}
}
