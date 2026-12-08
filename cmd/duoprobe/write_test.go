package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

// Synthetic, like the other test IDs.
const tTermID = uint64(0x2122232425262728)

func TestNightViewWriteLayout(t *testing.T) {
	const msgID = 0x1234567
	f, err := buildNightViewWritePlain(tRoutingID, 9, tTermID, msgID, tDevID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 98 || u16(f[2:4]) != 98 {
		t.Fatalf("len=%d hdr=%d", len(f), u16(f[2:4]))
	}
	if f[0] != 0x7E || f[1] != 0xAE {
		t.Fatalf("proto/sub %02x/%02x", f[0], f[1])
	}
	flags := u32(f[20:24])
	if encMode(flags) != 2 || sendType(flags) != 3 || flags&(flagAck|flagResp|flagZip) != 0 || flags&0xffff != 0 {
		t.Fatalf("flags %08x", flags)
	}
	if u64(f[4:12]) != tRoutingID || u32(f[12:16]) != 9 || u64(f[24:32]) != tTermID || u32(f[32:36]) != msgID {
		t.Fatal("routing/sqnum/term/msg_id")
	}
	if u16(f[36:38]) != 1 || f[38] != 4 || f[39] != 45 || u16(f[40:42]) != 1 || u64(f[42:50]) != tDevID {
		t.Fatal("dst flag/trg_type/lengths/dst")
	}
	if string(f[50:95]) != "ProWritable.videoSetting.setVal.nightViewMode" || f[95] != 0 {
		t.Fatal("path + NUL")
	}
	if f[96] != '1' || f[97] != 0 {
		t.Fatal("value + NUL")
	}

	// Multi-digit value: 0x0102 = "258".
	g, _ := buildNightViewWritePlain(tRoutingID, 9, tTermID, msgID, tDevID, 0x0102)
	if len(g) != 100 || u16(g[40:42]) != 3 || string(g[96:99]) != "258" || g[99] != 0 {
		t.Fatal("3-digit value layout")
	}
	for _, bad := range []int64{3, 0x0300, 0x010000, -1, 0x0203} {
		if _, err := buildNightViewWritePlain(tRoutingID, 9, tTermID, msgID, tDevID, bad); err == nil {
			t.Fatalf("value %#x accepted", bad)
		}
	}

	// Encrypt round trip with a valid chkval.
	sk, pk := testKeys()
	enc, err := buildNightViewWriteReq(tRoutingID, 9, tTermID, msgID, tDevID, 1, sk, pk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc[4:20], f[4:20]) || !bytes.Equal(enc[0:4], f[0:4]) || !bytes.Equal(enc[20:24], f[20:24]) {
		t.Fatal("header encryption shape")
	}
	dec := append([]byte(nil), enc...)
	if !gwell.DecryptFrameMode2(dec, sk, pk) {
		t.Fatal("chkval did not verify")
	}
	gwell.InitChkval(f)
	if !bytes.Equal(dec, f) {
		t.Fatal("round trip mismatch")
	}
}

func TestWriteFlagValidation(t *testing.T) {
	base := []string{"--shim-url", "http://127.0.0.1:5080/internal/wyze", "--camera", "cam"}
	ok := func(extra ...string) (*options, bool) {
		return parseArgs(append(append([]string{}, base...), extra...), io.Discard)
	}
	if o, good := ok(); !good || o.write {
		t.Fatal("no flags must be read mode")
	}
	o, good := ok("--set-nightview", "1", "--if-current", "0")
	if !good || !o.write || o.setNV != 1 || o.ifCurrent != 0 || o.leaf != leafProWritable {
		t.Fatalf("valid write flags: %+v", o)
	}
	if o, good := ok("--set-nightview", "0x0202", "--if-current", "514"); !good || o.setNV != 0x0202 || o.ifCurrent != 0x0202 {
		t.Fatal("hex / max")
	}
	rejects := [][]string{
		{"--set-nightview", "3", "--if-current", "0"},
		{"--set-nightview", "0x0300", "--if-current", "0"},
		{"--set-nightview", "0x010000", "--if-current", "0"},
		{"--set-nightview", "65536", "--if-current", "0"},
		{"--set-nightview", "-1", "--if-current", "0"},
		{"--set-nightview", "x", "--if-current", "0"},
		{"--set-nightview", "1", "--if-current", "3"},
		{"--set-nightview", "1", "--if-current", "0x0300"},
		{"--set-nightview", "1"},
		{"--if-current", "0"},
		{"--set-nightview", "1", "--if-current", ""},
		{"--set-nightview", "1", "--if-current", "0", "--handshake-only"},
		{"--set-nightview", "1", "--if-current", "0", "--leaf", ""},
	}
	for _, r := range rejects {
		if _, good := ok(r...); good {
			t.Fatalf("accepted %v", r)
		}
		// run() must exit 2 before any network activity.
		var out, errb bytes.Buffer
		if code := run(append(append([]string{}, base...), r...), &out, &errb); code != exitUsage {
			t.Fatalf("%v: exit %d", r, code)
		}
	}
}

// fakeCam answers the probe's frames like the server/camera would.
type fakeCam struct {
	t        *testing.T
	sk, pk   *gwell.RC5Key
	nvm      int64
	afErr    uint16
	sent     []string // "size/sub" of every probe datagram
	aeFrames [][]byte // decrypted 0xAE frames
	pushAF   bool     // queue an unsolicited 0xAF after the first 0xB8
	afMsgXor uint32   // XORed into the echoed msg_id (nonzero = wrong echo)
}

func (s *fakeCam) onWrite(c *fakeConn, b []byte) {
	s.sent = append(s.sent, fmt.Sprintf("%d/%02x", len(b), b[1]))
	d := append([]byte(nil), b...)
	if !gwell.DecryptFrameMode2(d, s.sk, s.pk) {
		s.t.Errorf("probe frame sub %02x failed chkval", b[1])
		return
	}
	if u32(d[20:24])&flagAck != 0 {
		return
	}
	sq := u32(d[12:16])
	switch d[1] {
	case 0xB7:
		c.queue = append(c.queue, buildBitAck(0xB7, tRoutingID, sq, 0, s.sk, s.pk))
		js, _ := json.Marshal(map[string]interface{}{
			"videoSetting": map[string]interface{}{"setVal": map[string]interface{}{"nightViewMode": s.nvm, "nightVisionCon": 0}},
			"light":        map[string]interface{}{"setVal": map[string]interface{}{"iRLight": 256}},
		})
		b8 := buildB8Plain(sq, js)
		encryptRespMode2(b8, s.sk, s.pk)
		c.queue = append(c.queue, b8)
		if s.pushAF {
			af := afPlain(sq+100, 1, 0)
			encryptRespMode2(af, s.sk, s.pk)
			c.queue = append(c.queue, af)
		}
	case 0xAE:
		s.aeFrames = append(s.aeFrames, d)
		c.queue = append(c.queue, buildBitAck(0xAE, tRoutingID, sq, 0, s.sk, s.pk))
		af := afPlain(sq, u32(d[32:36])^s.afMsgXor, s.afErr)
		encryptRespMode2(af, s.sk, s.pk)
		c.queue = append(c.queue, af)
		if s.afErr == 0 {
			end := 50 + int(d[39]) + 1
			v, err := strconv.ParseInt(string(d[end:end+int(u16(d[40:42]))]), 10, 64)
			if err != nil {
				s.t.Errorf("value text: %v", err)
			}
			s.nvm = v
		}
	}
}

// afPlain is a 56-byte 0xAF reply (bit 21, send-type 1).
func afPlain(reqSq, msgID uint32, errCode uint16) []byte {
	f := make([]byte, 56)
	f[0], f[1] = 0x7E, 0xAF
	binary.LittleEndian.PutUint16(f[2:4], 56)
	binary.LittleEndian.PutUint64(f[4:12], tRoutingID)
	binary.LittleEndian.PutUint32(f[12:16], 6000)
	binary.LittleEndian.PutUint32(f[16:20], reqSq)
	binary.LittleEndian.PutUint32(f[20:24], 2<<16|1<<18|flagResp)
	binary.LittleEndian.PutUint64(f[32:40], tDevID)
	binary.LittleEndian.PutUint64(f[40:48], tDevID)
	binary.LittleEndian.PutUint32(f[48:52], msgID)
	binary.LittleEndian.PutUint16(f[52:54], errCode)
	binary.LittleEndian.PutUint16(f[54:56], 7)
	return f
}

func newFlowProbe(t *testing.T, opt *options, cam *fakeCam) (*probe, *fakeConn, *bytes.Buffer) {
	sk, pk := testKeys()
	cam.t, cam.sk, cam.pk = t, sk, pk
	conn := &fakeConn{onWrite: cam.onWrite}
	var out bytes.Buffer
	p := &probe{
		out:         &out,
		opt:         opt,
		deadline:    time.Now().Add(time.Minute),
		conn:        conn,
		token:       &gwell.AccessToken{AccessID: tTermID},
		pwdKey:      pk,
		cert:        &gwell.CertifyResult{SessionKey: sk, SessionID: tRoutingID},
		routingID:   tRoutingID,
		devTID:      tDevID,
		sqnum:       3,
		reassembler: newReassembler(),
	}
	return p, conn, &out
}

func writeOpt(set, cur int64) *options {
	return &options{leaf: leafProWritable, write: true, setNV: set, ifCurrent: cur}
}

func checkNoLeak(t *testing.T, s string) {
	t.Helper()
	for _, id := range []uint64{tRoutingID, tDevID, tTermID} {
		for _, form := range []string{fmt.Sprintf("%x", id), fmt.Sprintf("%X", id), fmt.Sprint(id)} {
			if strings.Contains(s, form) {
				t.Fatalf("output leaks an id: %q", form)
			}
		}
	}
}

func stageOf(err error) string {
	if se, ok := err.(*stageError); ok {
		return se.stage + ":" + se.reason
	}
	return fmt.Sprint(err)
}

func TestWritePreconditionMismatchSendsNothingMore(t *testing.T) {
	cam := &fakeCam{nvm: 1}
	p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
	err := p.afterHandshake()
	if err == nil || !strings.HasPrefix(stageOf(err), "precondition:precondition-failed current=1 want=0") {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8]" || p.sentAE {
		t.Fatalf("sent %v", cam.sent)
	}
}

func TestWritePreconditionReadFailureSendsNothingMore(t *testing.T) {
	cam := &fakeCam{nvm: 0}
	p, conn, _ := newFlowProbe(t, writeOpt(1, 0), cam)
	conn.onWrite = func(c *fakeConn, b []byte) { cam.sent = append(cam.sent, fmt.Sprintf("%d/%02x", len(b), b[1])) } // camera silent
	err := p.afterHandshake()
	if err == nil || !strings.HasPrefix(stageOf(err), "precondition:precondition-failed read=") {
		t.Fatalf("err=%v", stageOf(err))
	}
	if fmt.Sprint(cam.sent) != "[50/b7]" {
		t.Fatalf("sent %v", cam.sent)
	}
}

func TestWriteSuccessPath(t *testing.T) {
	cam := &fakeCam{nvm: 0}
	p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
	if err := p.afterHandshake(); err != nil {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8 98/ae 32/af 50/b7 32/b8]" {
		t.Fatalf("sent %v", cam.sent)
	}
	ae := cam.aeFrames[0]
	if u64(ae[24:32]) != tTermID || u64(ae[42:50]) != tDevID || u64(ae[4:12]) != tRoutingID || u32(ae[32:36]) == 0 {
		t.Fatal("0xAE ids")
	}
	// Sqnums strictly increase: b7, ae, b7.
	if u32(ae[12:16]) != 4 {
		t.Fatalf("ae sqnum %d", u32(ae[12:16]))
	}
	s := out.String()
	for _, want := range []string{
		"nightViewMode=0 pan=auto fixed=auto",
		"stage=precondition ok current=0",
		"stage=ae-ack recv size=32",
		"err_code=0 success=true msg_id_eq=true b54=7",
		"after: nightViewMode=1 pan=off fixed=auto",
		"after: iRLight=256",
		"stage=done write ok",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	checkNoLeak(t, s)
}

func TestWriteAFErrorPath(t *testing.T) {
	cam := &fakeCam{nvm: 0, afErr: 5}
	p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
	err := p.afterHandshake()
	if err == nil || stageOf(err) != "af:err-code=5" {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8 98/ae 32/af 50/b7 32/b8]" {
		t.Fatalf("sent %v", cam.sent)
	}
	if !strings.Contains(out.String(), "after: nightViewMode=0") || strings.Contains(out.String(), "stage=done") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestWriteAFMsgIDMismatchFailsButRereads(t *testing.T) {
	cam := &fakeCam{nvm: 0, afMsgXor: 0x55}
	p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
	err := p.afterHandshake()
	if err == nil || stageOf(err) != "af:msg-id-mismatch" {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8 98/ae 32/af 50/b7 32/b8]" {
		t.Fatalf("sent %v", cam.sent)
	}
	s := out.String()
	if !strings.Contains(s, "msg_id_eq=false") || !strings.Contains(s, "after: nightViewMode=1") || strings.Contains(s, "stage=done") {
		t.Fatalf("output:\n%s", s)
	}
	checkNoLeak(t, s)
}

func TestWriteInsufficientBudgetSendsNoAE(t *testing.T) {
	cam := &fakeCam{nvm: 0}
	p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
	p.deadline = time.Now().Add(minWriteBudget - time.Second)
	err := p.afterHandshake()
	if err == nil || stageOf(err) != "precondition:insufficient-budget" {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8]" || p.sentAE || len(cam.aeFrames) != 0 {
		t.Fatalf("sent %v", cam.sent)
	}
}

func TestWriteRefusesZeroIDs(t *testing.T) {
	for name, zero := range map[string]func(p *probe){
		"dev":     func(p *probe) { p.devTID = 0 },
		"routing": func(p *probe) { p.routingID = 0 },
		"term":    func(p *probe) { p.token = &gwell.AccessToken{} },
	} {
		cam := &fakeCam{nvm: 0}
		p, _, out := newFlowProbe(t, writeOpt(1, 0), cam)
		p.readsSent, p.opt.write = 0, true
		zero(p)
		err := p.writeNightView()
		if err == nil || stageOf(err) != "ae:refusing-0xae-bad-ids" || p.sentAE || len(cam.sent) != 0 {
			t.Fatalf("%s: err=%v sent=%v", name, stageOf(err), cam.sent)
		}
		checkNoLeak(t, out.String()+stageOf(err))
	}
	if _, err := buildNightViewWritePlain(tRoutingID, 9, tTermID, 1, 0, 1); err == nil {
		t.Fatal("builder accepted dst 0")
	}
}

func TestWriteNoOpWriteBack(t *testing.T) {
	cam := &fakeCam{nvm: 0}
	p, _, out := newFlowProbe(t, writeOpt(0, 0), cam)
	if err := p.afterHandshake(); err != nil {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	if len(cam.aeFrames) != 1 || cam.aeFrames[0][96] != '0' {
		t.Fatal("no-op write value")
	}
}

func TestReadModeNeverWritesAE(t *testing.T) {
	// No write flags; the camera even pushes an ACK-required 0xAF.
	cam := &fakeCam{nvm: 0, pushAF: true}
	p, conn, out := newFlowProbe(t, &options{leaf: leafProWritable}, cam)
	if err := p.afterHandshake(); err != nil {
		t.Fatalf("err=%v\n%s", stageOf(err), out)
	}
	// Drain the pushed 0xAF.
	if err := p.pump(time.Now().Add(time.Second), func() bool { return len(conn.queue) == 0 }); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(cam.sent) != "[50/b7 32/b8]" {
		t.Fatalf("sent %v", cam.sent)
	}
	for _, w := range conn.writes {
		if w[1] == 0xAE || w[1] == 0xAF {
			t.Fatal("read mode wrote 0xAE/0xAF")
		}
	}
	if !strings.Contains(out.String(), "sub=0xaf") || !strings.Contains(out.String(), "ack-withheld") {
		t.Fatalf("output:\n%s", out)
	}
	if err := p.writeNightView(); err == nil || len(cam.aeFrames) != 0 {
		t.Fatal("writeNightView ran without write mode")
	}
	if err := p.readModel(); err == nil || !strings.Contains(stageOf(err), "refusing-extra-b7") {
		t.Fatal("second read allowed in read mode")
	}
	if !strings.Contains(out.String(), "stage=done read ok") {
		t.Fatal("read-mode output changed")
	}
}

func TestWriteRefusesSecondAE(t *testing.T) {
	cam := &fakeCam{nvm: 0}
	p, _, _ := newFlowProbe(t, writeOpt(1, 0), cam)
	if err := p.afterHandshake(); err != nil {
		t.Fatal(stageOf(err))
	}
	if err := p.writeNightView(); err == nil || len(cam.aeFrames) != 1 {
		t.Fatal("second 0xAE")
	}
	if err := p.readModel(); err == nil {
		t.Fatal("third 0xB7")
	}
}

func TestParseWriteResp(t *testing.T) {
	r, err := parseWriteResp(afPlain(4, 99, 20000))
	if err != nil || r.ReqSqnum != 4 || r.MsgID != 99 || r.Err != 20000 || !r.HasB54 || r.B54 != 7 || !writeErrOK(r.Err) {
		t.Fatalf("%+v %v", r, err)
	}
	if writeErrOK(5) {
		t.Fatal("5 is not success")
	}
	if _, err := parseWriteResp(afPlain(4, 99, 0)[:50]); err == nil {
		t.Fatal("short accepted")
	}
}
