// write.go: the ONE write duoprobe can make, and only in guarded write
// mode (--set-nightview N --if-current M). This file holds the only
// 0xAE builder in the tool; its only caller is probe.writeNightView,
// which refuses to run unless both flags were given and validated, and
// refuses a second call. The written path is a constant: there is no
// way to write any other GDM path.
//
// Layout source (native, libiotp2pav.so; frame = buffer+0x1b0):
// giot_eif_send_data_object_mesg@001a3f90 (p2pav/ in the decompile
// tree) builds the frame, iv_gutes_add_send_pkt@00154c24 (gutes/) fills
// proto/routing id/sqnum/flags/chkval and encrypts.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

const (
	subGDMWrite     = 0xAE // trg_type 4 (send_data_object_mesg:63-64)
	subGDMWriteResp = 0xAF // reply sub = request sub + 1 (on_rcvfrm_resp:16)

	// nightViewPath is the ONLY path this tool can write
	// (com/gwell/common/constants/IotVideoCons.java:33).
	nightViewPath = "ProWritable.videoSetting.setVal.nightViewMode"

	writeBaseLen = 0x2a // send_data_object_mesg:72
	writeDstLen  = 8    // send_data_object_mesg:95
	trgTypeSet   = 4    // nativeSetData: 4 unless the path contains "Action"
	afMinLen     = 54   // through err_code [52:54]

	maxNightView = 0x0202

	errCodeOK      = 0
	errCodeOKJava  = 20000 // 0x4e20; 0x4e21 is the native timeout code
	writeFlagsMode = encModeMode<<16 | 3<<18

	// aeReplyWait bounds the wait for the 0xAE ACK and the 0xAF;
	// rereadReserve is kept for the re-read after it. No 0xAE is sent
	// unless at least minWriteBudget of --timeout is left.
	aeReplyWait    = 6 * time.Second
	rereadReserve  = 4 * time.Second
	minWriteBudget = aeReplyWait + rereadReserve
)

// validNightView: two lens bytes, each 0 auto / 1 off / 2 on; nothing
// above byte 1.
func validNightView(v int64) bool {
	if v < 0 || v > maxNightView {
		return false
	}
	return v&0xff <= 2 && (v>>8)&0xff <= 2
}

// parseNightView accepts decimal or 0x-prefixed hex (no octal, no sign).
func parseNightView(s string) (int64, bool) {
	var v uint64
	var err error
	switch {
	case s == "":
		return 0, false
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		v, err = strconv.ParseUint(s[2:], 16, 32)
	default:
		v, err = strconv.ParseUint(s, 10, 32)
	}
	if err != nil || !validNightView(int64(v)) {
		return 0, false
	}
	return int64(v), true
}

// newMsgID mirrors the native msg_id: 31 random bits
// (send_data_object_mesg:73-77), and nonzero because the Java caller
// treats a non-positive id as an error (MessageMgr.java:963).
func newMsgID() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 1
	}
	v := binary.LittleEndian.Uint32(b[:]) & 0x7fffffff
	if v == 0 {
		v = 1
	}
	return v
}

// buildNightViewWritePlain lays out the cleartext 0xAE frame for
// nightViewPath = value (decimal text). 98 bytes for a 1-digit value.
//
//	[0]      0x7E (add_send_pkt:106-108, once certified)
//	[1]      0xAE
//	[2:4]    0x2a + 8 + len(path)+1 + len(value)+1
//	[4:12]   routing id (add_send_pkt:108, = certify session id)
//	[12:16]  sqnum (session counter, add_send_pkt:58-63)
//	[16:20]  chkval (EncryptFrameMode2 -> InitChkval)
//	[20:24]  mode 2, send-type 3, bits 0-15/20/21 clear
//	[24:32]  term_id (send_data_object_mesg:79, = token access id)
//	[32:36]  msg_id
//	[36:38]  u16 flags, bit 0 = dst present (:94)
//	[38]     trg_type 4 (:91)
//	[39]     path length (:101)
//	[40:42]  value length (:108)
//	[42:50]  dst id = device TID (:93)
//	[50:]    path, NUL, value, NUL (:98-110)
func buildNightViewWritePlain(routingID uint64, sqnum uint32, termID uint64, msgID uint32, dstID uint64, value int64) ([]byte, error) {
	if !validNightView(value) {
		return nil, errors.New("bad value")
	}
	// The dst-present bit is always set below; native omits the dst
	// block for dst 0 (send_data_object_mesg:92-96), so refuse it.
	if dstID == 0 {
		return nil, errors.New("zero dst")
	}
	val := strconv.FormatInt(value, 10)
	total := writeBaseLen + writeDstLen + len(nightViewPath) + 1 + len(val) + 1
	f := make([]byte, total)
	f[0] = protoRouted
	f[1] = subGDMWrite
	binary.LittleEndian.PutUint16(f[2:4], uint16(total))
	binary.LittleEndian.PutUint64(f[4:12], routingID)
	binary.LittleEndian.PutUint32(f[12:16], sqnum)
	binary.LittleEndian.PutUint32(f[20:24], writeFlagsMode)
	binary.LittleEndian.PutUint64(f[24:32], termID)
	binary.LittleEndian.PutUint32(f[32:36], msgID)
	binary.LittleEndian.PutUint16(f[36:38], 1)
	f[38] = trgTypeSet
	f[39] = byte(len(nightViewPath))
	binary.LittleEndian.PutUint16(f[40:42], uint16(len(val)))
	binary.LittleEndian.PutUint64(f[42:50], dstID)
	off := writeBaseLen + writeDstLen
	copy(f[off:], nightViewPath)
	off += len(nightViewPath) + 1
	copy(f[off:], val)
	return f, nil
}

// buildNightViewWriteReq returns the encrypted 0xAE: chkval first, then
// encryption, exactly as buildGDMReadReq (add_send_pkt:110-113, 157).
func buildNightViewWriteReq(routingID uint64, sqnum uint32, termID uint64, msgID uint32, dstID uint64, value int64, sessionKey, pwdKey *gwell.RC5Key) ([]byte, error) {
	f, err := buildNightViewWritePlain(routingID, sqnum, termID, msgID, dstID, value)
	if err != nil {
		return nil, err
	}
	gwell.EncryptFrameMode2(f, sessionKey, pwdKey)
	return f, nil
}

// writeResp is a parsed 0xAF (send_data_object_mesg_resp:77-80).
type writeResp struct {
	ReqSqnum uint32 // [16:20], the gutes-level match (on_rcvfrm_resp:15)
	MsgID    uint32 // [48:52]
	Err      uint16 // [52:54]
	B54      uint16 // [54:56]
	HasB54   bool
}

// parseWriteResp parses a decrypted, unzipped 0xAF frame.
func parseWriteResp(frame []byte) (writeResp, error) {
	var r writeResp
	if len(frame) < afMinLen || frame[1] != subGDMWriteResp {
		return r, errors.New("not-0xaf")
	}
	if int(u16(frame[2:4])) != len(frame) {
		return r, errors.New("frame-length-mismatch")
	}
	if u32(frame[20:24])&flagResp == 0 {
		return r, errors.New("resp-bit-clear")
	}
	r.ReqSqnum = u32(frame[16:20])
	r.MsgID = u32(frame[48:52])
	r.Err = u16(frame[52:54])
	if len(frame) >= 56 {
		r.B54 = u16(frame[54:56])
		r.HasB54 = true
	}
	return r, nil
}

func writeErrOK(code uint16) bool { return code == errCodeOK || code == errCodeOKJava }
