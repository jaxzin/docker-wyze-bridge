// wire.go: pure wire-format helpers for duoprobe (no I/O).
//
// Everything here builds or parses bytes only. The only frames this
// file can build are the 0xB7 GDM data-object READ request and the two
// kinds of acknowledgement (24-byte 0x70/0x02 fragment ACK, 32-byte
// bit-20 GUTES ACK). The single write builder (0xAE, one fixed path)
// lives in write.go and is reachable only in guarded write mode; there
// is no builder for 0xAC, subscribe (0xB0), CALLING (0xA4) or MTP.
// buildBitAck copies the sub-type it is given into byte [1]; its only
// caller (handleFrame) passes only what probe.ackAllowed permits: 0xB8,
// or 0xAF after this run's 0xAE.
//
// Section numbers refer to the receive-path spec this tool was written
// against (native decompiles of libiotp2pav.so).
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

const (
	protoRouted  = 0x7E
	protoPlain   = 0x7F
	protoFrag    = 0x70
	protoMTP     = 0xC0
	fragTypeData = 0x01
	fragTypeAck  = 0x02

	subGDMRead = 0xB7
	subGDMResp = 0xB8

	hdrLen      = 24
	maxDatagram = 0x601  // datagrams with [2:4] >= this are dropped (FUN_0015974c:75)
	maxOrigLen  = 0x8000 // fragment orig_len limit (FUN_0015974c:83)
	gdmBaseLen  = 0x26   // 0xB7 base length before leaf + NUL
	maxLeafLen  = 64
	ackLen      = 32
	fragAckLen  = 24
	b8MinLen    = 41 // header 40 + trailing NUL

	flagZip     = 1 << 0
	flagAck     = 1 << 20
	flagResp    = 1 << 21
	encModeMode = 2
)

func u16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func u32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func u64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

func encMode(flags uint32) uint32  { return (flags >> 16) & 3 }
func sendType(flags uint32) uint32 { return (flags >> 18) & 3 }

// describeFlags renders the flag bits that matter here (no IDs).
func describeFlags(flags uint32) string {
	return fmt.Sprintf("flags=0x%08x mode=%d send_type=%d ack=%d resp=%d zip=%d resend=%d",
		flags, encMode(flags), sendType(flags), (flags>>20)&1, (flags>>21)&1, flags&1, flags>>28)
}

// ---------------------------------------------------------------------
// 0xB7 read request (spec 5.1)
// ---------------------------------------------------------------------

// buildGDMReadPlain lays out the cleartext 0xB7 frame. Length is
// 0x26 + len(leaf) + 1: 39 for the empty leaf, 50 for "ProWritable".
func buildGDMReadPlain(routingID uint64, sqnum uint32, dstID uint64, leaf string) ([]byte, error) {
	if len(leaf) > maxLeafLen {
		return nil, errors.New("leaf too long")
	}
	total := gdmBaseLen + len(leaf) + 1
	f := make([]byte, total)
	f[0] = protoRouted
	f[1] = subGDMRead
	binary.LittleEndian.PutUint16(f[2:4], uint16(total))
	binary.LittleEndian.PutUint64(f[4:12], routingID)
	binary.LittleEndian.PutUint32(f[12:16], sqnum)
	// [16:20] chkval, filled by EncryptFrameMode2 (InitChkval).
	binary.LittleEndian.PutUint32(f[20:24], encModeMode<<16|3<<18) // mode 2, send-type 3, bits 20/21 clear
	binary.LittleEndian.PutUint64(f[24:32], dstID)
	// [32:36] zero.
	binary.LittleEndian.PutUint16(f[36:38], uint16(len(leaf)))
	copy(f[38:], leaf)
	// [38+n] NUL already zero.
	return f, nil
}

// buildGDMReadReq returns the encrypted 0xB7 request ready to send.
func buildGDMReadReq(routingID uint64, sqnum uint32, dstID uint64, leaf string, sessionKey, pwdKey *gwell.RC5Key) ([]byte, error) {
	f, err := buildGDMReadPlain(routingID, sqnum, dstID, leaf)
	if err != nil {
		return nil, err
	}
	gwell.EncryptFrameMode2(f, sessionKey, pwdKey)
	return f, nil
}

// ---------------------------------------------------------------------
// 32-byte bit-20 ACK (spec 3.2)
// ---------------------------------------------------------------------

// buildBitAckPlain lays out the cleartext 32-byte ACK for a received
// frame of sub-type sub (NOT sub+1) whose own sqnum is replySqnum.
func buildBitAckPlain(sub byte, routingID uint64, replySqnum uint32, code uint16) []byte {
	f := make([]byte, ackLen)
	f[0] = protoRouted
	f[1] = sub
	binary.LittleEndian.PutUint16(f[2:4], ackLen)
	binary.LittleEndian.PutUint64(f[4:12], routingID)
	binary.LittleEndian.PutUint32(f[12:16], replySqnum)
	binary.LittleEndian.PutUint32(f[20:24], encModeMode<<16|flagAck)
	binary.LittleEndian.PutUint16(f[24:26], 4)
	binary.LittleEndian.PutUint16(f[26:28], code)
	return f
}

func buildBitAck(sub byte, routingID uint64, replySqnum uint32, code uint16, sessionKey, pwdKey *gwell.RC5Key) []byte {
	f := buildBitAckPlain(sub, routingID, replySqnum, code)
	gwell.EncryptFrameMode2(f, sessionKey, pwdKey) // InitChkval first, then encrypt (native order)
	return f
}

// ackRequired mirrors iv_gutes_on_rcvpkt (spec 3.1) for a frame that
// decrypted and passed the routing filter.
func ackRequired(flags uint32) bool {
	st := sendType(flags)
	switch {
	case flags&flagAck != 0:
		return false
	case flags&flagResp != 0:
		return st != 0
	default:
		return st == 1 || st == 3
	}
}

// ---------------------------------------------------------------------
// 0x70 fragments (spec 1, 2)
// ---------------------------------------------------------------------

type fragHeader struct {
	PeerID  uint64
	Sqnum   uint32
	OrigLen uint16
	Count   uint8
	OptLAN  bool
	Index   uint8
	Decoded [16]byte // decoded [4:20], echoed verbatim in the ACK
}

// fragPlainOR returns the OR of the 8 plain u16 words of [4:20].
func fragPlainOR(plain []byte) uint16 {
	var or uint16
	for i := 0; i < 16; i += 2 {
		or |= u16(plain[i:])
	}
	return or
}

// encodeFragHeader writes plain (decoded [4:20]) into d[4:24] using key
// (iv_gute_fragment_encode: check = key | OR(plain), then XOR).
func encodeFragHeader(d []byte, plain [16]byte, key uint16) {
	check := key | fragPlainOR(plain[:])
	for i := 0; i < 16; i += 2 {
		binary.LittleEndian.PutUint16(d[4+i:], u16(plain[i:])^key)
	}
	binary.LittleEndian.PutUint16(d[20:22], key)
	binary.LittleEndian.PutUint16(d[22:24], check)
}

// decodeFragment validates and decodes a 0x70/0x01 datagram.
func decodeFragment(d []byte) (fragHeader, []byte, error) {
	var h fragHeader
	if len(d) < hdrLen+1 || d[0] != protoFrag || d[1] != fragTypeData {
		return h, nil, errors.New("not-a-fragment")
	}
	if int(u16(d[2:4])) != len(d) || len(d) >= maxDatagram {
		return h, nil, errors.New("bad-length")
	}
	key := u16(d[20:22])
	for i := 0; i < 16; i += 2 {
		binary.LittleEndian.PutUint16(h.Decoded[i:], u16(d[4+i:])^key)
	}
	if key|fragPlainOR(h.Decoded[:]) != u16(d[22:24]) {
		return h, nil, errors.New("bad-check")
	}
	h.PeerID = u64(h.Decoded[0:8])
	h.Sqnum = u32(h.Decoded[8:12])
	h.OrigLen = u16(h.Decoded[12:14])
	h.Count = h.Decoded[14] & 0x7f
	h.OptLAN = h.Decoded[14]&0x80 != 0
	h.Index = h.Decoded[15]
	if h.OrigLen > maxOrigLen || h.OrigLen < hdrLen {
		return h, nil, errors.New("bad-orig-len")
	}
	if h.Count == 0 || h.Index >= h.Count {
		return h, nil, errors.New("bad-index")
	}
	return h, d[hdrLen:], nil
}

// buildFragAck builds the 24-byte 0x70/0x02 ACK for a decoded fragment
// (iv_gute_fragment_init_ack: echo decoded [4:20], fresh key).
func buildFragAck(h fragHeader, key uint16) []byte {
	a := make([]byte, fragAckLen)
	a[0] = protoFrag
	a[1] = fragTypeAck
	binary.LittleEndian.PutUint16(a[2:4], fragAckLen)
	encodeFragHeader(a, h.Decoded, key)
	return a
}

// buildFragment is the sender side, used by tests only.
func buildFragment(peerID uint64, sqnum uint32, origLen uint16, count, index uint8, optLAN bool, payload []byte, key uint16) []byte {
	d := make([]byte, hdrLen+len(payload))
	d[0] = protoFrag
	d[1] = fragTypeData
	binary.LittleEndian.PutUint16(d[2:4], uint16(len(d)))
	var plain [16]byte
	binary.LittleEndian.PutUint64(plain[0:8], peerID)
	binary.LittleEndian.PutUint32(plain[8:12], sqnum)
	binary.LittleEndian.PutUint16(plain[12:14], origLen)
	plain[14] = count & 0x7f
	if optLAN {
		plain[14] |= 0x80
	}
	plain[15] = index
	encodeFragHeader(d, plain, key)
	copy(d[hdrLen:], payload)
	return d
}

// ---------------------------------------------------------------------
// Reassembly (spec 1.4)
// ---------------------------------------------------------------------

const (
	fragPartialTTL = 10 * time.Second
	fragDoneTTL    = 30 * time.Second
)

type fragKey struct {
	peer  uint64
	sqnum uint32
}

type fragPartial struct {
	origLen uint16
	count   uint8
	parts   map[uint8][]byte
	created time.Time
}

type reassembler struct {
	partial map[fragKey]*fragPartial
	done    map[fragKey]time.Time
}

func newReassembler() *reassembler {
	return &reassembler{partial: map[fragKey]*fragPartial{}, done: map[fragKey]time.Time{}}
}

// Fragment outcomes.
const (
	fragStored   = "stored"
	fragDup      = "duplicate"
	fragLate     = "already-complete"
	fragComplete = "complete"
	fragConflict = "conflict"
	fragBadSize  = "bad-size"
)

// add stores one decoded fragment. It returns the reassembled (still
// encrypted, maybe zipped) inner frame when the set is complete.
func (r *reassembler) add(h fragHeader, payload []byte, now time.Time) ([]byte, string) {
	r.expire(now)
	k := fragKey{h.PeerID, h.Sqnum}
	if _, ok := r.done[k]; ok {
		return nil, fragLate
	}
	p := r.partial[k]
	if p == nil {
		p = &fragPartial{origLen: h.OrigLen, count: h.Count, parts: map[uint8][]byte{}, created: now}
		r.partial[k] = p
	} else if p.origLen != h.OrigLen || p.count != h.Count {
		return nil, fragConflict
	}
	if _, ok := p.parts[h.Index]; ok {
		return nil, fragDup
	}
	p.parts[h.Index] = append([]byte(nil), payload...)
	if len(p.parts) < int(p.count) {
		return nil, fragStored
	}
	frame, ok := assemble(p)
	delete(r.partial, k)
	r.done[k] = now
	if !ok {
		return nil, fragBadSize
	}
	return frame, fragComplete
}

// assemble concatenates the parts. All non-last parts must share one
// size (taken from the fragments themselves, not from our MTU), and the
// total must equal orig_len.
func assemble(p *fragPartial) ([]byte, bool) {
	n := int(p.count)
	fragSize := len(p.parts[0])
	total := 0
	for i := 0; i < n; i++ {
		part, ok := p.parts[uint8(i)]
		if !ok || len(part) == 0 {
			return nil, false
		}
		if i < n-1 && len(part) != fragSize {
			return nil, false
		}
		total += len(part)
	}
	if total != int(p.origLen) {
		return nil, false
	}
	out := make([]byte, 0, total)
	for i := 0; i < n; i++ {
		out = append(out, p.parts[uint8(i)]...)
	}
	return out, true
}

func (r *reassembler) expire(now time.Time) {
	for k, p := range r.partial {
		if now.Sub(p.created) > fragPartialTTL {
			delete(r.partial, k)
		}
	}
	for k, t := range r.done {
		if now.Sub(t) > fragDoneTTL {
			delete(r.done, k)
		}
	}
}

// ---------------------------------------------------------------------
// Unzip (spec 4.2) and 0xB8 parsing (spec 5.2)
// ---------------------------------------------------------------------

// unzipFrame expands a DECRYPTED frame whose flags bit0 is set. The
// returned frame has [2:4] = orig+24 and the low 16 flag bits cleared.
// Frames with bit0 clear are returned unchanged.
func unzipFrame(frame []byte) ([]byte, error) {
	if len(frame) < hdrLen {
		return nil, errors.New("short-frame")
	}
	flags := u32(frame[20:24])
	if flags&flagZip == 0 {
		return frame, nil
	}
	want := int((flags >> 1) & 0x7fff)
	payload := frame[hdrLen:]
	csize, dsize, err := qlzSizes(payload)
	if err != nil || csize != len(payload) || dsize != want {
		return nil, errors.New("zip-size-mismatch")
	}
	plain, err := qlzDecompress(payload)
	if err != nil || len(plain) != want {
		return nil, errors.New("unzip-failed")
	}
	out := make([]byte, hdrLen+len(plain))
	copy(out, frame[:hdrLen])
	copy(out[hdrLen:], plain)
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.LittleEndian.PutUint32(out[20:24], flags&0xffff0000)
	return out, nil
}

type gdmResp struct {
	ReqSqnum uint32
	HasJSON  bool
	Err      uint16
	JSON     []byte
}

// parseGDMResp parses a decrypted, unzipped 0xB8 frame.
func parseGDMResp(frame []byte) (gdmResp, error) {
	var r gdmResp
	if len(frame) < 40 || frame[1] != subGDMResp {
		return r, errors.New("not-0xb8")
	}
	r.ReqSqnum = u32(frame[16:20])
	if int(u16(frame[2:4])) != len(frame) {
		return r, errors.New("frame-length-mismatch")
	}
	if u32(frame[20:24])&flagResp == 0 {
		return r, errors.New("resp-bit-clear")
	}
	r.Err = u16(frame[36:38])
	r.HasJSON = frame[32]&1 != 0
	if r.Err != 0 {
		return r, nil
	}
	if !r.HasJSON {
		return r, errors.New("no-json-flag")
	}
	jl := int(u16(frame[38:40]))
	if len(frame) != jl+b8MinLen {
		return r, errors.New("json-length-mismatch")
	}
	r.JSON = frame[40 : 40+jl]
	return r, nil
}

// ---------------------------------------------------------------------
// JSON extraction: only nightViewMode, nightVisionCon, iRLight.
// ---------------------------------------------------------------------

type nvReport struct {
	NightViewMode  string // integer form, or kind if not a number
	Pan, Fixed     string // per-lens auto/off/on
	NightVisionCon string
	IRLight        string
	NVM            int64 // nightViewMode when NVMIsInt
	NVMIsInt       bool  // nightViewMode is a plain JSON integer
}

// decodeJSON parses the 0xB8 body. Native hands it to cJSON_Parse as a
// NUL-terminated C string (giot_get_gdm_data_object_resp:93-95, 122), so
// json_len may or may not count a trailing NUL, and anything after the
// first NUL is ignored there; do the same here.
func decodeJSON(js []byte) (map[string]interface{}, error) {
	if i := bytes.IndexByte(js, 0); i >= 0 {
		js = js[:i]
	}
	js = bytes.TrimRight(js, " \t\r\n")
	var root map[string]interface{}
	if err := json.Unmarshal(js, &root); err != nil {
		return nil, errors.New("json-parse")
	}
	return root, nil
}

func lookup(m map[string]interface{}, path ...string) (interface{}, bool) {
	var cur interface{} = m
	for _, p := range path {
		obj, ok := cur.(map[string]interface{})
		if !ok {
			return nil, false
		}
		if cur, ok = obj[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// proWritable returns the ProWritable object: root.ProWritable when
// present, else root itself when it looks like the bare leaf (has
// videoSetting or light), since the reply shape for a leaf read is not
// confirmed.
func proWritable(root map[string]interface{}) map[string]interface{} {
	if v, ok := root["ProWritable"].(map[string]interface{}); ok {
		return v
	}
	if _, ok := root["videoSetting"]; ok {
		return root
	}
	if _, ok := root["light"]; ok {
		return root
	}
	return nil
}

func lensMode(b int64) string {
	switch b {
	case 0:
		return "auto"
	case 1:
		return "off"
	case 2:
		return "on"
	}
	return "unknown(" + strconv.FormatInt(b, 10) + ")"
}

func asInt(v interface{}) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}

// scalar renders a value as a number or bool; anything else as its kind.
func scalar(v interface{}, present bool) string {
	if !present {
		return "absent"
	}
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if i, ok := asInt(t); ok {
			return strconv.FormatInt(i, 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case string:
		return fmt.Sprintf("string(len=%d)", len(t))
	case []interface{}:
		return fmt.Sprintf("array(len=%d)", len(t))
	case map[string]interface{}:
		return "object"
	}
	return "unknown"
}

func extractNV(root map[string]interface{}) nvReport {
	r := nvReport{Pan: "n/a", Fixed: "n/a"}
	pw := proWritable(root)
	nvm, ok := lookup(pw, "videoSetting", "setVal", "nightViewMode")
	r.NightViewMode = scalar(nvm, ok)
	if ok {
		if i, isInt := asInt(nvm); isInt {
			r.NVM, r.NVMIsInt = i, true
			// One byte per lens, byte 0 = Pan Cam, byte 1 = Fixed Cam
			// (little-endian packing assumed).
			r.Pan = lensMode(i & 0xff)
			r.Fixed = lensMode((i >> 8) & 0xff)
		} else if arr, isArr := nvm.([]interface{}); isArr && len(arr) >= 2 {
			if a, ok := asInt(arr[0]); ok {
				r.Pan = lensMode(a)
			}
			if b, ok := asInt(arr[1]); ok {
				r.Fixed = lensMode(b)
			}
		}
	}
	v, ok := lookup(pw, "videoSetting", "setVal", "nightVisionCon")
	r.NightVisionCon = scalar(v, ok)
	v, ok = lookup(pw, "light", "setVal", "iRLight")
	r.IRLight = scalar(v, ok)
	return r
}

// keyLines returns sorted key NAMES (no values) at the top two levels.
func keyLines(root map[string]interface{}) []string {
	top := make([]string, 0, len(root))
	for k := range root {
		top = append(top, k)
	}
	sort.Strings(top)
	lines := []string{"keys top: " + join(top)}
	for _, k := range top {
		obj, ok := root[k].(map[string]interface{})
		if !ok {
			continue
		}
		sub := make([]string, 0, len(obj))
		for sk := range obj {
			sub = append(sub, sk)
		}
		sort.Strings(sub)
		lines = append(lines, "keys "+k+": "+join(sub))
	}
	return lines
}

func join(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ","
		}
		out += strconv.Quote(v)
	}
	return out
}
