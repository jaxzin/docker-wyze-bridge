package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/gwell/upstream/gwell"
)

// fakeConn records writes. Reads pop queued datagrams (an empty queue
// reads as a timeout); onWrite, when set, may queue replies.
type fakeConn struct {
	net.Conn
	writes  [][]byte
	queue   [][]byte
	onWrite func(c *fakeConn, b []byte)
}

func (c *fakeConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), b...))
	if c.onWrite != nil {
		c.onWrite(c, append([]byte(nil), b...))
	}
	return len(b), nil
}
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) Read(b []byte) (int, error) {
	if len(c.queue) == 0 {
		return 0, errFakeTimeout
	}
	d := c.queue[0]
	c.queue = c.queue[1:]
	return copy(b, d), nil
}

var errFakeTimeout = errors.New("fake read timeout")

func TestDispatchAckOrderFilterAndNoIDLeak(t *testing.T) {
	sk, pk := testKeys()
	conn := &fakeConn{}
	var out bytes.Buffer
	p := &probe{
		out:         &out,
		opt:         &options{},
		deadline:    time.Now().Add(time.Minute),
		conn:        conn,
		pwdKey:      pk,
		cert:        &gwell.CertifyResult{SessionKey: sk},
		routingID:   tRoutingID,
		readSqnum:   3,
		stage:       "b7-ack",
		reassembler: newReassembler(),
	}

	// 1. Server ACK for our 0xB7: 32 bytes, bit 20, code 0.
	ack := buildBitAck(0xB7, tRoutingID, 3, 0, sk, pk)
	if done, err := p.handleDatagram(ack); done || err != nil {
		t.Fatalf("ack: done=%v err=%v", done, err)
	}
	if len(conn.writes) != 0 || !p.b7Acked {
		t.Fatal("an incoming ACK must not be answered")
	}

	// 2. A frame for another routing ID: dropped, nothing written.
	foreign := buildB8Plain(3, []byte(`{}`))
	binary.LittleEndian.PutUint64(foreign[4:12], tRoutingID+1)
	encryptRespMode2(foreign, sk, pk)
	if done, _ := p.handleDatagram(foreign); done || len(conn.writes) != 0 {
		t.Fatal("foreign frame was acked or accepted")
	}

	// 3. The 0xB8 as shuffled fragments with one duplicate.
	js, _ := json.Marshal(map[string]interface{}{"ProWritable": map[string]interface{}{
		"videoSetting": map[string]interface{}{"setVal": map[string]interface{}{"nightViewMode": 0, "pad": strings.Repeat("y", 1500)}},
	}})
	enc := buildB8Plain(3, js)
	encryptRespMode2(enc, sk, pk)
	parts := split(enc, 1008)
	order := []int{1, 1, 0} // duplicate before completion
	var done bool
	for i, idx := range order {
		d := buildFragment(tPeerID, 5000, uint16(len(enc)), uint8(len(parts)), uint8(idx), false, parts[idx], uint16(i+1))
		var err error
		done, err = p.handleDatagram(d)
		if err != nil {
			t.Fatal(err)
		}
		if done && i != len(order)-1 {
			t.Fatal("delivered before all fragments")
		}
	}
	if !done {
		t.Fatalf("0xB8 not delivered; output:\n%s", out.String())
	}
	// One 24-byte ACK per fragment (the duplicate included), then one
	// 32-byte ACK for the reassembled 0xB8.
	sizes := []int{}
	for _, w := range conn.writes {
		sizes = append(sizes, len(w))
	}
	if fmt.Sprint(sizes) != "[24 24 24 32]" {
		t.Fatalf("write sizes %v", sizes)
	}
	b8ack := append([]byte(nil), conn.writes[3]...)
	if !gwell.DecryptFrameMode2(b8ack, sk, pk) || b8ack[1] != 0xB8 || u32(b8ack[12:16]) != 5000 || u64(b8ack[4:12]) != tRoutingID {
		t.Fatal("0xB8 ACK content")
	}
	s := out.String()
	if !strings.Contains(s, "nightViewMode=0 pan=auto fixed=auto") || !strings.Contains(s, "stage=done read ok") {
		t.Fatalf("output:\n%s", s)
	}
	for _, id := range []uint64{tRoutingID, tDevID, tPeerID} {
		for _, form := range []string{fmt.Sprintf("%x", id), fmt.Sprintf("%X", id), fmt.Sprint(id)} {
			if strings.Contains(s, form) {
				t.Fatalf("output leaks an id: %q", form)
			}
		}
	}
	if strings.Contains(s, "pad") || strings.Contains(s, "yyyy") {
		t.Fatal("output leaks JSON body")
	}
}

// pushFrame builds an encrypted, non-response 0x7E frame of sub-type sub
// with send-type 1 (ACK required) addressed to routingID.
func pushFrame(sub byte, routingID uint64, sk, pk *gwell.RC5Key) []byte {
	f := make([]byte, 32)
	f[0], f[1] = 0x7E, sub
	binary.LittleEndian.PutUint16(f[2:4], 32)
	binary.LittleEndian.PutUint64(f[4:12], routingID)
	binary.LittleEndian.PutUint32(f[12:16], 77)
	binary.LittleEndian.PutUint32(f[20:24], 2<<16|1<<18)
	gwell.EncryptFrameMode2(f, sk, pk)
	return f
}

func newTestProbe(conn *fakeConn, out *bytes.Buffer, sk, pk *gwell.RC5Key) *probe {
	return &probe{
		out:         out,
		opt:         &options{},
		deadline:    time.Now().Add(time.Minute),
		conn:        conn,
		pwdKey:      pk,
		cert:        &gwell.CertifyResult{SessionKey: sk, SessionID: tRoutingID},
		routingID:   tRoutingID,
		readSqnum:   3,
		stage:       "b8",
		reassembler: newReassembler(),
	}
}

func TestAckWithheldForNonB8(t *testing.T) {
	sk, pk := testKeys()
	for _, sub := range []byte{0xAE, 0xAC, 0xB0, 0xA4, 0xA1} {
		conn := &fakeConn{}
		var out bytes.Buffer
		p := newTestProbe(conn, &out, sk, pk)
		if done, err := p.handleDatagram(pushFrame(sub, tRoutingID, sk, pk)); done || err != nil {
			t.Fatalf("sub 0x%02x: done=%v err=%v", sub, done, err)
		}
		if len(conn.writes) != 0 {
			t.Fatalf("sub 0x%02x: probe wrote %d datagrams", sub, len(conn.writes))
		}
		if !strings.Contains(out.String(), "ack-withheld") {
			t.Fatalf("sub 0x%02x: output:\n%s", sub, out.String())
		}
	}
}

func TestRoutingFilterReportsChk(t *testing.T) {
	sk, pk := testKeys()
	other := make([]byte, 32)
	for i := range other {
		other[i] = byte(i*11 + 5)
	}
	cases := []struct {
		key  *gwell.RC5Key
		want string
	}{
		{sk, "chk=ok resp=0 id_eq_certify=false"},
		{gwell.NewRC5Key(other), "chk=bad resp=0"},
	}
	for _, c := range cases {
		conn := &fakeConn{}
		var out bytes.Buffer
		p := newTestProbe(conn, &out, sk, pk)
		p.handleDatagram(pushFrame(0xB8, tRoutingID+1, c.key, pk))
		s := out.String()
		if !strings.Contains(s, "drop=routing-filter "+c.want) || len(conn.writes) != 0 {
			t.Fatalf("want %q; output:\n%s", c.want, s)
		}
		if strings.Contains(s, fmt.Sprintf("%x", tRoutingID+1)) || strings.Contains(s, fmt.Sprint(tRoutingID+1)) {
			t.Fatal("output leaks an id")
		}
	}
}

func TestDecodeJSONTrailingNUL(t *testing.T) {
	for _, in := range []string{"{\"a\":1}", "{\"a\":1}\x00", "{\"a\":1}\x00\x00", "{\"a\":1}\n\x00junk"} {
		root, err := decodeJSON([]byte(in))
		if err != nil || root["a"] != float64(1) {
			t.Fatalf("%q: root=%v err=%v", in, root, err)
		}
	}
}
