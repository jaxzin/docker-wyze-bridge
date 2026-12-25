package gwell

import "encoding/binary"

// Keep the direct response to the sending peer as well as normal KCP
// delivery. A datagram may interleave data and control conversations.
func (s *Session) directACKs(frame []byte, send func([]byte)) {
	if len(frame) < 6 || frame[0] != 0xc0 {
		return
	}
	off := MTPPayloadOffset(frame[1])
	if len(frame) < off+IKCP_OVERHEAD {
		return
	}
	b := frame[off:]
	if b[0] == 0 {
		switch b[1] {
		case 1, 2, 4, 6, 0x21, 0x24, 0x25:
			size := int(binary.LittleEndian.Uint16(b[2:]))
			if size < 4 || size > len(b) {
				return
			}
			b = b[size:]
		}
	}
	for len(b) >= IKCP_OVERHEAD {
		h := b[:IKCP_OVERHEAD]
		b = b[IKCP_OVERHEAD:]
		n := binary.LittleEndian.Uint32(h[20:])
		if uint64(n) > uint64(len(b)) {
			return
		}
		b = b[n:]
		if h[4] != IKCP_CMD_PUSH {
			continue
		}
		var receiver *KCPConn
		switch binary.LittleEndian.Uint32(h) {
		case s.convData:
			receiver = s.dataKCP
		case s.convCtrl:
			receiver = s.ctrlKCP
		}
		if receiver == nil {
			continue
		}
		if ack := receiver.immediateACK(binary.LittleEndian.Uint32(h[12:]), binary.LittleEndian.Uint32(h[8:])); ack != nil {
			send(ack)
		}
	}
}

// Match the receive window and sequence checks used by Input and flushLocked.
func (kcp *KCPConn) immediateACK(sn, ts uint32) []byte {
	kcp.mu.Lock()
	defer kcp.mu.Unlock()
	if itimediff(sn, kcp.rcvNxt+kcp.rcvWnd) >= 0 {
		return nil
	}
	kcp.directDataACKs++
	ack := make([]byte, IKCP_OVERHEAD)
	encodeSeg(ack, &kcpSeg{conv: kcp.conv, cmd: IKCP_CMD_ACK, sn: sn, ts: ts, una: kcp.rcvNxt, wnd: kcp.availableWindow()})
	return ack
}

// Caller holds kcp.mu.
func (kcp *KCPConn) availableWindow() uint16 {
	used := uint32(len(kcp.rcvQueue))
	if used >= kcp.rcvWnd {
		return 0
	}
	return uint16(kcp.rcvWnd - used)
}
