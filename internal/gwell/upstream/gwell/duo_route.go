package gwell

import (
	"net"
	"net/netip"
	"time"
)

type sessionUDP interface {
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	Close() error
}

func portStage(ip net.IP, advertised uint16, bound int) string {
	if ip.To4() == nil || advertised == 0 {
		return "port_unadvertised"
	}
	if int(advertised) == bound {
		return "port_retained"
	}
	return "port_changed"
}

func acceptStage(kind routeKind) string {
	switch kind {
	case routeLAN:
		return "accept_lan"
	case routeUDP:
		return "accept_udp_relay"
	case routeTCP:
		return "accept_tcp_relay"
	case routePass:
		return "accept_passthrough"
	default:
		return "accept_unknown"
	}
}

type routeKind byte

const (
	routePending routeKind = iota
	routeLAN
	routeUDP
	routeTCP
	routePass
)

type mtpRoute struct {
	kind routeKind
	peer netip.AddrPort
}

// Candidates are append-only. Their addresses are copied on discovery and
// never mutated. Never hold routeMu across KCP calls or network I/O.
func (s *Session) routeSnapshot() (mtpRoute, []*net.UDPAddr) {
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	return s.route, s.lanMTPAddrs[:len(s.lanMTPAddrs):len(s.lanMTPAddrs)]
}

func (s *Session) activeLAN() *net.UDPAddr {
	r, _ := s.routeSnapshot()
	if r.kind == routeLAN {
		return net.UDPAddrFromAddrPort(r.peer)
	}
	return nil
}

func (s *Session) udpRoute(frame []byte, from *net.UDPAddr) mtpRoute {
	if from == nil || from.Port <= 0 || len(frame) < 6 || frame[0] != 0xc0 {
		return mtpRoute{}
	}
	if MTPPayloadOffset(frame[1]) == 14 {
		if len(frame) < 14 {
			return mtpRoute{}
		}
		return mtpRoute{routeUDP, from.AddrPort()}
	}
	if !isCameraLanIP(from.IP) || (s.serverUDPAddr != nil && from.AddrPort() == s.serverUDPAddr.AddrPort()) {
		return mtpRoute{}
	}
	if !s.sawLAN {
		s.sawLAN = true
		s.stage("first_lan")
	}
	s.addLanMTPAddr(from)
	return mtpRoute{routeLAN, from.AddrPort()}
}

func (s *Session) selectRoute(r mtpRoute) {
	if r.kind == routePending {
		return
	}
	s.routeMu.Lock()
	s.route = r
	s.routeMu.Unlock()
}

// A meter response is discovery evidence only. The first ACCEPT for
// this session determines where START and subsequent traffic go.
func (s *Session) acceptMTP(frame []byte, r mtpRoute) uint32 {
	cmd := ParseMTPForAVSTREAMCTL(frame, len(frame), s.convCtrl, s.convData, nil)
	if cmd == 2 {
		s.selectRoute(r)
		s.stage(acceptStage(r.kind))
	}
	FeedMTPToKCP(frame, len(frame), s.dataKCP, s.ctrlKCP, s.convData, s.convCtrl)
	return cmd
}

// A relay can bootstrap a session before direct video starts. Only
// advancing the ordered data conversation can move the established path.
func (s *Session) receiveMTP(frame []byte, r mtpRoute) uint32 {
	before := s.dataKCP.RcvNxt()
	cmd := FeedMTPToKCP(frame, len(frame), s.dataKCP, s.ctrlKCP, s.convData, s.convCtrl)
	if s.dataKCP.RcvNxt() != before {
		s.selectRoute(r)
	}
	return cmd
}

func (s *Session) sendRoute(r mtpRoute, data []byte) {
	s.writeRoute(r, data)
}

func (s *Session) writeRoute(r mtpRoute, data []byte) bool {
	switch r.kind {
	case routeLAN:
		n, err := s.pc.WriteToUDP(data, net.UDPAddrFromAddrPort(r.peer))
		return err == nil && n == len(data)
	case routeUDP:
		ext := BuildExtendedMTPFrame(data[6:], s.targetDev.TID, data[1]&0x80 != 0)
		n, err := s.pc.WriteToUDP(ext, net.UDPAddrFromAddrPort(r.peer))
		return err == nil && n == len(ext)
	case routeTCP:
		tcpData := append([]byte(nil), data...)
		tcpData[1] &^= 0x10
		s.tcpRelay.SetWriteDeadline(time.Now().Add(3 * time.Second))
		n, err := s.tcpRelay.Write(tcpData)
		return err == nil && n == len(tcpData)
	case routePass:
		if s.serverUDPAddr != nil && s.cfg.Token != nil && s.certResult != nil {
			wrapped := BuildPassthroughData(s.cfg.Token, s.routingSessionID, s.nextSqnum(),
				s.targetDev.TID, s.linkID, data, s.certResult.SessionKey, s.pwdKey)
			n, err := s.pc.WriteToUDP(wrapped, s.serverUDPAddr)
			return err == nil && n == len(wrapped)
		}
	}
	return false
}

func (s *Session) sendMTP(data []byte) {
	if len(data) < 6 || data[0] != 0xc0 {
		return
	}
	r, candidates := s.routeSnapshot()
	if r.kind != routePending {
		s.sendObserved(r, data, false)
		return
	}
	// Preserve discovery fan-out only until a route is established.
	if len(candidates) > 0 {
		for _, addr := range candidates {
			s.pc.WriteToUDP(data, addr)
		}
		return
	}
	if s.tcpRelay != nil {
		s.sendRoute(mtpRoute{kind: routeTCP}, data)
	}
	for _, rt := range s.udpRelayTargets {
		s.sendRoute(mtpRoute{routeUDP, rt.Addr.AddrPort()}, data)
	}
	s.sendRoute(mtpRoute{kind: routePass}, data)
}
