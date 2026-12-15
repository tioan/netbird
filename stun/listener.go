package stun

import (
	"net"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// listener wraps a UDP listener so that replies leave from the address the
// request was sent to.
//
// On a socket bound to the unspecified address (":3478", the default) the
// kernel picks the source address of a reply by routing, which is not always
// the address the client asked: on a host with several addresses, or for a
// client on the host itself querying 127.0.0.2, the reply comes from another
// address, and a client on a connected UDP socket drops it. Where the
// platform supports it, the destination of each request is read with
// IP_PKTINFO / IPV6_PKTINFO and set as the source of the reply. Elsewhere,
// and on sockets bound to one address, replies are sent as before.
type listener struct {
	conn *net.UDPConn
	// pktinfo is set when destination addresses are delivered.
	pktinfo bool
	oob     []byte
	logger  *log.Entry
}

func newListener(conn *net.UDPConn, logger *log.Entry) *listener {
	l := &listener{conn: conn, logger: logger}

	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || (local.IP != nil && !local.IP.IsUnspecified()) {
		return l
	}

	// A wildcard socket is IPv6 (dual-stack on most systems) or IPv4; the
	// IPv6 option is refused on an IPv4 socket. On a dual-stack socket the
	// kernel reports IPv4 requests with IP_PKTINFO, so ask for both.
	v6 := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst, true) == nil
	v4 := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true) == nil
	l.pktinfo = v6 || v4
	if !l.pktinfo {
		logger.Debugf("listener %s: destination address not available, replies use the kernel's source address", local)
		return l
	}
	l.oob = make([]byte, len(ipv4.NewControlMessage(ipv4.FlagDst))+len(ipv6.NewControlMessage(ipv6.FlagDst)))
	return l
}

// read reads one packet and returns its sender and, if known, the local
// address it was sent to.
func (l *listener) read(buf []byte) (int, *net.UDPAddr, net.IP, error) {
	if !l.pktinfo {
		n, addr, err := l.conn.ReadFromUDP(buf)
		return n, addr, nil, err
	}

	n, oobn, _, addr, err := l.conn.ReadMsgUDP(buf, l.oob)
	if err != nil {
		return n, addr, nil, err
	}
	return n, addr, destination(l.oob[:oobn]), nil
}

// destination returns the destination address from the control messages of
// a received packet, nil if there is none.
func destination(oob []byte) net.IP {
	if len(oob) == 0 {
		return nil
	}
	var cm4 ipv4.ControlMessage
	if cm4.Parse(oob) == nil && cm4.Dst != nil {
		return cm4.Dst
	}
	var cm6 ipv6.ControlMessage
	if cm6.Parse(oob) == nil && cm6.Dst != nil {
		return cm6.Dst
	}
	return nil
}

// write sends b to addr, from src when src is known. If the platform refuses
// the source address, the reply is sent without it.
func (l *listener) write(b []byte, addr *net.UDPAddr, src net.IP) (int, error) {
	if !l.pktinfo || src == nil || src.IsUnspecified() {
		return l.conn.WriteToUDP(b, addr)
	}

	// IP_PKTINFO for an IPv4 source, also on a dual-stack socket: the
	// kernel sends to IPv4-mapped addresses through its IPv4 path, which
	// takes it.
	var oob []byte
	if src4 := src.To4(); src4 != nil {
		oob = (&ipv4.ControlMessage{Src: src4}).Marshal()
	} else {
		oob = (&ipv6.ControlMessage{Src: src}).Marshal()
	}
	if len(oob) == 0 {
		return l.conn.WriteToUDP(b, addr)
	}
	n, _, err := l.conn.WriteMsgUDP(b, oob, addr)
	if err == nil {
		return n, nil
	}
	l.logger.Debugf("send to %s from %s failed (%v), sending without a source address", addr, src, err)
	return l.conn.WriteToUDP(b, addr)
}
