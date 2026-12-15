package manager

import (
	"errors"
	"strings"
)

// ICMPType is a family-neutral ICMP message type. A rule limited to ICMP
// types matches a packet when the packet's ICMPv4 or ICMPv6 type number is
// the one the ICMPType maps to for that family.
type ICMPType uint8

const (
	ICMPTypeUnspecified ICMPType = iota
	ICMPTypeEchoRequest
	ICMPTypeEchoReply
	ICMPTypeDestinationUnreachable
	ICMPTypeTimeExceeded
	ICMPTypeParameterProblem
	// ICMPTypePacketTooBig exists in ICMPv6 only.
	ICMPTypePacketTooBig
)

type icmpTypeInfo struct {
	name string
	v4   int // -1 when the type has no ICMPv4 counterpart
	v6   int
}

var icmpTypes = map[ICMPType]icmpTypeInfo{
	ICMPTypeEchoRequest:            {"echo-request", 8, 128},
	ICMPTypeEchoReply:              {"echo-reply", 0, 129},
	ICMPTypeDestinationUnreachable: {"destination-unreachable", 3, 1},
	ICMPTypeTimeExceeded:           {"time-exceeded", 11, 3},
	ICMPTypeParameterProblem:       {"parameter-problem", 12, 4},
	ICMPTypePacketTooBig:           {"packet-too-big", -1, 2},
}

// V4 returns the ICMPv4 type number, false if the type has none.
func (t ICMPType) V4() (uint8, bool) {
	info, ok := icmpTypes[t]
	if !ok || info.v4 < 0 {
		return 0, false
	}
	return uint8(info.v4), true
}

// V6 returns the ICMPv6 type number, false if the type has none.
func (t ICMPType) V6() (uint8, bool) {
	info, ok := icmpTypes[t]
	if !ok || info.v6 < 0 {
		return 0, false
	}
	return uint8(info.v6), true
}

// Valid reports whether t is a known ICMP type.
func (t ICMPType) Valid() bool {
	_, ok := icmpTypes[t]
	return ok
}

func (t ICMPType) String() string {
	if info, ok := icmpTypes[t]; ok {
		return info.name
	}
	return "unknown"
}

func icmpTypesString(types []ICMPType) string {
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = t.String()
	}
	return strings.Join(names, ",")
}

// ErrICMPTypesUnsupported is returned by a backend that cannot match
// individual ICMP types for an accept rule.
var ErrICMPTypesUnsupported = errors.New("ICMP type match not supported by this firewall backend")

// ICMPTypesFallback is for backends that cannot match ICMP types. It never
// lets a rule match more than it was written for: an accept rule limited to
// ICMP types fails with ErrICMPTypesUnsupported, a drop rule drops every
// ICMP type. Any other port is returned unchanged.
func ICMPTypesFallback(dPort *Port, action Action) (*Port, error) {
	if dPort == nil || len(dPort.ICMPTypes) == 0 {
		return dPort, nil
	}
	if action == ActionDrop {
		return nil, nil
	}
	return nil, ErrICMPTypesUnsupported
}
