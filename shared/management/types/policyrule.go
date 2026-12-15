package types

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// PolicyTrafficActionType action type for the firewall
type PolicyTrafficActionType string

// PolicyRuleProtocolType type of traffic
type PolicyRuleProtocolType string

const (
	// PolicyTrafficActionAccept indicates that the traffic is accepted
	PolicyTrafficActionAccept = PolicyTrafficActionType("accept")
	// PolicyTrafficActionDrop indicates that the traffic is dropped
	PolicyTrafficActionDrop = PolicyTrafficActionType("drop")
)

const (
	// PolicyRuleProtocolALL type of traffic
	PolicyRuleProtocolALL = PolicyRuleProtocolType("all")
	// PolicyRuleProtocolTCP type of traffic
	PolicyRuleProtocolTCP = PolicyRuleProtocolType("tcp")
	// PolicyRuleProtocolUDP type of traffic
	PolicyRuleProtocolUDP = PolicyRuleProtocolType("udp")
	// PolicyRuleProtocolICMP type of traffic
	PolicyRuleProtocolICMP = PolicyRuleProtocolType("icmp")
	// PolicyRuleProtocolNetbirdSSH type of traffic
	PolicyRuleProtocolNetbirdSSH = PolicyRuleProtocolType("netbird-ssh")
	// PolicyRuleProtocolNetbirdVNC type of traffic
	PolicyRuleProtocolNetbirdVNC = PolicyRuleProtocolType("netbird-vnc")
)

// RulePortRange represents a range of ports for a firewall rule.
type RulePortRange struct {
	Start uint16
	End   uint16
}

func (r *RulePortRange) ToProto() *proto.PortInfo {
	return &proto.PortInfo{
		PortSelection: &proto.PortInfo_Range_{
			Range: &proto.PortInfo_Range{
				Start: uint32(r.Start),
				End:   uint32(r.End),
			},
		},
	}
}

func (r *RulePortRange) Equal(other *RulePortRange) bool {
	return r.Start == other.Start && r.End == other.End
}

func ParseRuleString(rule string) (PolicyRuleProtocolType, RulePortRange, error) {
	rule = strings.TrimSpace(strings.ToLower(rule))
	if rule == "all" {
		return PolicyRuleProtocolALL, RulePortRange{}, nil
	}
	if rule == "icmp" {
		return PolicyRuleProtocolICMP, RulePortRange{}, nil
	}
	// The NetBird marker protocols carry their own port, so they are written
	// bare, the way "all" and "icmp" are. That is what the temporary-access
	// flow sends. The protocol/port spellings below stay accepted.
	if rule == string(PolicyRuleProtocolNetbirdSSH) {
		return PolicyRuleProtocolNetbirdSSH, RulePortRange{Start: nativeSSHPortNumber, End: nativeSSHPortNumber}, nil
	}
	if rule == string(PolicyRuleProtocolNetbirdVNC) {
		return PolicyRuleProtocolNetbirdVNC, RulePortRange{Start: VNCInternalPort, End: VNCInternalPort}, nil
	}

	split := strings.Split(rule, "/")
	if len(split) != 2 {
		return "", RulePortRange{}, errors.New("invalid rule format: expected protocol/port or protocol/port-range")
	}

	protoStr := strings.TrimSpace(split[0])
	portStr := strings.TrimSpace(split[1])

	var protocol PolicyRuleProtocolType
	switch protoStr {
	case "tcp":
		protocol = PolicyRuleProtocolTCP
	case "udp":
		protocol = PolicyRuleProtocolUDP
	case "icmp":
		return "", RulePortRange{}, errors.New("icmp does not accept ports; use 'icmp' without '/…'")
	case "netbird-ssh":
		return PolicyRuleProtocolNetbirdSSH, RulePortRange{Start: nativeSSHPortNumber, End: nativeSSHPortNumber}, nil
	case "netbird-vnc":
		return PolicyRuleProtocolNetbirdVNC, RulePortRange{Start: VNCInternalPort, End: VNCInternalPort}, nil
	default:
		return "", RulePortRange{}, fmt.Errorf("invalid protocol: %q", protoStr)
	}

	portRange, err := parsePortRange(portStr)
	if err != nil {
		return "", RulePortRange{}, err
	}

	return protocol, portRange, nil
}

func parsePortRange(portStr string) (RulePortRange, error) {
	if strings.Contains(portStr, "-") {
		rangeParts := strings.Split(portStr, "-")
		if len(rangeParts) != 2 {
			return RulePortRange{}, fmt.Errorf("invalid port range %q", portStr)
		}
		start, err := parsePort(strings.TrimSpace(rangeParts[0]))
		if err != nil {
			return RulePortRange{}, err
		}
		end, err := parsePort(strings.TrimSpace(rangeParts[1]))
		if err != nil {
			return RulePortRange{}, err
		}
		if start > end {
			return RulePortRange{}, fmt.Errorf("invalid port range: start %d > end %d", start, end)
		}
		return RulePortRange{Start: uint16(start), End: uint16(end)}, nil
	}

	p, err := parsePort(portStr)
	if err != nil {
		return RulePortRange{}, err
	}

	return RulePortRange{Start: uint16(p), End: uint16(p)}, nil
}

func parsePort(portStr string) (int, error) {

	if portStr == "" {
		return 0, errors.New("empty port")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port out of range (1–65535): %d", p)
	}
	return p, nil
}

// ICMPTypeNames maps the family-neutral ICMP type names a policy rule accepts
// to their wire value. The client maps each to the ICMPv4 or ICMPv6 number.
var ICMPTypeNames = map[string]proto.ICMPType{
	"echo-request":            proto.ICMPType_ICMP_TYPE_ECHO_REQUEST,
	"echo-reply":              proto.ICMPType_ICMP_TYPE_ECHO_REPLY,
	"destination-unreachable": proto.ICMPType_ICMP_TYPE_DESTINATION_UNREACHABLE,
	"time-exceeded":           proto.ICMPType_ICMP_TYPE_TIME_EXCEEDED,
	"parameter-problem":       proto.ICMPType_ICMP_TYPE_PARAMETER_PROBLEM,
	"packet-too-big":          proto.ICMPType_ICMP_TYPE_PACKET_TOO_BIG,
}

// ValidateICMPTypes checks the ICMP types of a rule: they are only allowed
// with protocol icmp, and each must be a known name, listed once.
func ValidateICMPTypes(protocol PolicyRuleProtocolType, icmpTypes []string) error {
	if len(icmpTypes) == 0 {
		return nil
	}
	if protocol != PolicyRuleProtocolICMP {
		return fmt.Errorf("icmp_types require protocol icmp, got %q", protocol)
	}
	seen := make(map[string]struct{}, len(icmpTypes))
	for _, name := range icmpTypes {
		if _, ok := ICMPTypeNames[name]; !ok {
			return fmt.Errorf("unknown ICMP type %q", name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate ICMP type %q", name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

// ICMPTypesToProto converts ICMP type names to their wire values. A number
// (what ICMPTypesFromProto keeps for a value it does not know) passes through
// unchanged, and anything else becomes ICMP_TYPE_UNSPECIFIED: the receiving
// client then skips an accept rule instead of widening it to all ICMP.
func ICMPTypesToProto(icmpTypes []string) []proto.ICMPType {
	if len(icmpTypes) == 0 {
		return nil
	}
	out := make([]proto.ICMPType, 0, len(icmpTypes))
	for _, name := range icmpTypes {
		if t, ok := ICMPTypeNames[name]; ok {
			out = append(out, t)
			continue
		}
		n, err := strconv.ParseUint(name, 10, 31)
		if err != nil {
			n = uint64(proto.ICMPType_ICMP_TYPE_UNSPECIFIED)
		}
		out = append(out, proto.ICMPType(n))
	}
	return out
}

// ICMPTypesFromProto converts wire values back to names. A value this build
// does not know is kept as its number, so it is never silently dropped.
func ICMPTypesFromProto(icmpTypes []proto.ICMPType) []string {
	if len(icmpTypes) == 0 {
		return nil
	}
	out := make([]string, 0, len(icmpTypes))
	for _, t := range icmpTypes {
		name := ""
		for n, v := range ICMPTypeNames {
			if v == t {
				name = n
				break
			}
		}
		if name == "" {
			name = strconv.Itoa(int(t))
		}
		out = append(out, name)
	}
	return out
}
