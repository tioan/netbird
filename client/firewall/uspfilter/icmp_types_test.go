package uspfilter

import (
	"net"
	"net/netip"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"

	fw "github.com/netbirdio/netbird/client/firewall/manager"
	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/device"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

func createICMPPacket(t *testing.T, srcIP, dstIP string, icmpType uint8) []byte {
	t.Helper()

	src := net.ParseIP(srcIP)
	dst := net.ParseIP(dstIP)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}

	var err error
	if src.To4() == nil {
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: src, DstIP: dst, NextHeader: layers.IPProtocolICMPv6}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(icmpType, 0)}
		_ = icmp.SetNetworkLayerForChecksum(ip6)
		err = gopacket.SerializeLayers(buf, opts, ip6, icmp, gopacket.Payload(make([]byte, 4)))
	} else {
		ip4 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolICMPv4}
		icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(icmpType, 0)}
		err = gopacket.SerializeLayers(buf, opts, ip4, icmp)
	}
	require.NoError(t, err)
	return buf.Bytes()
}

func TestPeerACLICMPTypes(t *testing.T) {
	ifaceMock := &IFaceMock{
		SetFilterFunc: func(device.PacketFilter) error { return nil },
		AddressFunc: func() wgaddr.Address {
			return wgaddr.Address{
				IP:      netip.MustParseAddr("100.10.0.100"),
				Network: netip.MustParsePrefix("100.10.0.0/16"),
				IPv6:    netip.MustParseAddr("fd00::100"),
				IPv6Net: netip.MustParsePrefix("fd00::/64"),
			}
		},
	}

	echoOnly := &fw.Port{ICMPTypes: []fw.ICMPType{fw.ICMPTypeEchoRequest}}
	tooBigOnly := &fw.Port{ICMPTypes: []fw.ICMPType{fw.ICMPTypePacketTooBig}}

	testCases := []struct {
		name     string
		src, dst string
		icmpType uint8
		ruleIP   string
		rulePort *fw.Port
		blocked  bool
	}{
		{"v4 echo request allowed by echo-only rule", "100.10.0.1", "100.10.0.100", layers.ICMPv4TypeEchoRequest, "100.10.0.1", echoOnly, false},
		{"v4 timestamp blocked by echo-only rule", "100.10.0.1", "100.10.0.100", layers.ICMPv4TypeTimestampRequest, "100.10.0.1", echoOnly, true},
		{"v4 redirect blocked by echo-only rule", "100.10.0.1", "100.10.0.100", layers.ICMPv4TypeRedirect, "100.10.0.1", echoOnly, true},
		{"v4 timestamp allowed by rule without types", "100.10.0.1", "100.10.0.100", layers.ICMPv4TypeTimestampRequest, "100.10.0.1", nil, false},
		{"v6 echo request allowed by echo-only rule", "fd00::1", "fd00::100", layers.ICMPv6TypeEchoRequest, "fd00::1", echoOnly, false},
		{"v6 router advertisement blocked by echo-only rule", "fd00::1", "fd00::100", layers.ICMPv6TypeRouterAdvertisement, "fd00::1", echoOnly, true},
		{"v4 echo request blocked by v6-only type", "100.10.0.1", "100.10.0.100", layers.ICMPv4TypeEchoRequest, "100.10.0.1", tooBigOnly, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			manager, err := Create(Config{IFace: ifaceMock, FlowLogger: flowLogger, MTU: iface.DefaultMTU})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close(nil)) })
			require.NoError(t, manager.UpdateLocalIPs())

			rule, err := manager.AddFilterRule(nil, pfx(net.ParseIP(tc.ruleIP)), fw.Network{}, fw.ProtocolICMP, nil, tc.rulePort, fw.ActionAccept)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.DeleteFilterRule(rule)) })

			packet := createICMPPacket(t, tc.src, tc.dst, tc.icmpType)
			require.Equal(t, tc.blocked, manager.FilterInbound(packet, 0))
		})
	}
}

func TestICMPTypeFamilies(t *testing.T) {
	v4, ok := fw.ICMPTypeEchoRequest.V4()
	require.True(t, ok)
	require.Equal(t, uint8(layers.ICMPv4TypeEchoRequest), v4)

	v6, ok := fw.ICMPTypeEchoRequest.V6()
	require.True(t, ok)
	require.Equal(t, uint8(layers.ICMPv6TypeEchoRequest), v6)

	_, ok = fw.ICMPTypePacketTooBig.V4()
	require.False(t, ok, "packet-too-big has no ICMPv4 counterpart")

	require.False(t, fw.ICMPTypeUnspecified.Valid())
}
