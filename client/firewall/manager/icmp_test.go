package manager

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestICMPTypesFallback(t *testing.T) {
	tcp := &Port{Values: []uint16{443}}
	got, err := ICMPTypesFallback(tcp, ActionAccept)
	require.NoError(t, err)
	require.Same(t, tcp, got, "ports without ICMP types pass unchanged")

	got, err = ICMPTypesFallback(nil, ActionAccept)
	require.NoError(t, err)
	require.Nil(t, got)

	echo := &Port{ICMPTypes: []ICMPType{ICMPTypeEchoRequest}}
	_, err = ICMPTypesFallback(echo, ActionAccept)
	require.ErrorIs(t, err, ErrICMPTypesUnsupported, "accept rule must not widen to all ICMP")

	got, err = ICMPTypesFallback(echo, ActionDrop)
	require.NoError(t, err)
	require.Nil(t, got, "drop rule drops all ICMP")
}

func TestPortStringIncludesICMPTypes(t *testing.T) {
	a := &Port{ICMPTypes: []ICMPType{ICMPTypeEchoRequest}}
	b := &Port{ICMPTypes: []ICMPType{ICMPTypeEchoReply}}
	require.NotEqual(t, a.String(), b.String(), "rule IDs must differ by ICMP type")
}
