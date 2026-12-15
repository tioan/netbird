package acl

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	fwmgr "github.com/netbirdio/netbird/client/firewall/manager"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
)

func icmpRule(t *testing.T, src string, action mgmProto.RuleAction, types ...mgmProto.ICMPType) *mgmProto.FirewallRule {
	t.Helper()
	return &mgmProto.FirewallRule{
		PolicyID:       []byte("policy"),
		Direction:      mgmProto.RuleDirection_IN,
		Action:         action,
		Protocol:       mgmProto.RuleProtocol_ICMP,
		SourcePrefixes: [][]byte{netiputil.EncodeAddr(netip.MustParseAddr(src))},
		IcmpTypes:      types,
	}
}

func TestGroupPeerRulesKeepsICMPTypesApart(t *testing.T) {
	rules := []*mgmProto.FirewallRule{
		icmpRule(t, "100.64.0.1", mgmProto.RuleAction_ACCEPT, mgmProto.ICMPType_ICMP_TYPE_ECHO_REQUEST),
		icmpRule(t, "100.64.0.2", mgmProto.RuleAction_ACCEPT, mgmProto.ICMPType_ICMP_TYPE_ECHO_REQUEST),
		icmpRule(t, "100.64.0.3", mgmProto.RuleAction_ACCEPT),
	}

	groups, denyErr, err := groupPeerRules(rules)
	require.NoError(t, denyErr)
	require.NoError(t, err)
	require.Len(t, groups, 2, "rules with different ICMP types must not merge")
	require.Len(t, groups[0].sources, 2)
	require.Len(t, groups[1].sources, 1)

	port, err := resolveGroupPort(groups[0])
	require.NoError(t, err)
	require.Equal(t, &fwmgr.Port{ICMPTypes: []fwmgr.ICMPType{fwmgr.ICMPTypeEchoRequest}}, port)

	port, err = resolveGroupPort(groups[1])
	require.NoError(t, err)
	require.Nil(t, port, "a rule without ICMP types keeps matching all ICMP")
}

func TestResolveUnknownICMPTypeNeverWidens(t *testing.T) {
	unknown := mgmProto.ICMPType(99)

	accept := &peerRuleGroup{protocol: mgmProto.RuleProtocol_ICMP, action: mgmProto.RuleAction_ACCEPT, icmpTypes: []mgmProto.ICMPType{unknown}}
	_, err := resolveGroupPort(accept)
	require.Error(t, err, "an accept rule with an unknown type is skipped")

	drop := &peerRuleGroup{protocol: mgmProto.RuleProtocol_ICMP, action: mgmProto.RuleAction_DROP, icmpTypes: []mgmProto.ICMPType{unknown}}
	port, err := resolveGroupPort(drop)
	require.NoError(t, err)
	require.Nil(t, port, "a drop rule with an unknown type drops all ICMP")
}
