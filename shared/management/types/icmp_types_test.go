package types

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestValidateICMPTypes(t *testing.T) {
	require.NoError(t, ValidateICMPTypes(PolicyRuleProtocolICMP, nil), "empty keeps all ICMP")
	require.NoError(t, ValidateICMPTypes(PolicyRuleProtocolTCP, nil))
	require.NoError(t, ValidateICMPTypes(PolicyRuleProtocolICMP, []string{"echo-request", "packet-too-big"}))

	require.Error(t, ValidateICMPTypes(PolicyRuleProtocolTCP, []string{"echo-request"}), "types need protocol icmp")
	require.Error(t, ValidateICMPTypes(PolicyRuleProtocolALL, []string{"echo-request"}), "types need protocol icmp")
	require.Error(t, ValidateICMPTypes(PolicyRuleProtocolICMP, []string{"redirect"}), "unknown name")
	require.Error(t, ValidateICMPTypes(PolicyRuleProtocolICMP, []string{"8"}), "numbers are not accepted")
	require.Error(t, ValidateICMPTypes(PolicyRuleProtocolICMP, []string{"echo-request", "echo-request"}), "duplicate")
}

func TestICMPTypesProtoRoundTrip(t *testing.T) {
	names := []string{"echo-request", "time-exceeded"}
	wire := ICMPTypesToProto(names)
	assert.Equal(t, []proto.ICMPType{proto.ICMPType_ICMP_TYPE_ECHO_REQUEST, proto.ICMPType_ICMP_TYPE_TIME_EXCEEDED}, wire)
	assert.Equal(t, names, ICMPTypesFromProto(wire))

	assert.Nil(t, ICMPTypesToProto(nil))
	assert.Nil(t, ICMPTypesFromProto(nil))
}

// A wire value this build does not know must survive a decode/encode cycle
// (the components path decodes on the client and re-encodes): dropping it
// would turn a limited rule into one that allows every ICMP type.
func TestICMPTypesUnknownValueNeverWidens(t *testing.T) {
	unknown := proto.ICMPType(42)
	names := ICMPTypesFromProto([]proto.ICMPType{unknown})
	require.Equal(t, []string{"42"}, names)
	require.Equal(t, []proto.ICMPType{unknown}, ICMPTypesToProto(names))

	require.Equal(t, []proto.ICMPType{proto.ICMPType_ICMP_TYPE_UNSPECIFIED}, ICMPTypesToProto([]string{"bogus"}))
}

func TestConnResourcesKeepICMPTypes(t *testing.T) {
	target := &nmdata.Peer{ID: "target", IP: netip.MustParseAddr("100.64.0.10")}
	peer := &nmdata.Peer{ID: "src", IP: netip.MustParseAddr("100.64.0.1")}

	echoOnly := &nmdata.PolicyRule{
		ID:        "echo",
		Action:    string(PolicyTrafficActionAccept),
		Protocol:  string(PolicyRuleProtocolICMP),
		ICMPTypes: []string{"echo-request"},
	}
	allICMP := &nmdata.PolicyRule{
		ID:       "echo", // same rule ID: only the ICMP types differ
		Action:   string(PolicyTrafficActionAccept),
		Protocol: string(PolicyRuleProtocolICMP),
	}

	c := &NetworkMapComponents{}
	add, get := c.connResourcesGenerator(target)
	add(echoOnly, []*nmdata.Peer{peer}, FirewallRuleDirectionIN)
	add(allICMP, []*nmdata.Peer{peer}, FirewallRuleDirectionIN)

	_, rules := get()
	require.Len(t, rules, 2, "rules differing only in ICMP types must not be deduplicated")
	assert.Equal(t, []string{"echo-request"}, rules[0].ICMPTypes)
	assert.Empty(t, rules[1].ICMPTypes)
}
