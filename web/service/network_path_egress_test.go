package service

import (
	"testing"
)

func TestNetworkStringList(t *testing.T) {
	got:=networkStringList([]any{"edge","direct"})
	if len(got)!=2 || got[0]!="edge" || got[1]!="direct" { t.Fatalf("unexpected list: %#v",got) }
	if got:=networkStringList("single"); len(got)!=1 || got[0]!="single" { t.Fatalf("unexpected scalar list: %#v",got) }
}
func TestNetworkRuleConditionsAvoidValuesForLists(t *testing.T) {
	got:=networkRuleConditions(map[string]any{"domain":[]any{"one.example","two.example"},"port":"443","inboundTag":[]any{"in-a"}})
	if got!="domain (2 values), port=443, inboundTag (1 values)" { t.Fatalf("unexpected condition summary: %q",got) }
}

func TestTraceNetworkOutboundProxyChain(t *testing.T) {
	outbounds := map[string]map[string]any{
		"entry": {"tag":"entry", "protocol":"socks", "proxySettings":map[string]any{"tag":"carrier"}},
		"carrier": {"tag":"carrier", "protocol":"wireguard", "streamSettings":map[string]any{"sockopt":map[string]any{"dialerProxy":"uplink"}}},
		"uplink": {"tag":"uplink", "protocol":"freedom"},
	}
	got := traceNetworkOutbound("entry", outbounds)
	want := []string{"entry [socks]", "carrier [wireguard]", "uplink [freedom]"}
	if len(got)!=len(want) { t.Fatalf("unexpected chain length: %#v",got) }
	for i := range want { if got[i]!=want[i] { t.Fatalf("chain[%d]=%q, want %q; full=%#v",i,got[i],want[i],got) } }
}

func TestTraceNetworkOutboundDetectsCycle(t *testing.T) {
	outbounds := map[string]map[string]any{
		"a": {"protocol":"socks", "proxySettings":map[string]any{"tag":"b"}},
		"b": {"protocol":"freedom", "proxySettings":map[string]any{"tag":"a"}},
	}
	got := traceNetworkOutbound("a",outbounds)
	if len(got)!=3 || got[2]!="a (cycle detected)" { t.Fatalf("expected cycle marker, got %#v",got) }
}

func TestTraceNetworkOutboundMissingDefinition(t *testing.T) {
	got := traceNetworkOutbound("missing",map[string]map[string]any{})
	if len(got)!=1 || got[0]!="missing (definition missing)" { t.Fatalf("unexpected missing outbound trace: %#v",got) }
}
