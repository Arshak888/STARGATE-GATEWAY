package service

import (
	"testing"
)

func TestParseNetworkPolicyRules(t *testing.T) {
	raw := `[{"priority":0,"table":"local"},{"priority":100,"src":"0.0.0.0/0","fwmark":"0x1","table":100,"action":"lookup"}]`
	got,err:=parseNetworkPolicyRules(raw)
	if err!=nil { t.Fatal(err) }
	if len(got)!=2 || got[1].Priority!="100" || got[1].FirewallMark!="0x1" || got[1].Table!="100" { t.Fatalf("unexpected rules: %#v",got) }
}
func TestParseNetworkRoutes(t *testing.T) {
	raw := `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","table":"main"},{"dev":"lo","type":"local"}]`
	got,err:=parseNetworkRoutes(raw)
	if err!=nil { t.Fatal(err) }
	if len(got)!=2 || got[0].Gateway!="192.0.2.1" || got[1].Destination!="default" { t.Fatalf("unexpected routes: %#v",got) }
}
func TestSummarizeNetworkFirewall(t *testing.T) {
	raw := "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -j TPROXY --on-port 1234 --tproxy-mark 0x1\n-A POSTROUTING -j MASQUERADE\n-A OUTPUT -j MARK --set-mark 0x1\nCOMMIT\n"
	got:=summarizeNetworkFirewall(raw,"iptables")
	if got.TProxyRules==0 || got.NATRules==0 || got.MarkRules==0 || got.Chains!=1 { t.Fatalf("unexpected summary: %#v",got) }
}

func TestBoundedNetworkOutputEnforcesLimitDuringWrite(t *testing.T) {
	output := &boundedNetworkOutput{limit: 8}
	if n, err := output.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("first write = (%d, %v), want (4, nil)", n, err)
	}
	if n, err := output.Write([]byte("567890")); err != errNetworkCommandOutputLimit || n != 4 {
		t.Fatalf("overflow write = (%d, %v), want (4, output limit error)", n, err)
	}
	if got := output.String(); got != "12345678" {
		t.Fatalf("buffer = %q, want exactly 8 bytes", got)
	}
	if !output.exceeded {
		t.Fatal("overflow was not recorded")
	}
}

func TestBoundedNetworkOutputAllowsExactLimit(t *testing.T) {
	output := &boundedNetworkOutput{limit: 4}
	if n, err := output.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("exact-limit write = (%d, %v), want (4, nil)", n, err)
	}
	if output.exceeded {
		t.Fatal("exact-limit output was incorrectly marked as overflow")
	}
}

func TestSummarizeNetworkFirewallExtractsMarks(t *testing.T) {
	raw := "*mangle\n-A PREROUTING -m mark --mark 0x1/0xff -j ACCEPT\n-A OUTPUT -j MARK --set-mark 0x42\nCOMMIT\n"
	got := summarizeNetworkFirewall(raw, "iptables")
	if len(got.MarkValues) != 2 || networkFirewallHasMark(got, "0x1/0xff") || !networkFirewallHasMark(got, "0x42") || len(got.MarkMatches) != 1 || got.MarkMatches[0] != "0x1/0xff" {
		t.Fatalf("unexpected extracted firewall marks: %#v", got.MarkValues)
	}
	if networkFirewallHasMark(got, "0x2/0xff") {
		t.Fatalf("unrelated firewall mark incorrectly matched: %#v", got.MarkValues)
	}

	nftJSON := `{"nftables":[{"rule":{"expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}},{"match":{"op":"==","left":{"ct":{"key":"mark"}},"right":66}}]}}]}`
	nft := summarizeNetworkFirewall(nftJSON, "nftables")
	if !networkFirewallHasMark(nft, "1") || len(nft.MarkMatches) != 1 || nft.MarkMatches[0] != "66" {
		t.Fatalf("nftables JSON marks were not extracted: %#v", nft.MarkValues)
	}

	unrelatedJSON := `{"nftables":[{"rule":{"expr":[{"mangle":{"key":{"meta":{"key":"priority"}},"value":77}}]}},{"other":{"key":"mark","value":99}}]}`
	unrelated := summarizeNetworkFirewall(unrelatedJSON, "nftables")
	if len(unrelated.MarkValues) != 0 {
		t.Fatalf("unrelated JSON fields were incorrectly treated as marks: %#v", unrelated.MarkValues)
	}
}

func TestSummarizeNetworkFirewallSeparatesMarkAssignmentsAndMatches(t *testing.T) {
	iptables := "*mangle\n-A PREROUTING -m mark --mark 0x2/0xff -j ACCEPT\n-A OUTPUT -j MARK --set-xmark 0x1/0xff\nCOMMIT\n"
	got := summarizeNetworkFirewall(iptables, "iptables")
	if len(got.MarkAssignments) != 1 || got.MarkAssignments[0] != "0x1/0xff" {
		t.Fatalf("unexpected iptables assignments: %#v", got.MarkAssignments)
	}
	if len(got.MarkMatches) != 1 || got.MarkMatches[0] != "0x2/0xff" {
		t.Fatalf("unexpected iptables match conditions: %#v", got.MarkMatches)
	}

	nftJSON := `{"nftables":[{"rule":{"expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}},{"match":{"op":"==","left":{"ct":{"key":"mark"}},"right":66}}]}}]}`
	nft := summarizeNetworkFirewall(nftJSON, "nftables")
	if len(nft.MarkAssignments) != 1 || nft.MarkAssignments[0] != "1" {
		t.Fatalf("unexpected nftables assignments: %#v", nft.MarkAssignments)
	}
	if len(nft.MarkMatches) != 1 || nft.MarkMatches[0] != "66" {
		t.Fatalf("unexpected nftables match conditions: %#v", nft.MarkMatches)
	}
}


func TestExtractNetworkFirewallMarkProvenancePreservesChainOrder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -j MARK --set-mark 0x1\n-A PREROUTING -m mark --mark 0x1 -j ACCEPT\n-A OUTPUT -j MARK --set-mark 0x2\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 3 {
		t.Fatalf("got %d provenance records, want 3: %#v", len(got), got)
	}
	if got[0].Kind != "assignment" || got[0].Chain != "PREROUTING" || got[0].RuleIndex != 1 || got[0].Assessment != "prerouting-candidate" {
		t.Fatalf("unexpected first rule provenance: %#v", got[0])
	}
	if got[1].Kind != "match" || got[1].RuleIndex != 2 || got[1].Assessment != "prerouting-candidate" {
		t.Fatalf("unexpected second rule provenance: %#v", got[1])
	}
	if got[2].Chain != "OUTPUT" || got[2].Assessment != "local-output-candidate" {
		t.Fatalf("unexpected OUTPUT provenance: %#v", got[2])
	}
}

func TestExtractNetworkNFTMarkProvenanceIncludesHookMetadata(t *testing.T) {
	raw := `{"nftables":[{"chain":{"family":"inet","table":"mangle","name":"preroute","type":"filter","hook":"prerouting","prio":-150}},{"rule":{"family":"inet","table":"mangle","chain":"preroute","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}]}},{"rule":{"family":"inet","table":"mangle","chain":"preroute","expr":[{"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}}]}}]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 2 {
		t.Fatalf("got %d provenance records, want 2: %#v", len(got), got)
	}
	if got[0].Kind != "assignment" || got[0].RuleIndex != 1 || got[0].Hook != "prerouting" || got[0].HookPriority != "-150" || got[0].Assessment != "prerouting-candidate" {
		t.Fatalf("unexpected nft assignment provenance: %#v", got[0])
	}
	if got[1].Kind != "match" || got[1].RuleIndex != 2 {
		t.Fatalf("unexpected nft match provenance: %#v", got[1])
	}
}
