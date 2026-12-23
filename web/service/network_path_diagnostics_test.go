package service

import (
	"strings"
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


func TestIPTablesMarkReachabilityFollowsCustomChainJumps(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:MARK_IN - [0:0]\n:UNUSED - [0:0]\n-A PREROUTING -p tcp -j MARK_IN\n-A MARK_IN -j MARK --set-mark 0x7\n-A UNUSED -j MARK --set-mark 0x8\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 2 { t.Fatalf("got %d records, want 2: %#v", len(got), got) }
	if got[0].Value != "0x7" || got[0].Reachability != "reachable-from-hook" || len(got[0].ReachableHooks) != 1 || got[0].ReachableHooks[0] != "prerouting" || got[0].Assessment != "prerouting-candidate" {
		t.Fatalf("custom-chain assignment was not traced from PREROUTING: %#v", got[0])
	}
	if got[1].Value != "0x8" || got[1].Reachability != "not-proven-reachable" || len(got[1].ReachableHooks) != 0 {
		t.Fatalf("unreferenced chain should not be marked reachable: %#v", got[1])
	}
}

func TestIPTablesMarkReachabilityTracksOutputSeparately(t *testing.T) {
	raw := "*mangle\n:OUTPUT ACCEPT [0:0]\n:LOCAL_MARK - [0:0]\n-A OUTPUT -j LOCAL_MARK\n-A LOCAL_MARK -j MARK --set-mark 0x9\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "reachable-from-hook" || !containsNetworkString(got[0].ReachableHooks, "output") || got[0].Assessment != "local-output-candidate" {
		t.Fatalf("OUTPUT reachability was not kept distinct: %#v", got)
	}
}

func TestNFTMarkReachabilityFollowsJumpFromBaseHook(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"marks"}},
		{"chain":{"family":"inet","table":"mangle","name":"orphan"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"marks","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":7}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"orphan","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":8}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 2 { t.Fatalf("got %d records, want 2: %#v", len(got), got) }
	if got[0].Value != "7" || got[0].Reachability != "reachable-from-hook" || got[0].Assessment != "prerouting-candidate" {
		t.Fatalf("nft custom-chain assignment was not reachable from prerouting: %#v", got[0])
	}
	if got[1].Value != "8" || got[1].Reachability != "not-proven-reachable" {
		t.Fatalf("nft orphan chain should remain unproven: %#v", got[1])
	}
}


func TestIPTablesUnconditionalVerdictsBlockLaterMarkRules(t *testing.T) {
	for _, verdict := range []string{"ACCEPT", "DROP", "RETURN"} {
		raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -j " + verdict + "\n-A PREROUTING -j MARK --set-mark 0x11\nCOMMIT\n"
		got := extractNetworkFirewallMarkProvenance(raw, "iptables")
		if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || got[0].RuleReachability != "blocked-by-unconditional-verdict" || got[0].BlockedBy != verdict {
			t.Fatalf("%s did not block later mark rule: %#v", verdict, got)
		}
	}
}

func TestIPTablesConditionalVerdictDoesNotBlockLaterMark(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -j ACCEPT\n-A PREROUTING -j MARK --set-mark 0x12\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "reachable-from-hook" || got[0].RuleReachability != "reachable-in-chain" {
		t.Fatalf("conditional verdict was incorrectly treated as unconditional: %#v", got)
	}
}

func TestNFTUnconditionalDropBlocksLaterMark(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":19}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || got[0].BlockedBy != "DROP" {
		t.Fatalf("unconditional nft drop did not block later mark: %#v", got)
	}
}

func TestCorrelateNetworkFirewallMarkOrderIgnoresBlockedAssignment(t *testing.T) {
	firewall := NetworkPathFirewall{MarkEvidence: []NetworkFirewallMarkEvidence{{Kind:"assignment",Value:"0x11",Reachability:"blocked-in-chain",RuleReachability:"blocked-by-unconditional-verdict",BlockedBy:"DROP"}}}
	got := correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100",FirewallMark:"0x11"}},firewall)
	if len(got) != 0 { t.Fatalf("blocked assignment produced a policy-routing correlation: %#v",got) }
}


func TestNetworkFirewallHasMarkIgnoresOnlyBlockedEvidence(t *testing.T) {
	blocked := NetworkPathFirewall{
		MarkAssignments: []string{"0x21"},
		MarkEvidence: []NetworkFirewallMarkEvidence{{Kind:"assignment",Value:"0x21",Reachability:"blocked-in-chain",RuleReachability:"blocked-by-unconditional-verdict",BlockedBy:"DROP"}},
	}
	if networkFirewallHasMark(blocked,"0x21") { t.Fatal("blocked mark assignment was treated as available") }
	reachable := blocked
	reachable.MarkEvidence = append(reachable.MarkEvidence,NetworkFirewallMarkEvidence{Kind:"assignment",Value:"0x21",Reachability:"reachable-from-hook",RuleReachability:"reachable-in-chain"})
	if !networkFirewallHasMark(reachable,"0x21") { t.Fatal("reachable assignment was ignored because another assignment was blocked") }
}


func TestIPTablesGotoTransfersReachabilityAndBlocksCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:MARK_IN - [0:0]\n-A PREROUTING -g MARK_IN\n-A PREROUTING -j MARK --set-mark 0x31\n-A MARK_IN -j MARK --set-mark 0x32\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw,"iptables")
	if len(got)!=2 { t.Fatalf("got %d mark records: %#v",len(got),got) }
	if got[0].Value!="0x31" || got[0].Reachability!="blocked-in-chain" || got[0].BlockedBy!="GOTO" { t.Fatalf("caller remainder after goto should be blocked: %#v",got[0]) }
	if got[1].Value!="0x32" || got[1].Reachability!="reachable-from-hook" || !containsNetworkString(got[1].ReachableHooks,"prerouting") { t.Fatalf("goto target should inherit hook reachability: %#v",got[1]) }
}

func TestNFTGotoTransfersReachabilityAndBlocksCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"marks"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"goto":{"target":"marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":49}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"marks","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":50}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=2 { t.Fatalf("got %d mark records: %#v",len(got),got) }
	if got[0].Value!="49" || got[0].Reachability!="blocked-in-chain" || got[0].BlockedBy!="GOTO" { t.Fatalf("nft caller remainder after goto should be blocked: %#v",got[0]) }
	if got[1].Value!="50" || got[1].Reachability!="reachable-from-hook" || !containsNetworkString(got[1].ReachableHooks,"prerouting") { t.Fatalf("nft goto target should inherit hook reachability: %#v",got[1]) }
}


func TestNFTMarkHookPriorityContextPropagatesToCustomChain(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre_early","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"pre_late","hook":"prerouting","prio":-100}},
		{"chain":{"family":"inet","table":"mangle","name":"shared_marks"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre_early","expr":[{"jump":{"target":"shared_marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"shared_marks","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":65}}]}}
	]}`
	got:=extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=1 { t.Fatalf("got %d records: %#v",len(got),got) }
	e:=got[0]
	if e.Hook!="prerouting" || e.HookBaseChain!="inet/mangle/pre_early" || e.HookPriority!="-150" || e.HookPriorityOrder!="unique-priority" || !containsNetworkString(e.HookLaterChains,"inet/mangle/pre_late") {
		t.Fatalf("custom chain lost originating hook priority: %#v",e)
	}
}

func TestNFTMarkHookPriorityReportsSamePriorityAmbiguity(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre_a","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"pre_b","hook":"prerouting","prio":-150}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre_a","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":66}}]}}
	]}`
	got:=extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=1 || got[0].HookPriorityOrder!="shared-priority-order-undefined" || !containsNetworkString(got[0].HookPriorityPeers,"inet/mangle/pre_b") {
		t.Fatalf("same-priority base chain ambiguity not reported: %#v",got)
	}
}

func TestNFTMarkHookPriorityUnavailableIsExplicit(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":67}}]}}
	]}`
	got:=extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=1 || got[0].HookPriorityOrder!="priority-unavailable" {
		t.Fatalf("missing priority was not represented explicitly: %#v",got)
	}
}


func TestIPTablesJumpToTerminalChainBlocksCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:STOP - [0:0]\n-A PREROUTING -j STOP\n-A PREROUTING -j MARK --set-mark 0x41\n-A STOP -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x41" || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "STOP -> ACCEPT") {
		t.Fatalf("jump to terminal custom chain did not block caller continuation: %#v", got)
	}
}

func TestIPTablesJumpToReturningChainKeepsCallerReachable(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:RETURNING - [0:0]\n-A PREROUTING -j RETURNING\n-A PREROUTING -j MARK --set-mark 0x42\n-A RETURNING -j RETURN\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x42" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("returning custom chain incorrectly blocked caller continuation: %#v", got)
	}
}

func TestNFTJumpToTerminalChainBlocksCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"stop"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"stop"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":67}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"stop","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "67" || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "stop -> ACCEPT") {
		t.Fatalf("nft jump to terminal custom chain did not block caller continuation: %#v", got)
	}
}

func TestNFTJumpToReturningChainKeepsCallerReachable(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"returning"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"returning"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":68}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"returning","expr":[{"return":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "68" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("nft returning custom chain incorrectly blocked caller continuation: %#v", got)
	}
}

func TestIPTablesConditionalReturnKeepsCallerReachable(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:MIXED - [0:0]\n-A PREROUTING -j MIXED\n-A PREROUTING -j MARK --set-mark 0x43\n-A MIXED -p tcp -j RETURN\n-A MIXED -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x43" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional RETURN branch should preserve caller reachability: %#v", got)
	}
}

func TestNFTConditionalReturnKeepsCallerReachable(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"mixed"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"mixed"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":69}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"mixed","expr":[{"match":{"left":{"meta":{"key":"l4proto"}},"op":"==","right":"tcp"}},{"return":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"mixed","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "69" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional nft RETURN branch should preserve caller reachability: %#v", got)
	}
}

func TestNFTOutputRouteChainIsRerouteCandidate(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"out_route","type":"route","hook":"output","prio":-150}},
		{"rule":{"family":"inet","table":"mangle","chain":"out_route","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":77}}]}}
	]}`
	got:=extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=1 || got[0].Assessment!="local-output-reroute-candidate" || got[0].HookBaseChainType!="route" {
		t.Fatalf("nft route OUTPUT chain not classified as reroute candidate: %#v",got)
	}
	corr:=correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100",FirewallMark:"77"}},NetworkPathFirewall{MarkEvidence:got})
	if len(corr)!=1 || corr[0].Severity!="info" || !strings.Contains(corr[0].Detail,"new route lookup") {
		t.Fatalf("route OUTPUT chain correlation missing reroute caveat: %#v",corr)
	}
}

func TestNFTOutputFilterChainIsNotRerouteCandidate(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"out_filter","type":"filter","hook":"output","prio":0}},
		{"rule":{"family":"inet","table":"filter","chain":"out_filter","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":78}}]}}
	]}`
	got:=extractNetworkFirewallMarkProvenance(raw,"nftables")
	if len(got)!=1 || got[0].Assessment!="local-output-candidate" || got[0].HookBaseChainType!="filter" {
		t.Fatalf("nft filter OUTPUT chain incorrectly treated as reroute candidate: %#v",got)
	}
	corr:=correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100",FirewallMark:"78"}},NetworkPathFirewall{MarkEvidence:got})
	if len(corr)!=1 || corr[0].Severity!="warning" {
		t.Fatalf("filter OUTPUT chain should retain a route-recalculation warning: %#v",corr)
	}
}


func TestNFTSharedMarkChainPreservesMultipleHookContexts(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"out","type":"route","hook":"output","prio":-100}},
		{"chain":{"family":"inet","table":"mangle","name":"shared_marks"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"shared_marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"out","expr":[{"jump":{"target":"shared_marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"shared_marks","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":79}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 {
		t.Fatalf("got %d mark records, want 1: %#v", len(got), got)
	}
	e := got[0]
	if len(e.HookContexts) != 2 || e.Hook != "multiple" || e.Assessment != "multi-hook-candidate" {
		t.Fatalf("shared chain did not preserve both hook contexts: %#v", e)
	}
	if e.HookContexts[0].BaseChain == e.HookContexts[1].BaseChain {
		t.Fatalf("expected distinct originating base chains: %#v", e.HookContexts)
	}
	hooks := map[string]bool{}
	for _, ctx := range e.HookContexts {
		hooks[ctx.Hook] = true
	}
	if !hooks["prerouting"] || !hooks["output"] {
		t.Fatalf("expected PREROUTING and OUTPUT contexts: %#v", e.HookContexts)
	}
	corr := correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100", FirewallMark:"79"}}, NetworkPathFirewall{MarkEvidence:got})
	if len(corr) != 1 || corr[0].Severity != "warning" || !strings.Contains(corr[0].Detail, "multiple hook contexts") {
		t.Fatalf("multi-hook correlation did not remain conservative: %#v", corr)
	}
}


func TestNFTSharedMarkChainPreservesSameHookBaseChains(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre_early","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"pre_late","type":"filter","hook":"prerouting","prio":-100}},
		{"chain":{"family":"inet","table":"mangle","name":"shared_marks"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre_early","expr":[{"jump":{"target":"shared_marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre_late","expr":[{"jump":{"target":"shared_marks"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"shared_marks","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":80}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || len(got[0].HookContexts) != 2 || got[0].Assessment != "multi-base-chain-candidate" {
		t.Fatalf("same-hook base-chain contexts were collapsed or mislabeled: %#v", got)
	}
	if got[0].HookContexts[0].BaseChain == got[0].HookContexts[1].BaseChain {
		t.Fatalf("expected two distinct PREROUTING base chains: %#v", got[0].HookContexts)
	}
	corr := correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100", FirewallMark:"80"}}, NetworkPathFirewall{MarkEvidence:got})
	if len(corr) != 1 || corr[0].Severity != "warning" || !strings.Contains(corr[0].Detail, "multiple base chains on the same hook") {
		t.Fatalf("same-hook base-chain correlation did not remain conservative: %#v", corr)
	}
}


func TestNFTEarlierBaseChainDropBlocksLaterHookCandidate(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"early_drop","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"inet","table":"filter","chain":"early_drop","expr":[{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":81}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || !strings.Contains(got[0].HookBlockedBy, "early_drop -> DROP") {
		t.Fatalf("later base chain did not record earlier unconditional DROP barrier: %#v", got)
	}
	corr := correlateNetworkFirewallMarkOrder([]NetworkPathRule{{Priority:"100", FirewallMark:"81"}}, NetworkPathFirewall{MarkEvidence:got})
	if len(corr) != 1 || corr[0].Severity != "warning" || !strings.Contains(corr[0].Detail, "cannot reach this later base chain") {
		t.Fatalf("drop barrier was not explained conservatively: %#v", corr)
	}
}

func TestNFTEarlierBaseChainAcceptDoesNotBlockLaterHook(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"early_accept","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"inet","table":"filter","chain":"early_accept","expr":[{"accept":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":82}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].HookBlockedBy != "" {
		t.Fatalf("ACCEPT incorrectly blocked the next base chain: %#v", got)
	}
}

func TestNFTEarlierBaseChainCounterDropBlocksLaterHook(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"early_counter_drop","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"inet","table":"filter","chain":"early_counter_drop","expr":[{"counter":null},{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":83}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || !strings.Contains(got[0].HookBlockedBy, "early_counter_drop -> DROP") {
		t.Fatalf("counter followed by unconditional DROP was not recognized: %#v", got)
	}
}

func TestIPTablesUnconditionalAcceptBeforeReturnStillBlocksCaller(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:STOP - [0:0]\n-A PREROUTING -j STOP\n-A PREROUTING -j MARK --set-mark 0x44\n-A STOP -j ACCEPT\n-A STOP -p tcp -j RETURN\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "STOP -> ACCEPT") {
		t.Fatalf("a later conditional RETURN must not undo an earlier unconditional ACCEPT: %#v", got)
	}
}

func TestNFTUnconditionalAcceptBeforeReturnStillBlocksCaller(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"stop"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"stop"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":84}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"stop","expr":[{"accept":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"stop","expr":[{"match":{"left":{"meta":{"key":"l4proto"}},"op":"==","right":"tcp"}},{"return":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "stop -> ACCEPT") {
		t.Fatalf("a later conditional RETURN must not undo an earlier unconditional ACCEPT: %#v", got)
	}
}

func TestIPTablesConditionalJumpToTerminalChainDoesNotBlockCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:STOP - [0:0]\n-A PREROUTING -p tcp -j STOP\n-A PREROUTING -j MARK --set-mark 0x45\n-A STOP -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x45" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional jump must not block caller continuation for non-matching packets: %#v", got)
	}
}

func TestNFTConditionalJumpToTerminalChainDoesNotBlockCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"stop"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"match":{"left":{"meta":{"key":"l4proto"}},"op":"==","right":"tcp"}},{"jump":{"target":"stop"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":85}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"stop","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "85" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional nft jump must not block caller continuation for non-matching packets: %#v", got)
	}
}

func TestIPTablesNestedUnconditionalJumpTerminalBlocksCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LEVEL1 - [0:0]\n:LEVEL2 - [0:0]\n-A PREROUTING -j LEVEL1\n-A PREROUTING -j MARK --set-mark 0x46\n-A LEVEL1 -j LEVEL2\n-A LEVEL2 -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "LEVEL1 -> ACCEPT") {
		t.Fatalf("nested unconditional ACCEPT did not propagate to caller: %#v", got)
	}
}

func TestNFTNestedUnconditionalJumpTerminalBlocksCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"level1"}},
		{"chain":{"family":"inet","table":"mangle","name":"level2"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"level1"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":86}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level1","expr":[{"jump":{"target":"level2"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level2","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "level1 -> ACCEPT") {
		t.Fatalf("nested nft ACCEPT did not propagate to caller: %#v", got)
	}
}


func TestIPTablesNestedGotoAcceptPropagatesThroughJump(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LEVEL1 - [0:0]\n:LEVEL2 - [0:0]\n-A PREROUTING -j LEVEL1\n-A PREROUTING -j MARK --set-mark 0x47\n-A LEVEL1 -g LEVEL2\n-A LEVEL2 -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "LEVEL1 -> ACCEPT") {
		t.Fatalf("nested GOTO ACCEPT did not propagate through caller JUMP: %#v", got)
	}
}

func TestIPTablesNestedGotoConditionalReturnKeepsCallerReachable(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LEVEL1 - [0:0]\n:LEVEL2 - [0:0]\n-A PREROUTING -j LEVEL1\n-A PREROUTING -j MARK --set-mark 0x48\n-A LEVEL1 -g LEVEL2\n-A LEVEL2 -p tcp -j RETURN\n-A LEVEL2 -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x48" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional RETURN in nested GOTO target must preserve caller continuation: %#v", got)
	}
}

func TestNFTNestedGotoConditionalReturnKeepsCallerReachable(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"level1"}},
		{"chain":{"family":"inet","table":"mangle","name":"level2"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"level1"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":88}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level1","expr":[{"goto":{"target":"level2"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level2","expr":[{"match":{"left":{"meta":{"key":"l4proto"}},"op":"==","right":"tcp"}},{"return":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level2","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "88" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("conditional RETURN in nested nft GOTO target must preserve caller continuation: %#v", got)
	}
}

func TestNFTNestedGotoAcceptPropagatesThroughJump(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"level1"}},
		{"chain":{"family":"inet","table":"mangle","name":"level2"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"level1"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":87}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level1","expr":[{"goto":{"target":"level2"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level2","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "blocked-in-chain" || !strings.Contains(got[0].BlockedBy, "level1 -> ACCEPT") {
		t.Fatalf("nested nft GOTO ACCEPT did not propagate through caller JUMP: %#v", got)
	}
}

func TestNetworkFirewallCycleNodesFindsEveryCycleMember(t *testing.T) {
	edges := map[string][]string{"root": {"a"}, "a": {"b"}, "b": {"a", "tail"}, "tail": {}, "self": {"self"}}
	got := networkFirewallCycleNodes(edges)
	for _, chain := range []string{"a", "b", "self"} { if !got[chain] { t.Errorf("expected %q to be cyclic: %#v", chain, got) } }
	for _, chain := range []string{"root", "tail"} { if got[chain] { t.Errorf("unexpected cycle for %q: %#v", chain, got) } }
}

func TestPropagateUnconditionalJumpTerminalsDoesNotCrossCycle(t *testing.T) {
	edges := map[string][]string{"a": {"b"}, "b": {"a"}}
	got := propagateUnconditionalJumpTerminals(map[string]string{"b": "ACCEPT"}, nil, edges)
	if got["a"] != "" { t.Fatalf("terminal verdict propagated across recursive cycle: %#v", got) }
}

func TestIPTablesJumpCycleDoesNotBlockCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LOOP_A - [0:0]\n:LOOP_B - [0:0]\n-A PREROUTING -j LOOP_A\n-A PREROUTING -j MARK --set-mark 0x49\n-A LOOP_A -j LOOP_B\n-A LOOP_B -j LOOP_A\n-A LOOP_B -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x49" || got[0].Reachability != "reachable-from-hook" { t.Fatalf("recursive JUMP cycle must not prove caller remainder unreachable: %#v", got) }
}

func TestNFTJumpCycleDoesNotBlockCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"loop_a"}},
		{"chain":{"family":"inet","table":"mangle","name":"loop_b"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"loop_a"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":89}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_a","expr":[{"jump":{"target":"loop_b"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_b","expr":[{"jump":{"target":"loop_a"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_b","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "89" || got[0].Reachability != "reachable-from-hook" { t.Fatalf("recursive nft JUMP cycle must not prove caller remainder unreachable: %#v", got) }
}

func TestIPTablesGotoCycleDoesNotBlockCallerRemainder(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LOOP_A - [0:0]\n:LOOP_B - [0:0]\n-A PREROUTING -j LOOP_A\n-A PREROUTING -j MARK --set-mark 0x4a\n-A LOOP_A -g LOOP_B\n-A LOOP_B -g LOOP_A\n-A LOOP_B -j ACCEPT\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Value != "0x4a" || got[0].Reachability != "reachable-from-hook" { t.Fatalf("recursive GOTO cycle must not prove caller remainder unreachable: %#v", got) }
}

func TestNFTGotoCycleDoesNotBlockCallerRemainder(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"loop_a"}},
		{"chain":{"family":"inet","table":"mangle","name":"loop_b"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"loop_a"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":90}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_a","expr":[{"goto":{"target":"loop_b"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_b","expr":[{"goto":{"target":"loop_a"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"loop_b","expr":[{"accept":null}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Value != "90" || got[0].Reachability != "reachable-from-hook" { t.Fatalf("recursive nft GOTO cycle must not prove caller remainder unreachable: %#v", got) }
}

func TestIPTablesOrphanChainMarkIsNotProvenReachable(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:ORPHAN - [0:0]\n-A ORPHAN -j MARK --set-mark 0x51\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "not-proven-reachable" { t.Fatalf("orphan user chain must not be reported as hook-reachable: %#v", got) }
}

func TestIPTablesMultiHopChainIsReachableFromHook(t *testing.T) {
	raw := "*mangle\n:PREROUTING ACCEPT [0:0]\n:LEVEL1 - [0:0]\n:LEVEL2 - [0:0]\n-A PREROUTING -j LEVEL1\n-A LEVEL1 -j LEVEL2\n-A LEVEL2 -j MARK --set-mark 0x52\nCOMMIT\n"
	got := extractNetworkFirewallMarkProvenance(raw, "iptables")
	if len(got) != 1 || got[0].Reachability != "reachable-from-hook" || !containsNetworkString(got[0].ReachableHooks, "prerouting") { t.Fatalf("multi-hop chain was not propagated from hook: %#v", got) }
}

func TestNFTOrphanChainMarkIsNotProvenReachable(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"orphan"}},
		{"rule":{"family":"inet","table":"mangle","chain":"orphan","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":91}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "not-proven-reachable" { t.Fatalf("orphan nft chain must not be reported as hook-reachable: %#v", got) }
}

func TestNFTMultiHopChainIsReachableFromHook(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"mangle","name":"pre","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"level1"}},
		{"chain":{"family":"inet","table":"mangle","name":"level2"}},
		{"rule":{"family":"inet","table":"mangle","chain":"pre","expr":[{"jump":{"target":"level1"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level1","expr":[{"jump":{"target":"level2"}}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"level2","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":92}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].Reachability != "reachable-from-hook" || !containsNetworkString(got[0].ReachableHooks, "prerouting") { t.Fatalf("multi-hop nft chain was not propagated from hook: %#v", got) }
}


func TestPropagateFirewallHookReachabilityUsesAllOriginsAcrossCycles(t *testing.T) {
	hooks := map[string][]string{
		"pre": {"prerouting"},
		"out": {"output"},
	}
	edges := []networkFirewallMarkEdge{
		{from:"pre",to:"shared"},
		{from:"out",to:"shared"},
		{from:"shared",to:"tail"},
		{from:"tail",to:"shared"},
	}
	propagateFirewallHookReachability(hooks, edges)
	if !containsNetworkString(hooks["tail"], "prerouting") || !containsNetworkString(hooks["tail"], "output") {
		t.Fatalf("shared cyclic chain lost one originating hook: %#v", hooks)
	}
	if len(hooks["shared"]) != 2 || len(hooks["tail"]) != 2 {
		t.Fatalf("cycle propagation duplicated or dropped hook contexts: %#v", hooks)
	}
}

func TestBuildNetworkNFTHookContextsPropagatesSharedOriginsThroughCycle(t *testing.T) {
	chains := map[string]networkFirewallChainInfo{
		"inet/mangle/pre": {hook:"prerouting", priority:"-150", chainType:"filter"},
		"inet/mangle/out": {hook:"output", priority:"-150", chainType:"route"},
		"inet/mangle/shared": {},
		"inet/mangle/tail": {},
	}
	edges := []networkFirewallMarkEdge{
		{from:"inet/mangle/pre",to:"inet/mangle/shared"},
		{from:"inet/mangle/out",to:"inet/mangle/shared"},
		{from:"inet/mangle/shared",to:"inet/mangle/tail"},
		{from:"inet/mangle/tail",to:"inet/mangle/shared"},
	}
	got := buildNetworkNFTHookContexts(chains, edges)
	if len(got["inet/mangle/tail"]) != 2 {
		t.Fatalf("expected both base-chain contexts at tail, got %#v", got["inet/mangle/tail"])
	}
	if got["inet/mangle/tail"][0].baseChain == got["inet/mangle/tail"][1].baseChain {
		t.Fatalf("distinct origins collapsed into one context: %#v", got["inet/mangle/tail"])
	}
}


func TestNFTEarlierBaseChainDropDoesNotCrossProtocolFamilies(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"ip","table":"filter","name":"ipv4_early_drop","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"inet_later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"ip","table":"filter","chain":"ipv4_early_drop","expr":[{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"inet_later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":86}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || got[0].HookBlockedBy != "" || got[0].Reachability != "reachable-from-hook" {
		t.Fatalf("IPv4 base-chain DROP incorrectly blocked inet hook context: %#v", got)
	}
}

func TestNFTBaseChainPriorityOrderingSpansTablesWithinSameFamily(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"early_drop","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"mangle","name":"later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"inet","table":"filter","chain":"early_drop","expr":[{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":87}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || !strings.Contains(got[0].HookBlockedBy, "early_drop -> DROP") {
		t.Fatalf("same-family cross-table priority barrier was not detected: %#v", got)
	}
}


func TestNFTSamePriorityPeersAreScopedToProtocolFamily(t *testing.T) {
	chains := map[string]networkFirewallChainInfo{
		"ip/filter/pre_ip": {family:"ip", hook:"prerouting", priority:"-150"},
		"inet/mangle/pre_inet": {family:"inet", hook:"prerouting", priority:"-150"},
		"inet/filter/pre_inet_peer": {family:"inet", hook:"prerouting", priority:"-150"},
	}
	got := buildNetworkNFTHookContexts(chains, nil)
	if len(got["inet/mangle/pre_inet"]) != 1 || len(got["inet/mangle/pre_inet"][0].peers) != 1 || got["inet/mangle/pre_inet"][0].peers[0] != "inet/filter/pre_inet_peer" {
		t.Fatalf("same-priority peers crossed protocol-family boundary: %#v", got["inet/mangle/pre_inet"])
	}
	if len(got["ip/filter/pre_ip"]) != 1 || len(got["ip/filter/pre_ip"][0].peers) != 0 {
		t.Fatalf("IPv4 chain incorrectly inherited inet peer: %#v", got["ip/filter/pre_ip"])
	}
}


func TestNFTEarlierBaseChainJumpToDropBlocksLaterHook(t *testing.T) {
	raw := `{"nftables":[
		{"chain":{"family":"inet","table":"filter","name":"early","type":"filter","hook":"prerouting","prio":-150}},
		{"chain":{"family":"inet","table":"filter","name":"stop"}},
		{"chain":{"family":"inet","table":"mangle","name":"later_mark","type":"mangle","hook":"prerouting","prio":-100}},
		{"rule":{"family":"inet","table":"filter","chain":"early","expr":[{"jump":{"target":"stop"}}]}},
		{"rule":{"family":"inet","table":"filter","chain":"stop","expr":[{"drop":null}]}},
		{"rule":{"family":"inet","table":"mangle","chain":"later_mark","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":88}}]}}
	]}`
	got := extractNetworkFirewallMarkProvenance(raw, "nftables")
	if len(got) != 1 || !strings.Contains(got[0].HookBlockedBy, "early -> DROP") {
		t.Fatalf("unconditional jump to terminal DROP did not block later base chain: %#v", got)
	}
}
