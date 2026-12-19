package service

import "testing"

func TestAnalyzeNetworkConflictsDetectsPriorityAndMarkTableConflict(t *testing.T) {
	rules := []NetworkPathRule{
		{Priority:"100", Table:"100", FirewallMark:"0x01/0xff"},
		{Priority:"100", Table:"200", FirewallMark:"0x1/0xff"},
	}
	got := analyzeNetworkConflicts(rules, nil, nil)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want priority and mark conflicts: %#v", len(got), got)
	}
	if got[0].Subject != "Conflicting policy priority 100" {
		t.Fatalf("unexpected priority finding: %#v", got[0])
	}
	if got[1].Subject != "Mark routes to multiple tables 0x1/0xff" {
		t.Fatalf("unexpected mark finding: %#v", got[1])
	}
}

func TestAnalyzeNetworkConflictsHaveDeterministicOrder(t *testing.T) {
	rules := []NetworkPathRule{
		{Priority: "200", Table: "200", FirewallMark: "0x2"},
		{Priority: "100", Table: "100", FirewallMark: "0x1"},
		{Priority: "200", Table: "300", FirewallMark: "0x2"},
		{Priority: "100", Table: "400", FirewallMark: "0x1"},
	}
	want := []string{
		"Conflicting policy priority 100",
		"Conflicting policy priority 200",
		"Mark routes to multiple tables 0x1/0xffffffff",
		"Mark routes to multiple tables 0x2/0xffffffff",
	}
	for i := 0; i < 20; i++ {
		got := analyzeNetworkConflicts(rules, nil, nil)
		if len(got) != len(want) {
			t.Fatalf("iteration %d: got %d findings, want %d: %#v", i, len(got), len(want), got)
		}
		for j := range want {
			if got[j].Subject != want[j] {
				t.Fatalf("iteration %d finding %d = %q, want %q", i, j, got[j].Subject, want[j])
			}
		}
	}
}

func TestAnalyzeNetworkConflictsFlagsPotentialTunnelBypass(t *testing.T) {
	routes := []NetworkPathRoute{{Destination:"default", Table:"main", Device:"eth0"}}
	topology := []NetworkTunnelNode{{Tag:"vpn", Interface:"wg0", Enabled:true}}
	got := analyzeNetworkConflicts(nil, routes, topology)
	if len(got) != 1 || got[0].Subject != "Potential tunnel bypass / route leak" || got[0].Severity != "warning" {
		t.Fatalf("unexpected route-leak analysis: %#v", got)
	}
}

func TestAnalyzeNetworkConflictsDoesNotFlagExpectedTunnelRouting(t *testing.T) {
	rules := []NetworkPathRule{{Priority:"100", Table:"100", FirewallMark:"0x1"}}
	routes := []NetworkPathRoute{{Destination:"default", Table:"100", Device:"wg0"}, {Destination:"default", Table:"main", Device:"eth0"}}
	topology := []NetworkTunnelNode{{Tag:"vpn", Interface:"wg0", Enabled:true}}
	got := analyzeNetworkConflicts(rules, routes, topology)
	if len(got) != 0 {
		t.Fatalf("unexpected findings for marked tunnel routing: %#v", got)
	}
}

func TestNormalizePolicyMark(t *testing.T) {
	if got := normalizePolicyMark("0x101/0xff"); got != "0x1/0xff" {
		t.Fatalf("normalized mark = %q", got)
	}
	if got := normalizePolicyMark("0x1"); got != "0x1/0xffffffff" {
		t.Fatalf("default fwmark mask = %q, want 32-bit mask", got)
	}
}
