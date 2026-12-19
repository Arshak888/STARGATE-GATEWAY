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
}
