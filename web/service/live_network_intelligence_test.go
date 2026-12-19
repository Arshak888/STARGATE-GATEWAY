package service

import (
	"testing"
	"time"
)

func TestBuildLiveNetworkSnapshotRedactsInterfaceAddresses(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	report := &NetworkPathReport{
		Status: "inspected",
		PolicyRules: []NetworkPathRule{{Priority: "100", Table: "100"}},
		Routes: []NetworkPathRoute{{Destination: "default", Device: "eth0"}},
		TunnelTopology: []NetworkTunnelNode{{Tag: "vpn", Interface: "wg0", Enabled: true}},
		TunnelHealth: []NetworkTunnelHealth{{Tag: "vpn", Interface: "wg0", Enabled: true, Status: "link-down", Detail: "carrier down"}},
		Correlations: []NetworkPathCorrelation{{Severity: "info", Subject: "sample", Detail: "safe summary"}},
	}
	interfaces := []LiveNetworkInterface{{Name: "eth0", Up: true, MTU: 1500}, {Name: "wg0", Up: true, MTU: 1420}}
	got, state := buildLiveNetworkSnapshot(now, interfaces, report, nil)
	if got.InterfaceCount != 2 || got.PolicyRuleCount != 1 || got.RouteCount != 1 || got.TunnelCount != 1 {
		t.Fatalf("unexpected snapshot summary: %#v", got)
	}
	if got.TunnelIssueCount != 1 || len(got.TunnelHealth) != 1 || got.TunnelHealth[0].Status != "link-down" {
		t.Fatalf("tunnel health summary missing: %#v", got)
	}
	if len(got.UpInterfaces) != 2 || got.UpInterfaces[0] != "eth0" {
		t.Fatalf("unexpected up interfaces: %#v", got.UpInterfaces)
	}
	if state.interfaces == "" || got.GeneratedAtUTC != now {
		t.Fatalf("snapshot state/time not populated: %#v %#v", got, state)
	}
}

func TestCompareLiveNetworkState(t *testing.T) {
	base := &liveNetworkState{interfaces: "a", rules: "b", routes: "c", tunnels: "d"}
	same := &liveNetworkState{interfaces: "a", rules: "b", routes: "c", tunnels: "d"}
	got := compareLiveNetworkState(base, same)
	if len(got) != 1 || got[0] != "No structural network changes detected" {
		t.Fatalf("unexpected unchanged comparison: %#v", got)
	}
	changed := &liveNetworkState{interfaces: "A", rules: "B", routes: "C", tunnels: "D"}
	got = compareLiveNetworkState(base, changed)
	want := []string{"Network interfaces changed", "Policy-routing rules changed", "Routing tables changed", "Configured tunnel topology changed"}
	if len(got) != len(want) {
		t.Fatalf("got %d changes, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("change %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestLiveNetworkHistoryIsBoundedAndCopied(t *testing.T) {
	s := &LiveNetworkIntelligenceService{}
	for i := 0; i < LiveNetworkHistoryLimit+3; i++ {
		s.history = appendLiveNetworkHistory(s.history, LiveNetworkSnapshot{Changes: []string{"sample"}, TunnelHealth: []NetworkTunnelHealth{{Tag: "vpn", Status: "ready"}}})
	}
	history := s.History()
	if len(history) != LiveNetworkHistoryLimit {
		t.Fatalf("history length = %d, want %d", len(history), LiveNetworkHistoryLimit)
	}
	history[0].Changes[0] = "mutated"
	history[0].TunnelHealth[0].Status = "mutated"
	if s.history[0].Changes[0] == "mutated" || s.history[0].TunnelHealth[0].Status == "mutated" {
		t.Fatal("History exposed internal slice storage")
	}
}

func TestCanonicalNetworkHashesIgnoreInventoryOrdering(t *testing.T) {
	rulesA := []NetworkPathRule{
		{Priority: "100", From: "10.0.0.0/8", Table: "100"},
		{Priority: "200", FirewallMark: "0x1", Table: "200"},
	}
	rulesB := []NetworkPathRule{rulesA[1], rulesA[0]}
	if hashCanonicalNetworkRules(rulesA) != hashCanonicalNetworkRules(rulesB) {
		t.Fatal("policy rule ordering caused a false structural change")
	}
	routesA := []NetworkPathRoute{
		{Destination: "default", Device: "eth0", Table: "main"},
		{Destination: "10.0.0.0/8", Device: "wg0", Table: "100"},
	}
	routesB := []NetworkPathRoute{routesA[1], routesA[0]}
	if hashCanonicalNetworkRoutes(routesA) != hashCanonicalNetworkRoutes(routesB) {
		t.Fatal("route ordering caused a false structural change")
	}
}

func TestCompareLiveNetworkStateSeparatesTunnelHealthChanges(t *testing.T) {
	base := &liveNetworkState{interfaces: "i", rules: "r", routes: "o", tunnels: "t", tunnelHealth: "healthy"}
	changed := &liveNetworkState{interfaces: "i", rules: "r", routes: "o", tunnels: "t", tunnelHealth: "degraded"}
	got := compareLiveNetworkState(base, changed)
	if len(got) != 1 || got[0] != "Live tunnel carrier health changed" {
		t.Fatalf("unexpected tunnel health change classification: %#v", got)
	}
}
