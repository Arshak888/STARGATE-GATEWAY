package service

import "testing"

func TestCorrelateNetworkPathFindsMissingPolicyTableAndMark(t *testing.T) {
	rules := []NetworkPathRule{
		{Priority:"100", Table:"200", FirewallMark:"0x42"},
	}
	got := correlateNetworkPath(rules, []NetworkPathRoute{{Destination:"default", Table:"main", Device:"eth0"}}, NetworkPathFirewall{Backend:"nftables", MarkRules:1, MarkValues:[]string{"0x99"}}, nil)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want missing table and mark: %#v", len(got), got)
	}
	if got[0].Subject != "Policy table 200" || got[1].Subject != "Firewall mark 0x42" {
		t.Fatalf("unexpected correlation findings: %#v", got)
	}
}

func TestCorrelateNetworkPathFindsUnobservedTunnelInterface(t *testing.T) {
	topology := []NetworkTunnelNode{{Tag:"vpn-main", Kind:"vpn-wireguard", Interface:"wg-main", Enabled:true}}
	got := correlateNetworkPath(nil, []NetworkPathRoute{{Destination:"default", Table:"main", Device:"eth0"}}, NetworkPathFirewall{}, topology)
	found := false
	for _, item := range got {
		if item.Subject == "Tunnel interface wg-main" && item.Severity == "info" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected informational interface mismatch: %#v", got)
	}
}

func TestCorrelateNetworkPathDoesNotFlagPresentTableOrInterface(t *testing.T) {
	rules := []NetworkPathRule{{Priority:"100", Table:"100", FirewallMark:"0x1"}}
	routes := []NetworkPathRoute{{Destination:"default", Table:"100", Device:"wg0"}}
	topology := []NetworkTunnelNode{{Tag:"vpn", Kind:"vpn-wireguard", Interface:"wg0", Enabled:true}}
	got := correlateNetworkPath(rules, routes, NetworkPathFirewall{MarkRules:1, MarkValues:[]string{"0x1/0xffffffff"}}, topology)
	if len(got) != 0 {
		t.Fatalf("unexpected findings for aligned route evidence: %#v", got)
	}
}
