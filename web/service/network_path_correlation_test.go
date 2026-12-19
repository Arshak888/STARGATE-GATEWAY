package service

import (
	"strings"
	"testing"
)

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
	got := correlateNetworkPath(rules, routes, NetworkPathFirewall{MarkRules:1, MarkAssignments:[]string{"0x1/0xffffffff"}}, topology)
	if len(got) != 0 {
		t.Fatalf("unexpected findings for aligned route evidence: %#v", got)
	}
}

func TestCorrelateNetworkPathDoesNotTreatMarkMatchAsAssignment(t *testing.T) {
	rules := []NetworkPathRule{{Priority:"100", Table:"100", FirewallMark:"0x1"}}
	firewall := NetworkPathFirewall{MarkValues:[]string{"0x1"}, MarkMatches:[]string{"0x1"}}
	got := correlateNetworkPath(rules, []NetworkPathRoute{{Destination:"default", Table:"100", Device:"wg0"}}, firewall, nil)
	if len(got) != 1 || got[0].Subject != "Firewall mark 0x1" {
		t.Fatalf("mark match was incorrectly accepted as an assignment: %#v", got)
	}
	if !strings.Contains(got[0].Detail, "no matching mark assignment") {
		t.Fatalf("expected precise assignment warning, got %q", got[0].Detail)
	}
}

func TestCorrelateNetworkPathAcceptsMatchingMarkAssignment(t *testing.T) {
	rules := []NetworkPathRule{{Priority:"100", Table:"100", FirewallMark:"0x1/0xff"}}
	firewall := NetworkPathFirewall{MarkAssignments:[]string{"0x101/0xff"}}
	got := correlateNetworkPath(rules, []NetworkPathRoute{{Destination:"default", Table:"100", Device:"wg0"}}, firewall, nil)
	if len(got) != 0 {
		t.Fatalf("matching masked assignment should satisfy correlation: %#v", got)
	}
}


func TestCorrelateNetworkFirewallMarkOrderClassifiesAssignments(t *testing.T) {
	rules := []NetworkPathRule{{Priority:"100", FirewallMark:"0x1/0xff", Table:"100"}}
	firewall := NetworkPathFirewall{MarkEvidence: []NetworkFirewallMarkEvidence{
		{Kind:"assignment", Value:"0x1/0xff", Backend:"iptables", Table:"mangle", Chain:"PREROUTING", RuleIndex:3, Assessment:"prerouting-candidate"},
		{Kind:"assignment", Value:"0x2", Backend:"iptables", Table:"mangle", Chain:"OUTPUT", RuleIndex:4, Assessment:"local-output-candidate"},
	}}
	got := correlateNetworkFirewallMarkOrder(rules, firewall)
	if len(got) != 1 || got[0].Severity != "info" || !strings.Contains(got[0].Detail, "PREROUTING") || !strings.Contains(got[0].Detail, "chain-local") && !strings.Contains(got[0].Detail, "rule 3") {
		t.Fatalf("unexpected PREROUTING correlation: %#v", got)
	}
	firewall.MarkEvidence = []NetworkFirewallMarkEvidence{{Kind:"assignment", Value:"0x1/0xff", Backend:"iptables", Table:"mangle", Chain:"OUTPUT", RuleIndex:4, Assessment:"local-output-candidate"}}
	got = correlateNetworkFirewallMarkOrder(rules, firewall)
	if len(got) != 1 || got[0].Severity != "warning" || !strings.Contains(got[0].Detail, "does not establish") {
		t.Fatalf("unexpected OUTPUT correlation: %#v", got)
	}
}
