package service

import "testing"

func TestAssessNetworkTunnelHealthInterfaceStates(t *testing.T) {
	topology := []NetworkTunnelNode{
		{Tag: "ready", Kind: "vpn-wireguard", Interface: "wg-ready", Enabled: true},
		{Tag: "missing", Kind: "vpn-wireguard", Interface: "wg-missing", Enabled: true},
		{Tag: "admin-down", Kind: "vpn-openvpn", Interface: "tun-admin-down", Enabled: true},
		{Tag: "link-down", Kind: "vpn-wireguard", Interface: "wg-link-down", Enabled: true},
		{Tag: "disabled", Kind: "vpn-wireguard", Interface: "wg-disabled", Enabled: false},
		{Tag: "unknown", Kind: "vpn-wireguard", Interface: "wg-unknown", Enabled: true},
	}
	interfaces := map[string]networkInterfaceObservation{
		"wg-ready":       {Exists: true, AdminUp: true, Carrier: "up", OperState: "up"},
		"tun-admin-down": {Exists: true, AdminUp: false, OperState: "down"},
		"wg-link-down":   {Exists: true, AdminUp: true, Carrier: "down", OperState: "down"},
		"wg-disabled":    {Exists: true, AdminUp: true, Carrier: "up", OperState: "up"},
		"wg-unknown":     {Exists: true, AdminUp: true, OperState: "unknown"},
	}
	got := assessNetworkTunnelHealth(topology, interfaces)
	want := map[string]string{
		"ready": "ready", "missing": "interface-missing", "admin-down": "interface-admin-down",
		"link-down": "link-down", "disabled": "disabled", "unknown": "carrier-unknown",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d health rows, want %d: %#v", len(got), len(want), got)
	}
	for _, row := range got {
		if row.Status != want[row.Tag] {
			t.Errorf("%s status = %q, want %q", row.Tag, row.Status, want[row.Tag])
		}
	}
}

func TestAssessNetworkTunnelHealthPropagatesCarrierState(t *testing.T) {
	topology := []NetworkTunnelNode{
		{Tag: "vpn-base", Kind: "vpn-wireguard", Interface: "wg-base", Enabled: true},
		{Tag: "ssh-hop", Kind: "ssh", Via: "vpn-base", Enabled: true, Chain: []string{"ssh-hop", "vpn-base"}},
		{Tag: "vpn-child", Kind: "vpn-openvpn", Interface: "tun-child", Via: "ssh-hop", Enabled: true, Chain: []string{"vpn-child", "ssh-hop", "vpn-base"}},
	}
	interfaces := map[string]networkInterfaceObservation{
		"wg-base":   {Exists: true, AdminUp: true, Carrier: "down", OperState: "down"},
		"tun-child": {Exists: true, AdminUp: true, Carrier: "up", OperState: "up"},
	}
	got := assessNetworkTunnelHealth(topology, interfaces)
	statuses := map[string]string{}
	for _, row := range got {
		statuses[row.Tag] = row.Status
	}
	if statuses["vpn-base"] != "link-down" {
		t.Fatalf("base status = %q, want link-down", statuses["vpn-base"])
	}
	if statuses["ssh-hop"] != "carrier-blocked" {
		t.Fatalf("SSH carrier status = %q, want carrier-blocked", statuses["ssh-hop"])
	}
	if statuses["vpn-child"] != "carrier-blocked" {
		t.Fatalf("child status = %q, want carrier-blocked", statuses["vpn-child"])
	}
}

func TestAssessNetworkTunnelHealthReportsDependencyProblems(t *testing.T) {
	topology := []NetworkTunnelNode{
		{Tag: "missing-parent", Kind: "vpn-wireguard", Via: "not-found", Enabled: true, MissingCarrier: true},
		{Tag: "cycle", Kind: "vpn-wireguard", Via: "cycle", Enabled: true, Cycle: []string{"cycle", "cycle"}},
		{Tag: "direct-ssh", Kind: "ssh", Enabled: true},
	}
	got := assessNetworkTunnelHealth(topology, nil)
	want := map[string]string{
		"missing-parent": "dependency-missing",
		"cycle":          "dependency-cycle",
		"direct-ssh":     "dependency-only",
	}
	for _, row := range got {
		if row.Status != want[row.Tag] {
			t.Errorf("%s status = %q, want %q", row.Tag, row.Status, want[row.Tag])
		}
	}
}

func TestAssessNetworkTunnelHealthDistinguishesUnavailableInventory(t *testing.T) {
	topology := []NetworkTunnelNode{{Tag: "vpn", Kind: "vpn-wireguard", Interface: "wg0", Enabled: true}}
	got := assessNetworkTunnelHealth(topology, nil)
	if len(got) != 1 || got[0].Status != "interface-state-unavailable" {
		t.Fatalf("inventory error was misreported as missing interface: %#v", got)
	}
}
