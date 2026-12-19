package service

import (
	"fmt"
	"strings"
)

// NetworkPathCorrelation is a read-only comparison between configured tunnel
// interfaces, policy-routing table references and observed route/firewall data.
type NetworkPathCorrelation struct {
	Severity string `json:"severity"`
	Subject string `json:"subject"`
	Detail string `json:"detail"`
}

func correlateNetworkPath(rules []NetworkPathRule, routes []NetworkPathRoute, firewall NetworkPathFirewall, topology []NetworkTunnelNode) []NetworkPathCorrelation {
	out := []NetworkPathCorrelation{}
	routeTables := map[string]bool{}
	routeDevices := map[string]bool{}
	for _, route := range routes {
		if route.Table != "" {
			routeTables[strings.ToLower(route.Table)] = true
		}
		if route.Device != "" {
			routeDevices[route.Device] = true
		}
	}
	for _, rule := range rules {
		table := strings.ToLower(strings.TrimSpace(rule.Table))
		if table != "" && table != "main" && table != "local" && table != "default" && !routeTables[table] {
			out = append(out, NetworkPathCorrelation{Severity:"warning", Subject:"Policy table " + rule.Table, Detail:fmt.Sprintf("Policy rule priority %s references a table for which no route was returned. The table may be empty, hidden by permissions, or represented under another name.", rule.Priority)})
		}
		if rule.FirewallMark != "" && firewall.MarkRules == 0 {
			out = append(out, NetworkPathCorrelation{Severity:"warning", Subject:"Firewall mark " + rule.FirewallMark, Detail:fmt.Sprintf("Policy rule priority %s uses a fwmark, but no matching mark-rule signature was detected in the inspected firewall backend.", rule.Priority)})
		}
	}
	for _, node := range topology {
		if node.Interface == "" || !node.Enabled {
			continue
		}
		if !routeDevices[node.Interface] {
			out = append(out, NetworkPathCorrelation{Severity:"info", Subject:"Tunnel interface " + node.Interface, Detail:"The configured tunnel interface was not present in the inspected route device list. This is not proof of failure: the interface may be down, routes may use another device, or inspection may be incomplete."})
		}
	}
	if len(rules) == 0 {
		out = append(out, NetworkPathCorrelation{Severity:"info", Subject:"Policy routing", Detail:"No non-default policy rules were available for correlation."})
	}
	if len(routes) == 0 {
		out = append(out, NetworkPathCorrelation{Severity:"warning", Subject:"Route inventory", Detail:"No routes were available; policy-table and tunnel-interface correlation is incomplete."})
	}
	return out
}
