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

func networkFirewallHasMark(firewall NetworkPathFirewall, policyMark string) bool {
	target := normalizePolicyMark(policyMark)
	for _, observed := range firewall.MarkAssignments {
		if normalizePolicyMark(observed) != target { continue }
		evidenceFound, usableEvidence := false, false
		for _, evidence := range firewall.MarkEvidence {
			if evidence.Kind != "assignment" || normalizePolicyMark(evidence.Value) != target { continue }
			evidenceFound = true
			if evidence.Reachability != "blocked-in-chain" && evidence.RuleReachability != "blocked-by-unconditional-verdict" { usableEvidence = true }
		}
		if !evidenceFound || usableEvidence { return true }
	}
	return false
}

func networkFirewallMarkMismatchDetail(priority, policyMark string, firewall NetworkPathFirewall) string {
	for _, observed := range firewall.MarkMatches {
		if normalizePolicyMark(observed) == normalizePolicyMark(policyMark) {
			return fmt.Sprintf("Policy rule priority %s uses this fwmark and the firewall contains a matching mark condition, but no matching mark assignment was observed. Packet marks may be assigned by another backend, namespace, or mechanism not visible to this inspection.", priority)
		}
	}
	return fmt.Sprintf("Policy rule priority %s uses this fwmark, but the inspected firewall did not expose a matching mark assignment. A mark may be assigned by another backend, namespace, or mechanism not visible to this inspection.", priority)
}


func correlateNetworkFirewallMarkOrder(rules []NetworkPathRule, firewall NetworkPathFirewall) []NetworkPathCorrelation {
	var out []NetworkPathCorrelation
	for _, rule := range rules {
		if strings.TrimSpace(rule.FirewallMark) == "" {
			continue
		}
		target := normalizePolicyMark(rule.FirewallMark)
		for _, evidence := range firewall.MarkEvidence {
			if evidence.Kind != "assignment" || evidence.Reachability == "blocked-in-chain" || evidence.RuleReachability == "blocked-by-unconditional-verdict" || normalizePolicyMark(evidence.Value) != target {
				continue
			}
			subject := "Firewall mark " + rule.FirewallMark
			detail := fmt.Sprintf("A matching mark assignment was observed in %s table %s, chain %s, rule %d. This is configuration evidence; chain reachability and unconditional verdicts are considered, but rule conditions and actual packet traversal are not proven.", evidence.Backend, evidence.Table, evidence.Chain, evidence.RuleIndex)
			severity := "info"
			barrierWarning := evidence.HookBlockedBy != ""
			if barrierWarning {
				detail += " A lower-priority nftables base chain on the same hook begins with an unconditional DROP/REJECT (" + evidence.HookBlockedBy + "); packets terminated there cannot reach this later base chain. This is a structural ordering result, not proof that every packet takes that path."
				severity = "warning"
			}
			switch evidence.Assessment {
			case "prerouting-candidate":
				detail += " Its PREROUTING hook makes it a candidate for execution before the route lookup for forwarded traffic, subject to chain reachability and rule conditions."
			case "local-output-reroute-candidate":
				detail += " It is reachable through an nftables route-type OUTPUT base chain; this is a candidate for a new route lookup if the packet is subsequently accepted and a relevant routing field changed. Actual rerouting is not proven."
			case "local-output-candidate":
				detail += " It is in OUTPUT, but the inspected base-chain type does not establish nftables route-chain rerouting."
				severity = "warning"
			case "multi-hook-candidate":
				detail += " The assignment is reachable through multiple hook contexts (including PREROUTING and OUTPUT); a single route-order classification would be misleading. Inspect each originating base-chain context before inferring routing effects."
				severity = "warning"
			case "multi-base-chain-candidate":
				detail += " The assignment is reachable through multiple base chains on the same hook. Their individual priorities and conditions must be inspected separately; one base-chain context must not be assumed to represent all paths."
				severity = "warning"
			default:
				detail += " Hook ordering relative to route lookup could not be established from the available metadata."
				severity = "warning"
			}
			if barrierWarning { severity = "warning" }
			out = append(out, NetworkPathCorrelation{Severity:severity, Subject:subject, Detail:detail})
		}
	}
	return out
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
		if rule.FirewallMark != "" && !networkFirewallHasMark(firewall, rule.FirewallMark) {
			out = append(out, NetworkPathCorrelation{Severity:"warning", Subject:"Firewall mark " + rule.FirewallMark, Detail:networkFirewallMarkMismatchDetail(rule.Priority, rule.FirewallMark, firewall)})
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
