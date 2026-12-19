package service

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// analyzeNetworkConflicts identifies suspicious but non-conclusive relationships
// between policy rules, default routes and configured tunnel interfaces.
func analyzeNetworkConflicts(rules []NetworkPathRule, routes []NetworkPathRoute, topology []NetworkTunnelNode) []NetworkPathCorrelation {
	out := []NetworkPathCorrelation{}
	priorityTables := map[string]map[string]bool{}
	markTargets := map[string]map[string]bool{}
	markRules := 0
	tunnelInterfaces := map[string]bool{}
	for _, node := range topology {
		if node.Enabled && node.Interface != "" {
			tunnelInterfaces[node.Interface] = true
		}
	}
	for _, rule := range rules {
		priority := strings.TrimSpace(rule.Priority)
		table := strings.TrimSpace(rule.Table)
		if priority != "" {
			if priorityTables[priority] == nil {
				priorityTables[priority] = map[string]bool{}
			}
			if table != "" {
				priorityTables[priority][table] = true
			}
		}
		if rule.FirewallMark != "" {
			markRules++
			key := normalizePolicyMark(rule.FirewallMark)
			if markTargets[key] == nil {
				markTargets[key] = map[string]bool{}
			}
			if table != "" {
				markTargets[key][table] = true
			}
		}
	}
	priorities := make([]string, 0, len(priorityTables))
	for priority := range priorityTables {
		priorities = append(priorities, priority)
	}
	sort.Strings(priorities)
	for _, priority := range priorities {
		if len(priorityTables[priority]) > 1 {
			out = append(out, NetworkPathCorrelation{Severity: "warning", Subject: "Conflicting policy priority " + priority, Detail: "Multiple rules share this priority but select different routing tables. Kernel rule ordering and selectors determine the winner; inspect the complete rule set before changing priorities."})
		}
	}

	marks := make([]string, 0, len(markTargets))
	for mark := range markTargets {
		marks = append(marks, mark)
	}
	sort.Strings(marks)
	for _, mark := range marks {
		if len(markTargets[mark]) > 1 {
			out = append(out, NetworkPathCorrelation{Severity: "warning", Subject: "Mark routes to multiple tables " + mark, Detail: "Rules using the same normalized fwmark reference different tables. This can be intentional when selectors differ, but may create surprising path selection."})
		}
	}
	if len(tunnelInterfaces) > 0 {
		defaultPhysical := []string{}
		for _, route := range routes {
			if route.Destination != "default" || route.Device == "" || tunnelInterfaces[route.Device] {
				continue
			}
			if route.Table == "" || strings.EqualFold(route.Table, "main") {
				defaultPhysical = append(defaultPhysical, route.Device)
			}
		}
		if len(defaultPhysical) > 0 && markRules == 0 {
			out = append(out, NetworkPathCorrelation{Severity:"warning", Subject:"Potential tunnel bypass / route leak", Detail:fmt.Sprintf("A main-table default route uses a non-tunnel interface (%s), while no fwmark-based policy rule was observed. This is only a risk indicator: source-based rules, namespaces, application routing or other mechanisms may intentionally select the tunnel.", strings.Join(uniqueNetworkStrings(defaultPhysical), ", "))})
		}
	}
	return out
}

func normalizePolicyMark(value string) string {
	parts := strings.SplitN(strings.TrimSpace(value), "/", 2)
	mark, err := strconv.ParseUint(parts[0], 0, 64)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(value))
	}
	mask := uint64(0xffffffff)
	if len(parts) == 2 {
		parsed, parseErr := strconv.ParseUint(parts[1], 0, 64)
		if parseErr != nil {
			return strings.ToLower(strings.TrimSpace(value))
		}
		mask = parsed
	}
	return fmt.Sprintf("0x%x/0x%x", mark&mask, mask)
}

func uniqueNetworkStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
