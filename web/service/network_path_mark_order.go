package service

import (
	"encoding/json"
	"fmt"
	"strings"
)

// NetworkFirewallMarkEvidence records where a mark assignment or match was
// observed. It describes configuration order, not proof of packet traversal.
type NetworkFirewallMarkEvidence struct {
	Kind string `json:"kind"`
	Value string `json:"value"`
	Backend string `json:"backend"`
	Table string `json:"table,omitempty"`
	Chain string `json:"chain,omitempty"`
	RuleIndex int `json:"ruleIndex,omitempty"`
	Hook string `json:"hook,omitempty"`
	HookPriority string `json:"hookPriority,omitempty"`
	OrderScope string `json:"orderScope"`
	Assessment string `json:"assessment"`
}

type networkFirewallChainInfo struct {
	hook string
	priority string
}

func classifyFirewallMarkEvidence(backend, table, chain, hook, priority string) (string, string) {
	if backend == "iptables" {
		if strings.EqualFold(table, "mangle") && strings.EqualFold(chain, "PREROUTING") {
			return "chain-local", "prerouting-candidate"
		}
		if strings.EqualFold(table, "mangle") && strings.EqualFold(chain, "OUTPUT") {
			return "chain-local", "local-output-candidate"
		}
		return "chain-local", "order-not-established"
	}
	if backend == "nftables" {
		switch strings.ToLower(hook) {
		case "prerouting":
			return "chain-local", "prerouting-candidate"
		case "output":
			return "chain-local", "local-output-candidate"
		default:
			return "chain-local", "order-not-established"
		}
	}
	return "unknown", "order-not-established"
}

func extractNetworkFirewallMarkProvenance(raw, backend string) []NetworkFirewallMarkEvidence {
	if backend == "iptables" {
		var result []NetworkFirewallMarkEvidence
		table := ""
		indices := map[string]int{}
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "*") {
				table = strings.TrimPrefix(line, "*")
				continue
			}
			if !strings.HasPrefix(line, "-A ") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			chain := fields[1]
			key := table + "/" + chain
			indices[key]++
			index := indices[key]
			orderScope, assessment := classifyFirewallMarkEvidence(backend, table, chain, "", "")
			for _, found := range networkFirewallAssignmentPattern.FindAllStringSubmatch(line, -1) {
				if len(found) > 1 {
					result = append(result, NetworkFirewallMarkEvidence{Kind:"assignment", Value:strings.ToLower(found[1]), Backend:backend, Table:table, Chain:chain, RuleIndex:index, OrderScope:orderScope, Assessment:assessment})
				}
			}
			for _, found := range networkFirewallMatchPattern.FindAllStringSubmatch(line, -1) {
				if len(found) > 1 {
					result = append(result, NetworkFirewallMarkEvidence{Kind:"match", Value:strings.ToLower(found[1]), Backend:backend, Table:table, Chain:chain, RuleIndex:index, OrderScope:orderScope, Assessment:assessment})
				}
			}
		}
		return result
	}
	if backend != "nftables" {
		return nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var root map[string]any
	if decoder.Decode(&root) != nil {
		return nil
	}
	entries, _ := root["nftables"].([]any)
	chains := map[string]networkFirewallChainInfo{}
	indices := map[string]int{}
	for _, entry := range entries {
		obj, _ := entry.(map[string]any)
		chain, _ := obj["chain"].(map[string]any)
		if chain == nil {
			continue
		}
		key := networkValue(chain["family"]) + "/" + networkValue(chain["table"]) + "/" + networkValue(chain["name"])
		chains[key] = networkFirewallChainInfo{hook:networkValue(chain["hook"]), priority:networkValue(chain["prio"])}
	}
	var result []NetworkFirewallMarkEvidence
	for _, entry := range entries {
		obj, _ := entry.(map[string]any)
		rule, _ := obj["rule"].(map[string]any)
		if rule == nil {
			continue
		}
		family, table, chain := networkValue(rule["family"]), networkValue(rule["table"]), networkValue(rule["chain"])
		key := family + "/" + table + "/" + chain
		indices[key]++
		info := chains[key]
		orderScope, assessment := classifyFirewallMarkEvidence(backend, table, chain, info.hook, info.priority)
		exprs, _ := rule["expr"].([]any)
		for _, expression := range exprs {
			item, _ := expression.(map[string]any)
			if mangle, ok := item["mangle"].(map[string]any); ok && networkJSONMarkSelector(mangle["key"]) {
				if value, ok := networkJSONMarkScalar(mangle["value"]); ok {
					result = append(result, NetworkFirewallMarkEvidence{Kind:"assignment", Value:fmt.Sprint(value), Backend:backend, Table:table, Chain:chain, RuleIndex:indices[key], Hook:info.hook, HookPriority:info.priority, OrderScope:orderScope, Assessment:assessment})
				}
			}
			if match, ok := item["match"].(map[string]any); ok && networkJSONMarkSelector(match["left"]) {
				if value, ok := networkJSONMarkScalar(match["right"]); ok {
					result = append(result, NetworkFirewallMarkEvidence{Kind:"match", Value:fmt.Sprint(value), Backend:backend, Table:table, Chain:chain, RuleIndex:indices[key], Hook:info.hook, HookPriority:info.priority, OrderScope:orderScope, Assessment:assessment})
				}
			}
		}
	}
	return result
}
