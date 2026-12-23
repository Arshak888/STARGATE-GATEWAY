package service

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// NetworkFirewallHookContextEvidence preserves one originating base-chain context.
type NetworkFirewallHookContextEvidence struct {
	BaseChain string `json:"baseChain"`
	Hook string `json:"hook"`
	Priority string `json:"priority,omitempty"`
	ChainType string `json:"chainType,omitempty"`
	PriorityOrder string `json:"priorityOrder"`
	Peers []string `json:"peers,omitempty"`
	Earlier []string `json:"earlier,omitempty"`
	Later []string `json:"later,omitempty"`
}

// NetworkFirewallMarkEvidence records mark configuration and conservative
// reachability from base hooks. Reachability is structural, not packet proof.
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
	Reachability string `json:"reachability"`
	ReachableHooks []string `json:"reachableHooks,omitempty"`
	RuleReachability string `json:"ruleReachability,omitempty"`
	BlockedBy string `json:"blockedBy,omitempty"`
	HookBaseChain string `json:"hookBaseChain,omitempty"`
	HookPriorityOrder string `json:"hookPriorityOrder,omitempty"`
	HookPriorityPeers []string `json:"hookPriorityPeers,omitempty"`
	HookEarlierChains []string `json:"hookEarlierChains,omitempty"`
	HookLaterChains []string `json:"hookLaterChains,omitempty"`
	HookBaseChainType string `json:"hookBaseChainType,omitempty"`
	HookContexts []NetworkFirewallHookContextEvidence `json:"hookContexts,omitempty"`
	HookBlockedBy string `json:"hookBlockedBy,omitempty"`
}

type networkFirewallChainInfo struct { family, hook, priority, chainType string }
type networkFirewallHookContext struct { hook, baseChain, priority, chainType string; priorityValue int; priorityKnown bool; peers, earlier, later []string }
type networkFirewallMarkEdge struct { from, to string }

func unconditionalIPTablesVerdict(line string) string {
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[0] != "-A" || (fields[2] != "-j" && fields[2] != "-g") { return "" }
	target := strings.ToUpper(fields[3])
	switch target { case "ACCEPT", "DROP", "REJECT", "RETURN": return target }
	if fields[2] == "-g" { return "GOTO" }
	return ""
}

func unconditionalIPTablesGotoTarget(line string) string {
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[0] != "-A" || fields[2] != "-g" { return "" }
	target := strings.ToUpper(fields[3])
	switch target { case "ACCEPT", "DROP", "REJECT", "RETURN": return "" }
	return fields[3]
}

func unconditionalIPTablesJumpTarget(line string) string {
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[0] != "-A" || fields[2] != "-j" {
		return ""
	}
	target := strings.ToUpper(fields[3])
	switch target {
	case "ACCEPT", "DROP", "REJECT", "RETURN":
		return ""
	}
	return fields[3]
}

func unconditionalNFTJumpTarget(exprs []any) string {
	if len(exprs) == 0 {
		return ""
	}
	for index, expression := range exprs {
		item, ok := expression.(map[string]any)
		if !ok {
			return ""
		}
		if target, ok := item["jump"].(map[string]any); ok && index == len(exprs)-1 {
			return networkValue(target["target"])
		}
		if len(item) != 1 {
			return ""
		}
		if _, ok := item["counter"]; ok {
			continue
		}
		if _, ok := item["log"]; ok {
			continue
		}
		return ""
	}
	return ""
}

func unconditionalNFTGotoTarget(exprs []any) string {
	if len(exprs) == 0 { return "" }
	for index, expression := range exprs {
		item, ok := expression.(map[string]any); if !ok { return "" }
		if target, ok := item["goto"].(map[string]any); ok && index == len(exprs)-1 { return networkValue(target["target"]) }
		if len(item) != 1 { return "" }
		if _, ok := item["counter"]; ok { continue }
		if _, ok := item["log"]; ok { continue }
		return ""
	}
	return ""
}

func unconditionalNFTVerdict(exprs []any) string {
	if len(exprs) == 0 { return "" }
	for index, expression := range exprs {
		item, ok := expression.(map[string]any)
		if !ok || len(item) != 1 { return "" }
		verdict := ""
		for _, candidate := range []string{"accept", "drop", "reject", "return"} {
			if _, exists := item[candidate]; exists { verdict = strings.ToUpper(candidate); break }
		}
		if _, exists := item["goto"]; exists { verdict = "GOTO" }
		if verdict != "" {
			if index != len(exprs)-1 { return "" }
			return verdict
		}
		// These statements do not add a packet predicate; keep the
		// verdict classification conservative for all other expressions.
		if _, ok := item["counter"]; ok { continue }
		if _, ok := item["log"]; ok { continue }
		return ""
	}
	return ""
}

var networkFirewallJumpPattern = regexp.MustCompile(`(?:^|\s)-(?:j|g)\s+([^\s]+)`)

func classifyFirewallMarkEvidence(backend, table, chain, hook, priority string) (string, string) {
	if backend == "iptables" {
		if strings.EqualFold(table, "mangle") && strings.EqualFold(chain, "PREROUTING") { return "chain-local", "prerouting-candidate" }
		if strings.EqualFold(table, "mangle") && strings.EqualFold(chain, "OUTPUT") { return "chain-local", "local-output-candidate" }
		return "chain-local", "order-not-established"
	}
	if backend == "nftables" {
		switch strings.ToLower(hook) {
		case "prerouting": return "chain-local", "prerouting-candidate"
		case "output": return "chain-local", "local-output-candidate"
		}
	}
	return "chain-local", "order-not-established"
}

// networkFirewallCycleNodes identifies every chain that participates in a
// directed unconditional jump/goto cycle. Terminal propagation across such a
// cycle is deliberately suppressed: a flat chain graph cannot safely model
// the runtime call-stack behavior of recursive firewall traversal.
func networkFirewallCycleNodes(edges map[string][]string) map[string]bool {
	// Kosaraju's algorithm keeps cycle detection linear in the chain graph.
	// Iterative DFS avoids recursion depth risks on large imported rulesets.
	type frame struct { node string; next int }
	adj := make(map[string][]string, len(edges))
	reverse := make(map[string][]string, len(edges))
	nodes := make(map[string]bool)
	for from, targets := range edges {
		nodes[from] = true
		for _, target := range targets {
			nodes[target] = true
			adj[from] = append(adj[from], target)
			reverse[target] = append(reverse[target], from)
		}
	}
	visited := make(map[string]bool, len(nodes))
	order := make([]string, 0, len(nodes))
	for start := range nodes {
		if visited[start] { continue }
		visited[start] = true
		stack := []frame{{node:start}}
		for len(stack)>0 {
			top := &stack[len(stack)-1]
			if top.next < len(adj[top.node]) {
				next := adj[top.node][top.next]
				top.next++
				if !visited[next] { visited[next]=true; stack=append(stack,frame{node:next}) }
				continue
			}
			order=append(order,top.node)
			stack=stack[:len(stack)-1]
		}
	}
	visited = make(map[string]bool, len(nodes))
	cyclic := make(map[string]bool)
	for i:=len(order)-1;i>=0;i-- {
		start:=order[i]
		if visited[start] { continue }
		component:=[]string{}
		stack:=[]string{start}
		visited[start]=true
		for len(stack)>0 {
			node:=stack[len(stack)-1]
			stack=stack[:len(stack)-1]
			component=append(component,node)
			for _,next:=range reverse[node] {
				if !visited[next] { visited[next]=true; stack=append(stack,next) }
			}
		}
		if len(component)>1 {
			for _,node:=range component { cyclic[node]=true }
		} else if len(component)==1 {
			node:=component[0]
			for _,target:=range adj[node] { if target==node { cyclic[node]=true; break } }
		}
	}
	return cyclic
}

func propagateUnconditionalJumpTerminals(terminals map[string]string, mayReturn map[string]bool, edges map[string][]string) map[string]string {
	effective := make(map[string]string, len(terminals))
	for key, verdict := range terminals { effective[key] = verdict }
	cyclic := networkFirewallCycleNodes(edges)
	for pass := 0; pass <= len(edges); pass++ {
		changed := false
		for caller, targets := range edges {
			if effective[caller] != "" || mayReturn[caller] || cyclic[caller] { continue }
			for _, target := range targets {
				// A conditional RETURN or a recursive cycle leaves a path
				// whose caller continuation cannot be ruled unreachable.
				if mayReturn[target] || cyclic[target] { continue }
				verdict := effective[target]
				if verdict == "ACCEPT" || verdict == "DROP" || verdict == "REJECT" {
					effective[caller] = verdict
					changed = true
					break
				}
			}
		}
		if !changed { break }
	}
	return effective
}

func markReachability(hooks map[string][]string, chain string) []string {
	return append([]string(nil), hooks[chain]...)
}

func extractNetworkFirewallMarkProvenance(raw, backend string) []NetworkFirewallMarkEvidence {
	if backend == "iptables" { return extractIPTablesMarkProvenance(raw) }
	if backend == "nftables" { return extractNFTMarkProvenance(raw) }
	return nil
}

func extractIPTablesMarkProvenance(raw string) []NetworkFirewallMarkEvidence {
	var result []NetworkFirewallMarkEvidence
	table := ""
	indices := map[string]int{}
	edges := []networkFirewallMarkEdge{}
	known := map[string]bool{}
	blockedAt := map[string]int{}
	blockedBy := map[string]string{}
	chainTerminal := map[string]string{}
	chainStopped := map[string]bool{}
	chainMayReturn := map[string]bool{}
	unconditionalJumpEdges := map[string][]string{}
	preTable := ""
	for _, preLine := range strings.Split(raw, "\n") {
		preLine = strings.TrimSpace(preLine)
		if strings.HasPrefix(preLine, "*") { preTable = strings.TrimPrefix(preLine, "*"); continue }
		if !strings.HasPrefix(preLine, "-A ") { continue }
		preFields := strings.Fields(preLine)
		if len(preFields) < 3 { continue }
		preKey := preTable + "/" + preFields[1]
		if chainStopped[preKey] { continue }
		if verdict := unconditionalIPTablesVerdict(preLine); verdict != "" {
			if verdict == "GOTO" {
				if target := unconditionalIPTablesGotoTarget(preLine); target != "" { unconditionalJumpEdges[preKey] = append(unconditionalJumpEdges[preKey], preTable+"/"+target) }
			} else { chainTerminal[preKey] = verdict }
			chainStopped[preKey] = true
			continue
		}
		if strings.Contains(preLine, "-j RETURN") || strings.Contains(preLine, "-g RETURN") {
			chainMayReturn[preKey] = true
		}
		if target := unconditionalIPTablesJumpTarget(preLine); target != "" {
			unconditionalJumpEdges[preKey] = append(unconditionalJumpEdges[preKey], preTable+"/"+target)
		}
	}
	cycleChains := networkFirewallCycleNodes(unconditionalJumpEdges)
	effectiveChainTerminal := propagateUnconditionalJumpTerminals(chainTerminal, chainMayReturn, unconditionalJumpEdges)
	type pending struct { evidence NetworkFirewallMarkEvidence; chainKey string }
	var pendingEvidence []pending
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "*") { table = strings.TrimPrefix(line, "*"); continue }
		if strings.HasPrefix(line, ":") {
			fields := strings.Fields(line)
			if len(fields)>0 { known[table+"/"+strings.TrimPrefix(fields[0],":")] = true }
			continue
		}
		if !strings.HasPrefix(line, "-A ") { continue }
		fields := strings.Fields(line)
		if len(fields)<3 { continue }
		chain := fields[1]
		key := table+"/"+chain
		known[key] = true
		indices[key]++
		if blockedAt[key] == 0 {
			for _, match := range networkFirewallJumpPattern.FindAllStringSubmatch(line,-1) {
				if len(match)>1 && match[1]!="" {
					target:=strings.ToUpper(match[1])
					if target!="ACCEPT" && target!="DROP" && target!="REJECT" && target!="RETURN" {
						edges=append(edges,networkFirewallMarkEdge{from:key,to:table+"/"+match[1]})
						if !strings.Contains(line," -g ") {
							verdict:=effectiveChainTerminal[table+"/"+match[1]]
							if match[1] == unconditionalIPTablesJumpTarget(line) && (verdict=="ACCEPT" || verdict=="DROP" || verdict=="REJECT") && !chainMayReturn[table+"/"+match[1]] && !cycleChains[table+"/"+match[1]] { blockedAt[key]=indices[key]; blockedBy[key]="JUMP "+match[1]+" -> "+verdict }
						}
					}
				}
			}
		}
		orderScope, assessment := classifyFirewallMarkEvidence("iptables",table,chain,"","")
		for _, found := range networkFirewallAssignmentPattern.FindAllStringSubmatch(line,-1) {
			if len(found)>1 { pendingEvidence=append(pendingEvidence,pending{NetworkFirewallMarkEvidence{Kind:"assignment",Value:strings.ToLower(found[1]),Backend:"iptables",Table:table,Chain:chain,RuleIndex:indices[key],OrderScope:orderScope,Assessment:assessment},key}) }
		}
		for _, found := range networkFirewallMatchPattern.FindAllStringSubmatch(line,-1) {
			if len(found)>1 { pendingEvidence=append(pendingEvidence,pending{NetworkFirewallMarkEvidence{Kind:"match",Value:strings.ToLower(found[1]),Backend:"iptables",Table:table,Chain:chain,RuleIndex:indices[key],OrderScope:orderScope,Assessment:assessment},key}) }
		}
		if blockedAt[key] == 0 { if verdict:=unconditionalIPTablesVerdict(line); verdict!="" { blockedAt[key]=indices[key]; blockedBy[key]=verdict } }
	}
	hooks:=map[string][]string{}
	for _, base:=range []struct{key,hook string}{{"mangle/PREROUTING","prerouting"},{"mangle/OUTPUT","output"}} {
		if known[base.key] { hooks[base.key]=[]string{base.hook} }
	}
	propagateFirewallHookReachability(hooks,edges)
	for _, item:=range pendingEvidence {
		reachable:=markReachability(hooks,item.chainKey)
		item.evidence.ReachableHooks=reachable
		item.evidence.RuleReachability="reachable-in-chain"
		if blockedAt[item.chainKey] > 0 && item.evidence.RuleIndex > blockedAt[item.chainKey] { item.evidence.RuleReachability="blocked-by-unconditional-verdict"; item.evidence.BlockedBy=blockedBy[item.chainKey] }
		switch {
		case item.evidence.RuleReachability=="blocked-by-unconditional-verdict":
			item.evidence.Reachability="blocked-in-chain"
		case len(reachable)>0:
			item.evidence.Reachability="reachable-from-hook"
			if containsNetworkString(reachable,"prerouting") {
				item.evidence.Assessment="prerouting-candidate"
			} else if containsNetworkString(reachable,"output") && !(item.evidence.Hook=="output" && item.evidence.HookBaseChainType=="route") {
				item.evidence.Assessment="local-output-candidate"
			}
			if item.evidence.Hook=="output" && item.evidence.HookBaseChainType=="route" {
				item.evidence.Assessment="local-output-reroute-candidate"
			}
		case known[item.chainKey]:
			item.evidence.Reachability="not-proven-reachable"
		default:
			item.evidence.Reachability="reachability-unknown"
		}
		result=append(result,item.evidence)
	}
	return result
}

func extractNFTMarkProvenance(raw string) []NetworkFirewallMarkEvidence {
	decoder:=json.NewDecoder(strings.NewReader(raw)); decoder.UseNumber()
	var root map[string]any
	if decoder.Decode(&root)!=nil { return nil }
	entries,_:=root["nftables"].([]any)
	chains:=map[string]networkFirewallChainInfo{}
	edges:=[]networkFirewallMarkEdge{}
	known:=map[string]bool{}
	indices:=map[string]int{}
	blockedAt:=map[string]int{}
	blockedBy:=map[string]string{}
	chainTerminal:=map[string]string{}
	chainStopped:=map[string]bool{}
	chainMayReturn:=map[string]bool{}
	unconditionalJumpEdges:=map[string][]string{}
	baseChainFirstVerdict:=map[string]string{}
	for _,entry:=range entries {
		obj,_:=entry.(map[string]any)
		rule,_:=obj["rule"].(map[string]any)
		if rule==nil { continue }
		key:=networkValue(rule["family"])+"/"+networkValue(rule["table"])+"/"+networkValue(rule["chain"])
		exprs,_:=rule["expr"].([]any)
		if _,exists:=baseChainFirstVerdict[key]; !exists { baseChainFirstVerdict[key]=unconditionalNFTVerdict(exprs) }
		if chainStopped[key] { continue }
		if verdict := unconditionalNFTVerdict(exprs); verdict != "" {
			if verdict == "GOTO" {
				if target := unconditionalNFTGotoTarget(exprs); target != "" { unconditionalJumpEdges[key] = append(unconditionalJumpEdges[key], networkValue(rule["family"])+"/"+networkValue(rule["table"])+"/"+target) }
			} else { chainTerminal[key] = verdict }
			chainStopped[key] = true
			continue
		}
		for _,expr:=range exprs {
			item,_:=expr.(map[string]any)
			if _,ok:=item["return"]; ok { chainMayReturn[key]=true }
		}
		if target := unconditionalNFTJumpTarget(exprs); target != "" {
			unconditionalJumpEdges[key] = append(unconditionalJumpEdges[key], networkValue(rule["family"])+"/"+networkValue(rule["table"])+"/"+target)
		}
	}
	for _,entry:=range entries {
		obj,_:=entry.(map[string]any); chain,_:=obj["chain"].(map[string]any)
		if chain==nil { continue }
		key:=networkValue(chain["family"])+"/"+networkValue(chain["table"])+"/"+networkValue(chain["name"])
		chains[key]=networkFirewallChainInfo{family:networkValue(chain["family"]),hook:networkValue(chain["hook"]),priority:networkValue(chain["prio"]),chainType:networkValue(chain["type"])}
		known[key]=true
	}
	cycleChains:=networkFirewallCycleNodes(unconditionalJumpEdges)
	effectiveChainTerminal:=propagateUnconditionalJumpTerminals(chainTerminal,chainMayReturn,unconditionalJumpEdges)
	for key, info := range chains {
		hook := strings.ToLower(info.hook)
		if hook != "prerouting" && hook != "output" { continue }
		if baseChainFirstVerdict[key] == "" {
			verdict := effectiveChainTerminal[key]
			if verdict == "DROP" || verdict == "REJECT" { baseChainFirstVerdict[key] = verdict }
		}
	}
	type pending struct { evidence NetworkFirewallMarkEvidence; key string }
	var pendingEvidence []pending
	for _,entry:=range entries {
		obj,_:=entry.(map[string]any); rule,_:=obj["rule"].(map[string]any)
		if rule==nil { continue }
		family,table,chain:=networkValue(rule["family"]),networkValue(rule["table"]),networkValue(rule["chain"])
		key:=family+"/"+table+"/"+chain; known[key]=true; indices[key]++
		info:=chains[key]
		orderScope,assessment:=classifyFirewallMarkEvidence("nftables",table,chain,info.hook,info.priority)
		exprs,_:=rule["expr"].([]any)
		for _,expression:=range exprs {
			item,_:=expression.(map[string]any)
			if blockedAt[key]==0 {
				for _,verb:=range []string{"jump","goto"} {
					if target,ok:=item[verb].(map[string]any); ok {
						if name:=networkValue(target["target"]); name!="" {
							edges=append(edges,networkFirewallMarkEdge{from:key,to:family+"/"+table+"/"+name})
							if verb=="jump" && name == unconditionalNFTJumpTarget(exprs) {
								verdict:=effectiveChainTerminal[family+"/"+table+"/"+name]
								if (verdict=="ACCEPT" || verdict=="DROP" || verdict=="REJECT") && !chainMayReturn[family+"/"+table+"/"+name] && !cycleChains[family+"/"+table+"/"+name] { blockedAt[key]=indices[key]; blockedBy[key]="JUMP "+name+" -> "+verdict }
							}
						}
					}
				}
			}
			if mangle,ok:=item["mangle"].(map[string]any); ok && networkJSONMarkSelector(mangle["key"]) {
				if value,ok:=networkJSONMarkScalar(mangle["value"]); ok { pendingEvidence=append(pendingEvidence,pending{NetworkFirewallMarkEvidence{Kind:"assignment",Value:fmt.Sprint(value),Backend:"nftables",Table:table,Chain:chain,RuleIndex:indices[key],Hook:info.hook,HookPriority:info.priority,OrderScope:orderScope,Assessment:assessment},key}) }
			}
			if match,ok:=item["match"].(map[string]any); ok && networkJSONMarkSelector(match["left"]) {
				if value,ok:=networkJSONMarkScalar(match["right"]); ok { pendingEvidence=append(pendingEvidence,pending{NetworkFirewallMarkEvidence{Kind:"match",Value:fmt.Sprint(value),Backend:"nftables",Table:table,Chain:chain,RuleIndex:indices[key],Hook:info.hook,HookPriority:info.priority,OrderScope:orderScope,Assessment:assessment},key}) }
			}
		}
		if blockedAt[key]==0 { if verdict:=unconditionalNFTVerdict(exprs); verdict!="" { blockedAt[key]=indices[key]; blockedBy[key]=verdict } }
	}
	hooks:=map[string][]string{}
	contexts:=buildNetworkNFTHookContexts(chains,edges)
	for key,items:=range contexts { for _,item:=range items { if !containsNetworkString(hooks[key],item.hook) { hooks[key]=append(hooks[key],item.hook) } } }
	var result []NetworkFirewallMarkEvidence
	for _,item:=range pendingEvidence {
		reachable:=markReachability(hooks,item.key); item.evidence.ReachableHooks=reachable
		if inherited:=contexts[item.key]; len(inherited)>0 {
			for _,ctx:=range inherited {
				priorityOrder:="unique-priority"
				if !ctx.priorityKnown { priorityOrder="priority-unavailable" } else if len(ctx.peers)>0 { priorityOrder="shared-priority-order-undefined" }
				item.evidence.HookContexts=append(item.evidence.HookContexts,NetworkFirewallHookContextEvidence{BaseChain:ctx.baseChain,Hook:ctx.hook,Priority:ctx.priority,ChainType:ctx.chainType,PriorityOrder:priorityOrder,Peers:append([]string(nil),ctx.peers...),Earlier:append([]string(nil),ctx.earlier...),Later:append([]string(nil),ctx.later...)})
			}
			if len(inherited)==1 {
				ctx:=inherited[0]
				item.evidence.Hook=ctx.hook
				item.evidence.HookBaseChain=ctx.baseChain
				item.evidence.HookBaseChainType=ctx.chainType
				item.evidence.HookPriority=ctx.priority
				item.evidence.HookPriorityPeers=append([]string(nil),ctx.peers...)
				item.evidence.HookEarlierChains=append([]string(nil),ctx.earlier...)
				item.evidence.HookLaterChains=append([]string(nil),ctx.later...)
				item.evidence.HookPriorityOrder=item.evidence.HookContexts[0].PriorityOrder
				if ctx.hook=="output" && ctx.chainType=="route" { item.evidence.Assessment="local-output-reroute-candidate" }
			} else {
				item.evidence.Hook="multiple"
				if containsNetworkString(reachable,"prerouting") && containsNetworkString(reachable,"output") {
					item.evidence.Assessment="multi-hook-candidate"
				} else {
					item.evidence.Assessment="multi-base-chain-candidate"
				}
			}
		}
		item.evidence.RuleReachability="reachable-in-chain"
		if blockedAt[item.key]>0 && item.evidence.RuleIndex>blockedAt[item.key] { item.evidence.RuleReachability="blocked-by-unconditional-verdict"; item.evidence.BlockedBy=blockedBy[item.key] }
		switch {
		case item.evidence.RuleReachability=="blocked-by-unconditional-verdict": item.evidence.Reachability="blocked-in-chain"
		case len(reachable)>0:
			item.evidence.Reachability="reachable-from-hook"
			item.evidence.HookBlockedBy=nftEarlierBaseChainDrop(item.key,item.evidence.HookContexts,chains,baseChainFirstVerdict)
			if containsNetworkString(reachable,"prerouting") && containsNetworkString(reachable,"output") { item.evidence.Assessment="multi-hook-candidate" } else if len(item.evidence.HookContexts)>1 { item.evidence.Assessment="multi-base-chain-candidate" } else if containsNetworkString(reachable,"prerouting") { item.evidence.Assessment="prerouting-candidate" } else if containsNetworkString(reachable,"output") && item.evidence.Assessment!="local-output-reroute-candidate" { item.evidence.Assessment="local-output-candidate" }
		case known[item.key]: item.evidence.Reachability="not-proven-reachable"
		default: item.evidence.Reachability="reachability-unknown"
		}
		result=append(result,item.evidence)
	}
	return result
}



func nftEarlierBaseChainDrop(chainKey string, contexts []NetworkFirewallHookContextEvidence, chains map[string]networkFirewallChainInfo, firstVerdicts map[string]string) string {
	var blockedBy []string
	for _, ctx := range contexts {
		current, ok := chains[ctx.BaseChain]
		if !ok { continue }
		currentPriority, err := strconv.Atoi(current.priority)
		if err != nil { continue }
		for key, earlier := range chains {
			if !strings.EqualFold(earlier.family, current.family) || !strings.EqualFold(earlier.hook, ctx.Hook) || key == ctx.BaseChain { continue }
			priority, err := strconv.Atoi(earlier.priority)
			if err != nil || priority >= currentPriority { continue }
			verdict := firstVerdicts[key]
			if verdict == "DROP" || verdict == "REJECT" {
				blockedBy = append(blockedBy, key+" -> "+verdict)
			}
		}
	}
	if len(blockedBy)==0 { return "" }
	sort.Strings(blockedBy)
	return strings.Join(blockedBy, ", ")
}

func buildNetworkNFTHookContexts(chains map[string]networkFirewallChainInfo, edges []networkFirewallMarkEdge) map[string][]networkFirewallHookContext {
	contexts:=map[string][]networkFirewallHookContext{}
	byPriority:=map[string][]string{}
	for key,info:=range chains {
		hook:=strings.ToLower(info.hook)
		if hook!="prerouting" && hook!="output" { continue }
		value,err:=strconv.Atoi(info.priority)
		ctx:=networkFirewallHookContext{hook:hook,baseChain:key,priority:info.priority,chainType:info.chainType,priorityValue:value,priorityKnown:err==nil}
		contexts[key]=append(contexts[key],ctx)
		if err==nil { group:=info.family+"/"+hook+"/"+strconv.Itoa(value); byPriority[group]=append(byPriority[group],key) }
	}
	for key,items:=range contexts {
		for i:=range items {
			if !items[i].priorityKnown { continue }
			peers:=byPriority[chains[items[i].baseChain].family+"/"+items[i].hook+"/"+strconv.Itoa(items[i].priorityValue)]
			for _,peer:=range peers { if peer!=items[i].baseChain { items[i].peers=append(items[i].peers,peer) } }
			for otherKey,otherInfo:=range chains {
				if otherKey==items[i].baseChain || !strings.EqualFold(otherInfo.family, chains[items[i].baseChain].family) || !strings.EqualFold(otherInfo.hook,items[i].hook) { continue }
				otherPriority,err:=strconv.Atoi(otherInfo.priority); if err!=nil { continue }
				if otherPriority<items[i].priorityValue { items[i].earlier=append(items[i].earlier,otherKey) }
				if otherPriority>items[i].priorityValue { items[i].later=append(items[i].later,otherKey) }
			}
			sort.Strings(items[i].peers); sort.Strings(items[i].earlier); sort.Strings(items[i].later)
		}
		contexts[key]=items
	}
	// Propagate each originating base-chain context with a work queue. This
	// avoids repeated whole-graph scans and reaches a fixed point in O(V+E)
	// per distinct hook context, including shared chains and cycles.
	adj:=map[string][]string{}
	for _,edge:=range edges { adj[edge.from]=append(adj[edge.from],edge.to) }
	type queuedContext struct { chain string; ctx networkFirewallHookContext }
	queue:=[]queuedContext{}
	seen:=map[string]bool{}
	contextKey:=func(chain string,ctx networkFirewallHookContext) string { return chain+"\\x00"+ctx.baseChain+"\\x00"+ctx.hook }
	for chain,items:=range contexts {
		for _,ctx:=range items {
			key:=contextKey(chain,ctx)
			if !seen[key] { seen[key]=true; queue=append(queue,queuedContext{chain:chain,ctx:ctx}) }
		}
	}
	for head:=0;head<len(queue);head++ {
		current:=queue[head]
		for _,target:=range adj[current.chain] {
			key:=contextKey(target,current.ctx)
			if seen[key] { continue }
			seen[key]=true
			contexts[target]=append(contexts[target],current.ctx)
			queue=append(queue,queuedContext{chain:target,ctx:current.ctx})
		}
	}
	for key,items:=range contexts {
		sort.Slice(items,func(i,j int) bool {
			if items[i].hook!=items[j].hook { return items[i].hook<items[j].hook }
			if items[i].priorityKnown!=items[j].priorityKnown { return items[i].priorityKnown }
			if items[i].priorityValue!=items[j].priorityValue { return items[i].priorityValue<items[j].priorityValue }
			return items[i].baseChain<items[j].baseChain
		})
		contexts[key]=items
	}
	return contexts
}

func propagateFirewallHookReachability(hooks map[string][]string, edges []networkFirewallMarkEdge) {
	adj:=map[string][]string{}
	for _,edge:=range edges { adj[edge.from]=append(adj[edge.from],edge.to) }
	type state struct { chain,hook string }
	queue:=[]state{}
	seen:=map[string]bool{}
	for chain,items:=range hooks {
		for _,hook:=range items {
			key:=chain+"\\x00"+hook
			if !seen[key] { seen[key]=true; queue=append(queue,state{chain:chain,hook:hook}) }
		}
	}
	for head:=0;head<len(queue);head++ {
		current:=queue[head]
		for _,target:=range adj[current.chain] {
			key:=target+"\\x00"+current.hook
			if seen[key] { continue }
			seen[key]=true
			hooks[target]=append(hooks[target],current.hook)
			queue=append(queue,state{chain:target,hook:current.hook})
		}
	}
	for chain:=range hooks { sort.Strings(hooks[chain]) }
}

func containsNetworkString(values []string, value string) bool {
	for _,item:=range values { if item==value { return true } }
	return false
}
