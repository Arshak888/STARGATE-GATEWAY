package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type NetworkPathEgress struct {
	InboundID int `json:"inboundId"`
	InboundTag string `json:"inboundTag"`
	Protocol string `json:"protocol"`
	Port int `json:"port"`
	ServingCore string `json:"servingCore"`
	Classification string `json:"classification"`
	MatchedRules []NetworkPathRoutingMatch `json:"matchedRules"`
	DefaultOutbound string `json:"defaultOutbound,omitempty"`
	Note string `json:"note"`
}
type NetworkPathRoutingMatch struct {
	RuleIndex int `json:"ruleIndex"`
	OutboundTag string `json:"outboundTag,omitempty"`
	OutboundProtocol string `json:"outboundProtocol,omitempty"`
	BalancerTag string `json:"balancerTag,omitempty"`
	OutboundChain []string `json:"outboundChain,omitempty"`
	Conditions string `json:"conditions"`
}
type networkPathXrayConfig struct {
	Routing struct { Rules []map[string]any `json:"rules"` } `json:"routing"`
	Outbounds []map[string]any `json:"outbounds"`
}

func inspectConfiguredEgressPaths(ctx context.Context) ([]NetworkPathEgress, []string) {
	var warnings []string
	var inbounds []model.Inbound
	if err := database.GetDB().WithContext(ctx).Where("enable = ?", true).Find(&inbounds).Error; err != nil {
		return nil, []string{"Enabled inbounds could not be loaded for egress mapping."}
	}
	if err := ctx.Err(); err != nil { return nil, []string{"Egress mapping was cancelled before configuration inspection completed."} }
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return nil, []string{"Xray routing template could not be read; configured egress mapping is unavailable."}
	}
	var cfg networkPathXrayConfig
	if err := json.Unmarshal([]byte(template), &cfg); err != nil {
		return nil, []string{"Xray routing template could not be parsed; configured egress mapping is unavailable."}
	}
	outbounds := make(map[string]map[string]any, len(cfg.Outbounds))
	defaultOutbound := ""
	for index, outbound := range cfg.Outbounds {
		tag := networkValue(outbound["tag"])
		if tag == "" { continue }
		outbounds[tag] = outbound
		if index == 0 {
			defaultOutbound = tag
			if protocol := networkValue(outbound["protocol"]); protocol != "" { defaultOutbound += " ("+protocol+")" }
		}
	}
	paths := make([]NetworkPathEgress, 0, len(inbounds))
	hasGlobalRules := false
	for _, rule := range cfg.Routing.Rules {
		if len(networkStringList(rule["inboundTag"])) == 0 { hasGlobalRules = true; break }
	}
	for _, inbound := range inbounds {
		if err := ctx.Err(); err != nil { return paths, append(warnings, "Egress mapping stopped because its context was cancelled.") }
		core := coreForInboundProtocol(string(inbound.Protocol))
		path := NetworkPathEgress{
			InboundID: inbound.Id, InboundTag: inbound.Tag, Protocol: string(inbound.Protocol),
			Port: inbound.Port, ServingCore: core, MatchedRules: []NetworkPathRoutingMatch{},
		}
		if core != "xray" {
			path.Classification = "managed-core-egress-not-derived"
			path.Note = "This inbound is served by its dedicated managed core; Xray routing rules do not describe its complete egress path."
			paths = append(paths, path)
			continue
		}
		for index, rule := range cfg.Routing.Rules {
			tags := networkStringList(rule["inboundTag"])
			matched := false
			for _, tag := range tags { if tag == inbound.Tag && inbound.Tag != "" { matched = true; break } }
			if !matched { continue }
			outTag := networkValue(rule["outboundTag"])
			balancer := networkValue(rule["balancerTag"])
			match := NetworkPathRoutingMatch{
				RuleIndex:index, OutboundTag:outTag, BalancerTag:balancer,
				Conditions:networkRuleConditions(rule),
			}
			if outTag != "" {
				if outbound, ok := outbounds[outTag]; ok {
					match.OutboundProtocol = networkValue(outbound["protocol"])
					match.OutboundChain = traceNetworkOutbound(outTag, outbounds)
				} else {
					match.Conditions += "; outbound definition not found in static template"
				}
			}
			path.MatchedRules = append(path.MatchedRules, match)
		}
		if len(path.MatchedRules)>0 {
			path.Classification = "conditional-routing-rule-match"
			path.Note = "Rules explicitly naming this inbound tag were found in template order. Conditions, preceding global rules, balancer selection and runtime-generated outbounds may change the effective path."
		} else {
			path.Classification = "default-or-unmapped"
			path.DefaultOutbound = defaultOutbound
			path.Note = "No routing rule explicitly naming this inbound tag was found. The first configured outbound is shown as a fallback candidate only, not proof of runtime packet selection."
		}
		paths = append(paths, path)
	}
	warnings = append(warnings, "Egress mapping is inferred from the saved Xray configuration template; dynamically generated runtime outbounds and per-core egress paths may not be represented.")
	if hasGlobalRules { warnings = append(warnings, "The Xray template contains routing rules without inboundTag; these global rules may match before an inbound-specific rule, so listed matches are not proof of the selected route.") }
	return paths, warnings
}

// traceNetworkOutbound follows Xray outbound-level proxySettings.tag and
// streamSettings.sockopt.dialerProxy references without executing any network action.
func traceNetworkOutbound(start string, outbounds map[string]map[string]any) []string {
	chain := []string{}
	seen := map[string]bool{}
	current := start
	for len(chain) < len(outbounds)+1 && current != "" && !seen[current] {
		seen[current] = true
		outbound, ok := outbounds[current]
		if !ok { chain = append(chain, current+" (definition missing)"); break }
		entry := current
		if protocol := networkValue(outbound["protocol"]); protocol != "" { entry += " ["+protocol+"]" }
		chain = append(chain, entry)
		next := ""
		if proxy, ok := outbound["proxySettings"].(map[string]any); ok { next = networkValue(proxy["tag"]) }
		if next == "" {
			if stream, ok := outbound["streamSettings"].(map[string]any); ok {
				if sockopt, ok := stream["sockopt"].(map[string]any); ok { next = networkValue(sockopt["dialerProxy"]) }
			}
		}
		if next != "" && seen[next] { chain = append(chain, next+" (cycle detected)"); break }
		current = next
	}
	return chain
}

func networkStringList(v any) []string {
	switch x:=v.(type) {
	case string: if x!="" { return []string{x} }
	case []any:
		out:=make([]string,0,len(x)); for _,item:=range x { if s,ok:=item.(string); ok && s!="" { out=append(out,s) } }; return out
	}
	return nil
}
func networkRuleConditions(rule map[string]any) string {
	parts:=[]string{}
	for _,key:=range []string{"domain","ip","port","network","protocol","source","user","inboundTag"} {
		if value,ok:=rule[key]; ok {
			switch x:=value.(type) {
			case []any: parts=append(parts,fmt.Sprintf("%s (%d values)",key,len(x)))
			case string: if x!="" { parts=append(parts,key+"="+x) }
			default: parts=append(parts,key+"="+strings.TrimSpace(fmt.Sprint(x)))
			}
		}
	}
	if len(parts)==0 { return "rule has no summarized match conditions" }
	return strings.Join(parts,", ")
}
