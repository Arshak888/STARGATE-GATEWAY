package service

import (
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
	BalancerTag string `json:"balancerTag,omitempty"`
	Conditions string `json:"conditions"`
}
type networkPathXrayConfig struct {
	Routing struct { Rules []map[string]any `json:"rules"` } `json:"routing"`
	Outbounds []struct {
		Tag string `json:"tag"`
		Protocol string `json:"protocol"`
	} `json:"outbounds"`
}

func inspectConfiguredEgressPaths() ([]NetworkPathEgress, []string) {
	var warnings []string
	var inbounds []model.Inbound
	if err := database.GetDB().Where("enable = ?", true).Find(&inbounds).Error; err != nil {
		return nil, []string{"Enabled inbounds could not be loaded for egress mapping."}
	}
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return nil, []string{"Xray routing template could not be read; configured egress mapping is unavailable."}
	}
	var cfg networkPathXrayConfig
	if err := json.Unmarshal([]byte(template), &cfg); err != nil {
		return nil, []string{"Xray routing template could not be parsed; configured egress mapping is unavailable."}
	}
	defaultOutbound := ""
	if len(cfg.Outbounds) > 0 {
		defaultOutbound = cfg.Outbounds[0].Tag
		if defaultOutbound == "" { defaultOutbound = cfg.Outbounds[0].Protocol }
	}
	outboundProtocols := make(map[string]string, len(cfg.Outbounds))
	for _, outbound := range cfg.Outbounds {
		if outbound.Tag != "" { outboundProtocols[outbound.Tag] = outbound.Protocol }
	}
	paths := make([]NetworkPathEgress, 0, len(inbounds))
	for _, inbound := range inbounds {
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
			conditions := networkRuleConditions(rule)
			path.MatchedRules = append(path.MatchedRules, NetworkPathRoutingMatch{
				RuleIndex:index, OutboundTag:outTag, BalancerTag:balancer, Conditions:conditions,
			})
		}
		if len(path.MatchedRules)>0 {
			path.Classification = "conditional-routing-rule-match"
			path.Note = "Rules explicitly naming this inbound tag were found. Other rule conditions and balancer selection still determine the actual route."
			for i := range path.MatchedRules {
				match := &path.MatchedRules[i]
				if match.OutboundTag != "" {
					if proto:=outboundProtocols[match.OutboundTag]; proto!="" { match.Conditions += "; outbound protocol: "+proto }
				}
			}
		} else {
			path.Classification = "default-or-unmapped"
			path.DefaultOutbound = defaultOutbound
			path.Note = "No routing rule explicitly naming this inbound tag was found. The first configured outbound is shown as the Xray fallback candidate, not proof of runtime packet selection."
		}
		paths = append(paths, path)
	}
	return paths, warnings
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
