package service

import (
	"context"
	"fmt"
	"strings"
)

// NetworkTunnelNode is a secret-free view of a configured client-side tunnel or
// Xray outbound dependency. It intentionally excludes remote credentials/addresses.
type NetworkTunnelNode struct {
	Tag string `json:"tag"`
	Kind string `json:"kind"`
	Via string `json:"via,omitempty"`
	Interface string `json:"interface,omitempty"`
	Enabled bool `json:"enabled"`
	Chain []string `json:"chain"`
	Cycle []string `json:"cycle,omitempty"`
	MissingCarrier bool `json:"missingCarrier,omitempty"`
	Note string `json:"note"`
}

func inspectNetworkTunnelTopology(ctx context.Context) ([]NetworkTunnelNode, []string) {
	if err := ctx.Err(); err != nil { return nil, []string{"Tunnel topology inspection was cancelled."} }
	vpns := (&VpnOutboundService{}).List()
	sshs := (&SshOutboundService{}).List()
	templateOutbounds := vpnOutTemplateOutbounds()

	return buildNetworkTunnelTopology(vpns, sshs, templateOutbounds)
}

func buildNetworkTunnelTopology(vpns []VpnOutboundConfig, sshs []SshOutboundConfig, templateOutbounds []map[string]any) ([]NetworkTunnelNode, []string) {
	viaByTag := make(map[string]string, len(vpns)+len(sshs)+len(templateOutbounds))
	kindByTag := make(map[string]string, len(vpns)+len(sshs)+len(templateOutbounds))
	ifaceByTag := make(map[string]string, len(vpns))
	enabledByTag := make(map[string]bool, len(vpns)+len(sshs)+len(templateOutbounds))
	for _, v := range vpns {
		if v.Tag == "" { continue }
		viaByTag[v.Tag], kindByTag[v.Tag], ifaceByTag[v.Tag], enabledByTag[v.Tag] = strings.TrimSpace(v.Via), "vpn-"+v.Kind, v.Iface, v.Enable
	}
	for _, s := range sshs {
		if s.Tag == "" { continue }
		viaByTag[s.Tag], kindByTag[s.Tag], enabledByTag[s.Tag] = strings.TrimSpace(s.Via), "ssh", true
	}
	for _, ob := range templateOutbounds {
		tag := networkValue(ob["tag"])
		if tag == "" { continue }
		if _, exists := kindByTag[tag]; exists { continue }
		via := ""
		if proxy, ok := ob["proxySettings"].(map[string]any); ok { via = networkValue(proxy["tag"]) }
		if via == "" {
			if stream, ok := ob["streamSettings"].(map[string]any); ok {
				if sockopt, ok := stream["sockopt"].(map[string]any); ok { via = networkValue(sockopt["dialerProxy"]) }
			}
		}
		viaByTag[tag], kindByTag[tag], enabledByTag[tag] = via, "xray-"+networkValue(ob["protocol"]), true
	}

	tags := make([]string, 0, len(kindByTag))
	for tag := range kindByTag { tags = append(tags, tag) }
	// Stable output order without importing sort into callers.
	for i:=0;i<len(tags);i++ { for j:=i+1;j<len(tags);j++ { if tags[j]<tags[i] { tags[i],tags[j]=tags[j],tags[i] } } }
	nodes := make([]NetworkTunnelNode, 0, len(tags))
	warnings := []string{}
	for _, tag := range tags {
		if err := ctx.Err(); err != nil { return nodes, append(warnings,"Tunnel topology inspection stopped because its context was cancelled.") }
		via := viaByTag[tag]
		node := NetworkTunnelNode{Tag:tag,Kind:kindByTag[tag],Via:via,Interface:ifaceByTag[tag],Enabled:enabledByTag[tag],Chain:[]string{tag}}
		if via != "" {
			if _, exists := kindByTag[via]; !exists {
				node.MissingCarrier = true
				node.Note = "Configured carrier tag does not resolve to a saved VPN/SSH tunnel or static Xray outbound."
				warnings = append(warnings, fmt.Sprintf("Tunnel/outbound %q references an unresolved carrier %q.",tag,via))
			} else {
				seen := map[string]bool{tag:true}
				cur := via
				for cur != "" {
					if seen[cur] { node.Cycle = append(node.Chain,cur); node.Note="Carrier dependency cycle detected."; break }
					seen[cur]=true
					node.Chain=append(node.Chain,cur)
					cur=viaByTag[cur]
				}
				if len(node.Cycle)>0 { warnings=append(warnings,fmt.Sprintf("Carrier dependency cycle detected: %s.",strings.Join(node.Cycle," → "))) }
			}
		}
		nodes=append(nodes,node)
	}
	return nodes,warnings


// parseNetworkOutboundDependency extracts the tag of an Xray dialer dependency.
func parseNetworkOutboundDependency(raw map[string]any) string {
	if proxy,ok:=raw["proxySettings"].(map[string]any); ok { if tag:=networkValue(proxy["tag"]);tag!="" {return tag} }
	if stream,ok:=raw["streamSettings"].(map[string]any);ok { if sockopt,ok:=stream["sockopt"].(map[string]any);ok{return networkValue(sockopt["dialerProxy"])} }
	return ""
}

