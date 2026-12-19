package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type NetworkPathRule struct {
	Priority string `json:"priority"`
	From string `json:"from,omitempty"`
	To string `json:"to,omitempty"`
	FirewallMark string `json:"firewallMark,omitempty"`
	Table string `json:"table,omitempty"`
	Action string `json:"action,omitempty"`
}
type NetworkPathRoute struct {
	Destination string `json:"destination"`
	Device string `json:"device,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Table string `json:"table,omitempty"`
	RouteType string `json:"type,omitempty"`
}
type NetworkPathFirewall struct {
	Backend string `json:"backend"`
	MarkValues []string `json:"markValues,omitempty"`
	MarkAssignments []string `json:"markAssignments,omitempty"`
	MarkMatches []string `json:"markMatches,omitempty"`
	MarkEvidence []NetworkFirewallMarkEvidence `json:"markEvidence,omitempty"`
	TProxyRules int `json:"tproxyRules"`
	NATRules int `json:"natRules"`
	MarkRules int `json:"markRules"`
	Chains int `json:"chains"`
}
type NetworkPathReport struct {
	GeneratedAtUTC time.Time `json:"generatedAtUtc"`
	Status string `json:"status"`
	PolicyRules []NetworkPathRule `json:"policyRules"`
	Routes []NetworkPathRoute `json:"routes"`
	Firewall NetworkPathFirewall `json:"firewall"`
	Findings []string `json:"findings"`
	Warnings []string `json:"warnings"`
	EgressPaths []NetworkPathEgress `json:"egressPaths"`
	TunnelTopology []NetworkTunnelNode `json:"tunnelTopology"`
	TunnelHealth []NetworkTunnelHealth `json:"tunnelHealth"`
	Correlations []NetworkPathCorrelation `json:"correlations"`
}

// NetworkPathDiagnosticsService infers configured packet paths from bounded,
// read-only iproute2 and firewall inspection. It never changes host state.
type NetworkPathDiagnosticsService struct{}

func (NetworkPathDiagnosticsService) Run(ctx context.Context) (*NetworkPathReport, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	r := &NetworkPathReport{GeneratedAtUTC: time.Now().UTC(), Status:"partial", PolicyRules:[]NetworkPathRule{}, Routes:[]NetworkPathRoute{}, Findings:[]string{}, Warnings:[]string{}}
	ruleJSON, err := readNetworkCommand(ctx, "ip", "-j", "rule", "show")
	if err == nil {
		r.PolicyRules, err = parseNetworkPolicyRules(ruleJSON)
	}
	if err != nil { r.Warnings = append(r.Warnings, "Policy-routing rules could not be inspected (iproute2 unavailable or insufficient permissions).") }
	if err := ctx.Err(); err != nil { return nil, err }
	routeJSON, routeErr := readNetworkCommand(ctx, "ip", "-j", "route", "show", "table", "all")
	if routeErr == nil {
		r.Routes, routeErr = parseNetworkRoutes(routeJSON)
	}
	if routeErr != nil { r.Warnings = append(r.Warnings, "Routing tables could not be inspected (iproute2 unavailable or insufficient permissions).") }
	if err := ctx.Err(); err != nil { return nil, err }
	nft, nftErr := readNetworkCommand(ctx, "nft", "-j", "list", "ruleset")
	if nftErr == nil {
		r.Firewall = summarizeNetworkFirewall(nft, "nftables")
	} else {
		legacy, legacyErr := readNetworkCommand(ctx, "iptables-save")
		if legacyErr == nil {
			r.Firewall = summarizeNetworkFirewall(legacy, "iptables")
		} else {
			r.Warnings = append(r.Warnings, "Neither nftables nor iptables rules could be inspected.")
		}
	}
	if len(r.PolicyRules)==0 { r.Findings=append(r.Findings,"No non-default policy-routing rules were detected, or rule inspection was unavailable.") }
	if len(r.Routes)==0 { r.Findings=append(r.Findings,"No routes were returned by the routing-table inspection.") }
	if r.Firewall.TProxyRules==0 { r.Findings=append(r.Findings,"No TPROXY rule signature was detected in the inspected firewall rules.") }
	if r.Firewall.NATRules==0 { r.Findings=append(r.Findings,"No NAT rule signature was detected in the inspected firewall rules.") }
	paths, pathWarnings := inspectConfiguredEgressPaths(ctx)
	r.EgressPaths = paths
	r.Warnings = append(r.Warnings, pathWarnings...)
	topology, topologyWarnings := inspectNetworkTunnelTopology(ctx)
	r.TunnelTopology = topology
	r.Warnings = append(r.Warnings, topologyWarnings...)
	tunnelHealth, tunnelHealthWarnings := inspectNetworkTunnelHealth(topology)
	r.TunnelHealth = tunnelHealth
	r.Warnings = append(r.Warnings, tunnelHealthWarnings...)
	r.Correlations = correlateNetworkPath(r.PolicyRules, r.Routes, r.Firewall, r.TunnelTopology)
	r.Correlations = append(r.Correlations, correlateNetworkFirewallMarkOrder(r.PolicyRules, r.Firewall)...)
	r.Correlations = append(r.Correlations, analyzeNetworkConflicts(r.PolicyRules, r.Routes, r.TunnelTopology)...)
	if len(r.Warnings)==0 { r.Status="inspected" }
	return r,nil
}

const networkCommandOutputLimit = 2 * 1024 * 1024

var errNetworkCommandOutputLimit = errors.New("inspection output exceeds limit")

type boundedNetworkOutput struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *boundedNetworkOutput) Write(p []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.exceeded = true
		return 0, errNetworkCommandOutputLimit
	}
	if len(p) > remaining {
		_, _ = b.Buffer.Write(p[:remaining])
		b.exceeded = true
		return remaining, errNetworkCommandOutputLimit
	}
	return b.Buffer.Write(p)
}

func readNetworkCommand(ctx context.Context, name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	output := &boundedNetworkOutput{limit: networkCommandOutputLimit}
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); output.exceeded {
		return "", errNetworkCommandOutputLimit
	} else if err != nil {
		return "", err
	}
	return output.String(), nil
}

func parseNetworkPolicyRules(raw string) ([]NetworkPathRule,error) {
	var rows []map[string]any
	if err:=json.Unmarshal([]byte(raw),&rows); err!=nil { return nil,err }
	out:=make([]NetworkPathRule,0,len(rows))
	for _,m:=range rows {
		x:=NetworkPathRule{Priority:networkValue(m["priority"]),From:networkValue(m["src"]),To:networkValue(m["dst"]),FirewallMark:networkValue(m["fwmark"]),Table:networkValue(m["table"]),Action:networkValue(m["action"])}
		if x.Priority=="0" && x.Table=="unspec" { continue }
		out=append(out,x)
	}
	return out,nil
}
func parseNetworkRoutes(raw string) ([]NetworkPathRoute,error) {
	var rows []map[string]any
	if err:=json.Unmarshal([]byte(raw),&rows); err!=nil { return nil,err }
	out:=make([]NetworkPathRoute,0,len(rows))
	for _,m:=range rows {
		x:=NetworkPathRoute{Destination:networkValue(m["dst"]),Device:networkValue(m["dev"]),Gateway:networkValue(m["gateway"]),Table:networkValue(m["table"]),RouteType:networkValue(m["type"])}
		if x.Destination=="" { x.Destination="default" }
		out=append(out,x)
	}
	return out,nil
}
func networkValue(v any) string {
	switch x:=v.(type) { case nil:return ""; case string:return x; case float64:return fmt.Sprintf("%.0f",x); default:return fmt.Sprint(x) }
}
var networkFirewallAssignmentPattern = regexp.MustCompile(`(?i)(?:--(?:set-xmark|set-mark|tproxy-mark)|(?:meta|ct)\s+mark\s+set)\s+((?:0x[0-9a-f]+|[0-9]+)(?:/(?:0x[0-9a-f]+|[0-9]+))?)`)
var networkFirewallMatchPattern = regexp.MustCompile(`(?i)--mark\s+((?:0x[0-9a-f]+|[0-9]+)(?:/(?:0x[0-9a-f]+|[0-9]+))?)`)

func networkJSONMarkSelector(value any) bool {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			if key == "meta" || key == "ct" {
				if fields, ok := child.(map[string]any); ok && networkValue(fields["key"]) == "mark" { return true }
			}
			if networkJSONMarkSelector(child) { return true }
		}
	case []any:
		for _, child := range item { if networkJSONMarkSelector(child) { return true } }
	}
	return false
}

func networkJSONMarkScalar(value any) (string, bool) {
	switch item := value.(type) {
	case json.Number: return item.String(), true
	case string: if item != "" { return item, true }
	}
	return "", false
}

func extractNetworkNFTMarkEvidence(raw string) (assignments, matches []string) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var root any
	if decoder.Decode(&root) != nil { return nil, nil }
	var walk func(any)
	walk = func(value any) {
		switch item := value.(type) {
		case map[string]any:
			if expression, ok := item["mangle"].(map[string]any); ok && networkJSONMarkSelector(expression["key"]) {
				if mark, ok := networkJSONMarkScalar(expression["value"]); ok { assignments = append(assignments, mark) }
			}
			if expression, ok := item["match"].(map[string]any); ok && networkJSONMarkSelector(expression["left"]) {
				if mark, ok := networkJSONMarkScalar(expression["right"]); ok { matches = append(matches, mark) }
			}
			for _, child := range item { walk(child) }
		case []any:
			for _, child := range item { walk(child) }
		}
	}
	walk(root)
	return uniqueNetworkStrings(assignments), uniqueNetworkStrings(matches)
}

func extractNetworkFirewallMarkEvidence(raw, backend string) (assignments, matches []string) {
	if backend == "nftables" {
		return extractNetworkNFTMarkEvidence(raw)
	}
	for _, found := range networkFirewallAssignmentPattern.FindAllStringSubmatch(raw, -1) {
		if len(found) > 1 && found[1] != "" { assignments = append(assignments, strings.ToLower(found[1])) }
	}
	for _, found := range networkFirewallMatchPattern.FindAllStringSubmatch(raw, -1) {
		if len(found) > 1 && found[1] != "" { matches = append(matches, strings.ToLower(found[1])) }
	}
	return uniqueNetworkStrings(assignments), uniqueNetworkStrings(matches)
}

func extractNetworkFirewallMarks(raw string) []string {
	assignments, matches := extractNetworkFirewallMarkEvidence(raw, "iptables")
	return uniqueNetworkStrings(append(assignments, matches...))
}

func summarizeNetworkFirewall(raw, backend string) NetworkPathFirewall {
	assignments, matches := extractNetworkFirewallMarkEvidence(raw, backend)
	f:=NetworkPathFirewall{Backend:backend, MarkAssignments:assignments, MarkMatches:matches, MarkEvidence:extractNetworkFirewallMarkProvenance(raw, backend), MarkValues:uniqueNetworkStrings(append(append([]string{}, assignments...), matches...))}
	lower:=strings.ToLower(raw)
	if strings.Contains(lower,"tproxy") { f.TProxyRules=strings.Count(lower,"tproxy") }
	for _,token:=range []string{"dnat","snat","masquerade","redirect"} { f.NATRules+=strings.Count(lower,token) }
	for _,token:=range []string{"fwmark","meta mark","ct mark","mark set","--set-mark"} { f.MarkRules+=strings.Count(lower,token) }
	if backend=="iptables" {
		for _,line:=range strings.Split(raw,"\n") { if strings.HasPrefix(line,":") { f.Chains++ } }
	} else {
		f.Chains=strings.Count(lower,"\"chain\"")
	}
	return f
}
