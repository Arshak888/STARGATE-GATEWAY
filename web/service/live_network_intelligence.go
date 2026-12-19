package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"sort"
	"sync"
	"time"
)

// LiveNetworkInterface contains only non-sensitive interface metadata.
type LiveNetworkInterface struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
	MTU  int    `json:"mtu"`
}

// LiveNetworkSnapshot is a redacted, in-memory network state sample.
type LiveNetworkSnapshot struct {
	GeneratedAtUTC time.Time                 `json:"generatedAtUtc"`
	Status         string                    `json:"status"`
	InterfaceCount int                       `json:"interfaceCount"`
	UpInterfaces   []string                  `json:"upInterfaces"`
	PolicyRuleCount int                      `json:"policyRuleCount"`
	RouteCount     int                       `json:"routeCount"`
	TunnelCount      int                       `json:"tunnelCount"`
	TunnelIssueCount int                       `json:"tunnelIssueCount"`
	TunnelHealth     []NetworkTunnelHealth     `json:"tunnelHealth"`
	WarningCount   int                       `json:"warningCount"`
	Changes        []string                  `json:"changes"`
	Correlations   []NetworkPathCorrelation  `json:"correlations"`
	Warnings       []string                  `json:"warnings"`
}

type liveNetworkState struct {
	interfaces string
	rules      string
	routes     string
	tunnels    string
	tunnelHealth string
}

type LiveNetworkIntelligenceService struct {
	mu          sync.RWMutex
	captureGate chan struct{}
	state       *liveNetworkState
	history     []LiveNetworkSnapshot
}

const LiveNetworkHistoryLimit = 24

var liveNetworkIntelligence = &LiveNetworkIntelligenceService{captureGate: make(chan struct{}, 1)}

// Capture collects a read-only network snapshot and retains a bounded history
// in process memory. It never writes host configuration or persists raw state.
func (s *LiveNetworkIntelligenceService) Capture(ctx context.Context) (*LiveNetworkSnapshot, error) {
	if s.captureGate != nil {
		select {
		case s.captureGate <- struct{}{}:
			defer func() { <-s.captureGate }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	report, err := (NetworkPathDiagnosticsService{}).Run(ctx)
	if err != nil {
		return nil, err
	}
	rawInterfaces, ifaceErr := net.Interfaces()
	interfaces := make([]LiveNetworkInterface, 0, len(rawInterfaces))
	for _, iface := range rawInterfaces {
		interfaces = append(interfaces, LiveNetworkInterface{
			Name: iface.Name,
			Up:   iface.Flags&net.FlagUp != 0,
			MTU:  iface.MTU,
		})
	}
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })

	now := time.Now().UTC()
	snapshot, state := buildLiveNetworkSnapshot(now, interfaces, report, ifaceErr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == nil {
		snapshot.Changes = []string{"Initial network baseline captured"}
	} else {
		snapshot.Changes = compareLiveNetworkState(s.state, state)
	}
	s.state = state
	s.history = appendLiveNetworkHistory(s.history, *snapshot)
	return snapshot, nil
}

// History returns a copy of the bounded in-memory snapshot history.
func (s *LiveNetworkIntelligenceService) History() []LiveNetworkSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LiveNetworkSnapshot, len(s.history))
	copy(out, s.history)
	for i := range out {
		out[i].UpInterfaces = append([]string(nil), out[i].UpInterfaces...)
		out[i].Changes = append([]string(nil), out[i].Changes...)
		out[i].Correlations = append([]NetworkPathCorrelation(nil), out[i].Correlations...)
		out[i].TunnelHealth = append([]NetworkTunnelHealth(nil), out[i].TunnelHealth...)
		out[i].Warnings = append([]string(nil), out[i].Warnings...)
	}
	return out
}

func appendLiveNetworkHistory(history []LiveNetworkSnapshot, snapshot LiveNetworkSnapshot) []LiveNetworkSnapshot {
	history = append(history, snapshot)
	if len(history) > LiveNetworkHistoryLimit {
		history = append([]LiveNetworkSnapshot(nil), history[len(history)-LiveNetworkHistoryLimit:]...)
	}
	return history
}

func CaptureLiveNetworkSnapshot(ctx context.Context) (*LiveNetworkSnapshot, error) {
	return liveNetworkIntelligence.Capture(ctx)
}

func GetLiveNetworkHistory() []LiveNetworkSnapshot {
	return liveNetworkIntelligence.History()
}

func buildLiveNetworkSnapshot(now time.Time, interfaces []LiveNetworkInterface, report *NetworkPathReport, ifaceErr error) (*LiveNetworkSnapshot, *liveNetworkState) {
	if report == nil {
		report = &NetworkPathReport{}
	}
	up := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.Up {
			up = append(up, iface.Name)
		}
	}
	warnings := append([]string(nil), report.Warnings...)
	if ifaceErr != nil {
		warnings = append(warnings, "Network interface metadata could not be collected.")
	}
	status := report.Status
	if status == "" {
		status = "partial"
	}
	tunnelIssues := 0
	for _, tunnel := range report.TunnelHealth {
		switch tunnel.Status {
		case "ready", "disabled", "dependency-only":
		default:
			tunnelIssues++
		}
	}
	snapshot := &LiveNetworkSnapshot{
		GeneratedAtUTC:  now,
		Status:          status,
		InterfaceCount:  len(interfaces),
		UpInterfaces:    up,
		PolicyRuleCount: len(report.PolicyRules),
		RouteCount:      len(report.Routes),
		TunnelCount:     len(report.TunnelTopology),
		TunnelIssueCount: tunnelIssues,
		TunnelHealth:    append([]NetworkTunnelHealth(nil), report.TunnelHealth...),
		WarningCount:    len(warnings),
		Correlations:    append([]NetworkPathCorrelation(nil), report.Correlations...),
		Warnings:        warnings,
	}
	state := &liveNetworkState{
		interfaces: hashLiveNetworkValue(interfaces),
		rules:        hashCanonicalNetworkRules(report.PolicyRules),
		routes:       hashCanonicalNetworkRoutes(report.Routes),
		tunnels:      hashLiveNetworkValue(report.TunnelTopology),
		tunnelHealth: hashLiveNetworkValue(report.TunnelHealth),
	}
	return snapshot, state
}

func compareLiveNetworkState(previous, current *liveNetworkState) []string {
	if previous == nil || current == nil {
		return []string{"Network baseline unavailable"}
	}
	changes := make([]string, 0, 5)
	if previous.interfaces != current.interfaces {
		changes = append(changes, "Network interfaces changed")
	}
	if previous.rules != current.rules {
		changes = append(changes, "Policy-routing rules changed")
	}
	if previous.routes != current.routes {
		changes = append(changes, "Routing tables changed")
	}
	if previous.tunnels != current.tunnels {
		changes = append(changes, "Configured tunnel topology changed")
	}
	if previous.tunnelHealth != current.tunnelHealth {
		changes = append(changes, "Live tunnel carrier health changed")
	}
	if len(changes) == 0 {
		changes = append(changes, "No structural network changes detected")
	}
	return changes
}

func hashLiveNetworkValue(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hashCanonicalNetworkRules(values []NetworkPathRule) string {
	canonical := append([]NetworkPathRule(nil), values...)
	sort.Slice(canonical, func(i, j int) bool {
		a, b := canonical[i], canonical[j]
		if a.Priority != b.Priority { return a.Priority < b.Priority }
		if a.From != b.From { return a.From < b.From }
		if a.To != b.To { return a.To < b.To }
		if a.FirewallMark != b.FirewallMark { return a.FirewallMark < b.FirewallMark }
		if a.Table != b.Table { return a.Table < b.Table }
		return a.Action < b.Action
	})
	return hashLiveNetworkValue(canonical)
}

func hashCanonicalNetworkRoutes(values []NetworkPathRoute) string {
	canonical := append([]NetworkPathRoute(nil), values...)
	sort.Slice(canonical, func(i, j int) bool {
		a, b := canonical[i], canonical[j]
		if a.Table != b.Table { return a.Table < b.Table }
		if a.Destination != b.Destination { return a.Destination < b.Destination }
		if a.Device != b.Device { return a.Device < b.Device }
		if a.Gateway != b.Gateway { return a.Gateway < b.Gateway }
		return a.RouteType < b.RouteType
	})
	return hashLiveNetworkValue(canonical)
}
