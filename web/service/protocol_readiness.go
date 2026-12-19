package service

import (
	"context"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type InboundReadinessItem struct {
	InboundID int `json:"inboundId"`
	Tag string `json:"tag"`
	Protocol string `json:"protocol"`
	Port int `json:"port"`
	Status string `json:"status"`
	Severity string `json:"severity"`
	Findings []string `json:"findings"`
}

type InboundReadinessSummary struct {
	Checked int `json:"checked"`
	Ready int `json:"ready"`
	Attention int `json:"attention"`
	Blocked int `json:"blocked"`
}

type ProtocolReadinessReport struct {
	GeneratedAtUTC time.Time `json:"generatedAtUtc"`
	Status string `json:"status"`
	Summary InboundReadinessSummary `json:"summary"`
	Inbounds []InboundReadinessItem `json:"inbounds"`
	Notes []string `json:"notes"`
}

type ProtocolReadinessService struct{}

func (ProtocolReadinessService) Run(ctx context.Context) (*ProtocolReadinessReport, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	var inbounds []model.Inbound
	if err := database.GetDB().WithContext(ctx).Where("enable = ?", true).Find(&inbounds).Error; err != nil { return nil, err }
	deep, err := RunDeepVPSAudit(ctx)
	if err != nil { return nil, err }
	deps, err := (DependencyDiagnosticsService{}).Run(ctx)
	if err != nil { return nil, err }
	cores := (&CoreService{}).GetCoresStatus()
	coreStates := make(map[string]CoreState, len(cores))
	for _, core := range cores { coreStates[core.Name] = core.State }
	depMissing := map[string][]string{}
	for _, check := range deps.Checks {
		if check.Required && !check.Available { depMissing[check.Core] = append(depMissing[check.Core], check.Name+" ("+check.Kind+")") }
	}
	listeners := map[int]DeepAuditInboundCheck{}
	for _, check := range deep.InboundChecks { listeners[check.InboundID] = check }
	tlsChecks := map[int][]DeepAuditTLSCheck{}
	for _, check := range deep.TLSChecks { tlsChecks[check.InboundID] = append(tlsChecks[check.InboundID], check) }
	report := &ProtocolReadinessReport{
		GeneratedAtUTC: time.Now().UTC(), Status: "ready",
		Inbounds: make([]InboundReadinessItem, 0, len(inbounds)),
		Notes: []string{
			"Readiness is a server-side snapshot, not an external client connectivity test.",
			"Socket presence does not prove listener ownership or protocol handshake success.",
			"TLS checks validate configured certificate/key files, not public trust chains, hostname matching or the certificate currently served on the network.",
		},
	}
	for _, inbound := range inbounds {
		if err := ctx.Err(); err != nil { return nil, err }
		core := coreForInboundProtocol(string(inbound.Protocol))
		item := InboundReadinessItem{InboundID: inbound.Id, Tag: inbound.Tag, Protocol: string(inbound.Protocol), Port: inbound.Port, Status: "ready", Severity: "ok", Findings: []string{}}
		if state, ok := coreStates[core]; ok {
			switch state {
			case CoreRunning:
			case CoreError:
				item.Findings = append(item.Findings, "Serving core reports a runtime error.")
				item.Severity = "critical"
			case CoreStopped:
				item.Findings = append(item.Findings, "Serving core is stopped.")
				item.Severity = "critical"
			case CoreNotInstalled:
				item.Findings = append(item.Findings, "Serving core is not installed.")
				item.Severity = "critical"
			case CoreIdle:
				item.Findings = append(item.Findings, "Serving core is idle.")
				item.Severity = "warning"
			default:
				item.Findings = append(item.Findings, "Serving core state is unknown.")
				item.Severity = "warning"
			}
		} else {
			item.Findings = append(item.Findings, "No core status is available for this protocol.")
			item.Severity = "warning"
		}
		for _, missing := range depMissing[core] {
			item.Findings = append(item.Findings, "Missing required dependency: "+missing)
			item.Severity = "critical"
		}
		if listener, ok := listeners[inbound.Id]; ok && !listener.Listening {
			item.Findings = append(item.Findings, "Configured "+listener.Transport+" listener was not detected in kernel socket tables.")
			if item.Severity != "critical" { item.Severity = "warning" }
		}
		for _, tls := range tlsChecks[inbound.Id] {
			if tls.Status != "valid" {
				item.Findings = append(item.Findings, "TLS certificate check: "+tls.Status+".")
				if tls.Status == "invalid" || tls.Status == "expired" { item.Severity = "critical" } else if item.Severity != "critical" { item.Severity = "warning" }
			}
		}
		switch item.Severity {
		case "critical":
			item.Status = "blocked"
			report.Summary.Blocked++
		case "warning":
			item.Status = "attention"
			report.Summary.Attention++
		default:
			report.Summary.Ready++
		}
		report.Summary.Checked++
		report.Inbounds = append(report.Inbounds, item)
	}
	if report.Summary.Blocked > 0 { report.Status = "critical" } else if report.Summary.Attention > 0 { report.Status = "attention" }
	return report, nil
}

func coreForInboundProtocol(protocol string) string {
	switch protocol {
	case "l2tp": return "l2tp"
	case "pptp": return "pptp"
	case "openvpn": return "openvpn"
	case "openconnect": return "openconnect"
	case "sstp": return "sstp"
	case "ikev2": return "ikev2"
	case "wg-c", "wireguard": return "wgc"
	case "awg": return "awg"
	case "gre": return "gre"
	case "mtproto": return "mtproto"
	case "ssh": return "ssh"
	default: return "xray"
	}
}
