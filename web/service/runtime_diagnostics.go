package service

import (
	"context"
	"time"
)

// RuntimeDiagnostic is a safe, actionable interpretation of a managed core's
// current state. It deliberately excludes raw daemon output and configuration.
type RuntimeDiagnostic struct {
	Core           string    `json:"core"`
	Code           string    `json:"code"`
	Severity       string    `json:"severity"`
	Summary        string    `json:"summary"`
	Recommendation string    `json:"recommendation"`
	ObservedAtUTC  time.Time `json:"observedAtUtc"`
}

type RuntimeDiagnosticsReport struct {
	GeneratedAtUTC time.Time             `json:"generatedAtUtc"`
	Status         string                `json:"status"`
	Summary        RuntimeDiagnosticsSummary `json:"summary"`
	Diagnostics    []RuntimeDiagnostic   `json:"diagnostics"`
}

type RuntimeDiagnosticsSummary struct {
	Checked  int `json:"checked"`
	Healthy  int `json:"healthy"`
	Warnings int `json:"warnings"`
	Critical int `json:"critical"`
	Info     int `json:"info"`
}

// RuntimeDiagnosticsService performs read-only interpretation of the existing
// in-process core snapshot. It does not read raw logs or run service controls.
type RuntimeDiagnosticsService struct{}

func (RuntimeDiagnosticsService) Run(ctx context.Context) (*RuntimeDiagnosticsReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cores := (&CoreService{}).GetCoresStatus()
	report := &RuntimeDiagnosticsReport{
		GeneratedAtUTC: now,
		Status: "healthy",
		Diagnostics: make([]RuntimeDiagnostic, 0, len(cores)),
	}
	for _, core := range cores {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item, ok := diagnoseCoreRuntime(core, now)
		if !ok {
			report.Summary.Healthy++
			continue
		}
		report.Diagnostics = append(report.Diagnostics, item)
		switch item.Severity {
		case "critical":
			report.Summary.Critical++
		case "warning":
			report.Summary.Warnings++
		default:
			report.Summary.Info++
		}
	}
	report.Summary.Checked = len(cores)
	if report.Summary.Critical > 0 {
		report.Status = "critical"
	} else if report.Summary.Warnings > 0 {
		report.Status = "attention"
	}
	return report, nil
}

func diagnoseCoreRuntime(core CoreStatus, observed time.Time) (RuntimeDiagnostic, bool) {
	item := RuntimeDiagnostic{Core: core.Name, ObservedAtUTC: observed}
	switch core.State {
	case CoreRunning:
		return RuntimeDiagnostic{}, false
	case CoreError:
		item.Code = "core_runtime_error"
		item.Severity = "critical"
		item.Summary = "The core reports a runtime error."
		item.Recommendation = "Open the core's native status and logs, verify its configuration and dependencies, then decide whether a manual restart is appropriate."
	case CoreStopped:
		if core.Inbounds == 0 {
			item.Code = "core_stopped_without_inbounds"
			item.Severity = "info"
			item.Summary = "The core is stopped and has no configured inbounds."
			item.Recommendation = "No action is required unless this core is expected to serve traffic."
		} else {
			item.Code = "core_stopped_with_inbounds"
			item.Severity = "warning"
			item.Summary = "The core is stopped while configured inbounds exist."
			item.Recommendation = "Review the core status, listener configuration and dependencies; start or restart it only after confirming the cause."
		}
	case CoreIdle:
		item.Code = "core_idle"
		item.Severity = "info"
		item.Summary = "The core is installed but currently has no configured inbounds."
		item.Recommendation = "No action is required unless this core is expected to serve traffic."
	case CoreNotInstalled:
		item.Code = "core_not_installed"
		item.Severity = "info"
		item.Summary = "The core is not installed or provisioned on this host."
		item.Recommendation = "Install it from Core Settings only if you intend to use this protocol."
	default:
		item.Code = "core_state_unknown"
		item.Severity = "warning"
		item.Summary = "The core returned an unrecognized runtime state."
		item.Recommendation = "Refresh the status and inspect the core's native status page."
	}
	return item, true
}
