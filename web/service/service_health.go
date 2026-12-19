package service

import (
	"context"
	"os"
	"time"
)

// serviceHealthStartedAt approximates this panel process' start time. It is
// initialized when the service package is loaded during panel startup.
var serviceHealthStartedAt = time.Now()

// ServiceHealthReport is a read-only snapshot of the panel process and managed
// backend cores. It intentionally excludes command lines, environment and secrets.
type ServiceHealthReport struct {
	GeneratedAtUTC time.Time    `json:"generatedAtUtc"`
	Status         string       `json:"status"`
	Panel          PanelRuntime `json:"panel"`
	Cores          []CoreStatus `json:"cores"`
	Summary        HealthSummary `json:"summary"`
	Warnings       []string     `json:"warnings"`
}

type PanelRuntime struct {
	State        string `json:"state"`
	PID          int    `json:"pid"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
}

type HealthSummary struct {
	Running      int `json:"running"`
	Idle         int `json:"idle"`
	Stopped      int `json:"stopped"`
	Errors       int `json:"errors"`
	NotInstalled int `json:"notInstalled"`
}

// ServiceHealthService collects in-process core state and panel runtime metadata.
// It does not invoke service-control commands or alter any host state.
type ServiceHealthService struct{}

func (ServiceHealthService) Run(ctx context.Context) (*ServiceHealthReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report := &ServiceHealthReport{
		GeneratedAtUTC: time.Now().UTC(),
		Status: "healthy",
		Panel: PanelRuntime{State: "running", PID: os.Getpid(), UptimeSeconds: int64(time.Since(serviceHealthStartedAt).Seconds())},
		Warnings: []string{},
	}
	report.Cores = (&CoreService{}).GetCoresStatus()
	report.Summary = summarizeCoreHealth(report.Cores)
	if report.Summary.Errors > 0 || report.Summary.Stopped > 0 {
		report.Status = "attention"
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report, nil
}

func summarizeCoreHealth(cores []CoreStatus) HealthSummary {
	var summary HealthSummary
	for _, core := range cores {
		switch core.State {
		case CoreRunning:
			summary.Running++
		case CoreIdle:
			summary.Idle++
		case CoreStopped:
			summary.Stopped++
		case CoreError:
			summary.Errors++
		case CoreNotInstalled:
			summary.NotInstalled++
		}
	}
	return summary
}
