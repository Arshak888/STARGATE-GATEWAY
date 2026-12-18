package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	filternet "github.com/mhsanaei/3x-ui/v2/internal/diagnostics/filternet"
)

var (
	ErrDiagnosticsBusy = errors.New("a diagnostics run is already active")
	diagnosticsRunGate = make(chan struct{}, 1)
)

// DiagnosticsResult is an in-memory, redacted result. HTML is rendered from the
// same report and is never written to disk.
type DiagnosticsResult struct {
	Report *filternet.Report
	HTML   []byte
}

// DiagnosticsService runs the vendored FilterNet probes inside the Gateway process.
type DiagnosticsService struct{}

// diagnosticsOptions is intentionally closed over server-controlled settings:
// callers cannot choose output paths, interfaces, source IPs, URLs or cache paths.
func diagnosticsOptions(includeSpeedtest bool) (filternet.Options, error) {
	region, err := json.Marshal(filternet.DefaultGlobalRegionConfig())
	if err != nil {
		return filternet.Options{}, err
	}
	return filternet.Options{
		Region:            "global",
		RegionConfigJSON:  region,
		RedactIP:          true,
		Quick:             !includeSpeedtest,
		SkipSpeedtest:     !includeSpeedtest,
		SpeedtestDuration: 2500 * time.Millisecond,
	}, nil
}

func (s *DiagnosticsService) Run(ctx context.Context, includeSpeedtest bool) (*DiagnosticsResult, error) {
	select {
	case diagnosticsRunGate <- struct{}{}:
		defer func() { <-diagnosticsRunGate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
		return nil, ErrDiagnosticsBusy
	}

	opts, err := diagnosticsOptions(includeSpeedtest)
	if err != nil {
		return nil, err
	}
	report, err := filternet.Run(ctx, opts)
	if err != nil {
		return nil, err
	}
	html, err := filternet.RenderHTMLBytes(report)
	if err != nil {
		return nil, err
	}
	return &DiagnosticsResult{Report: report, HTML: html}, nil
}
