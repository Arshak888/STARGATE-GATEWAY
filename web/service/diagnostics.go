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

func (s *DiagnosticsService) Run(ctx context.Context, includeSpeedtest bool) (*DiagnosticsResult, error) {
	select {
	case diagnosticsRunGate <- struct{}{}:
		defer func() { <-diagnosticsRunGate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
		return nil, ErrDiagnosticsBusy
	}

	region, err := json.Marshal(filternet.DefaultGlobalRegionConfig())
	if err != nil {
		return nil, err
	}

	opts := filternet.Options{
		Region:            "global",
		RegionConfigJSON:  region, // Inline config prevents FilterNet's region cache file writes.
		RedactIP:          true,
		Quick:             !includeSpeedtest,
		SkipSpeedtest:     !includeSpeedtest,
		SpeedtestDuration: 2500 * time.Millisecond,
		// OutputHTMLPath, OutputJSONPath and WriteHTML deliberately remain empty/false.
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
