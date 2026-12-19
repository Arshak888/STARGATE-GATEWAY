package service

import (
	"testing"
	"time"
)

func TestDiagnoseCoreRuntimeStates(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name string
		core CoreStatus
		wantCode string
		wantSeverity string
		want bool
	}{
		{name: "running", core: CoreStatus{Name: "xray", State: CoreRunning}, want: false},
		{name: "stopped with inbound", core: CoreStatus{Name: "openvpn", State: CoreStopped, Inbounds: 2}, wantCode: "core_stopped_with_inbounds", wantSeverity: "warning", want: true},
		{name: "stopped empty", core: CoreStatus{Name: "openvpn", State: CoreStopped}, wantCode: "core_stopped_without_inbounds", wantSeverity: "info", want: true},
		{name: "error", core: CoreStatus{Name: "awg", State: CoreError, Detail: "private /secret/path"}, wantCode: "core_runtime_error", wantSeverity: "critical", want: true},
		{name: "idle", core: CoreStatus{Name: "l2tp", State: CoreIdle}, wantCode: "core_idle", wantSeverity: "info", want: true},
		{name: "not installed", core: CoreStatus{Name: "pptp", State: CoreNotInstalled}, wantCode: "core_not_installed", wantSeverity: "info", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := diagnoseCoreRuntime(tt.core, now)
			if ok != tt.want { t.Fatalf("diagnostic presence = %v, want %v", ok, tt.want) }
			if !ok { return }
			if got.Code != tt.wantCode || got.Severity != tt.wantSeverity {
				t.Fatalf("got code=%q severity=%q", got.Code, got.Severity)
			}
			if got.ObservedAtUTC != now { t.Fatal("observation timestamp not preserved") }
			if got.Summary == "" || got.Recommendation == "" { t.Fatal("diagnostic must include summary and recommendation") }
			if got.Summary == tt.core.Detail || got.Recommendation == tt.core.Detail {
				t.Fatal("raw core detail must not be exposed")
			}
		})
	}
}
