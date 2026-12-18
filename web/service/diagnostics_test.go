package service

import (
	"encoding/json"
	"testing"

	filternet "github.com/mhsanaei/3x-ui/v2/internal/diagnostics/filternet"
)

func TestDiagnosticsOptionsAreServerControlledAndInMemory(t *testing.T) {
	for _, includeSpeedtest := range []bool{false, true} {
		opts, err := diagnosticsOptions(includeSpeedtest)
		if err != nil {
			t.Fatalf("diagnosticsOptions(%v): %v", includeSpeedtest, err)
		}
		if opts.OutputHTMLPath != "" || opts.OutputJSONPath != "" || opts.WriteHTML {
			t.Fatalf("diagnostics must not write report files: %+v", opts)
		}
		if !opts.RedactIP {
			t.Fatal("IP redaction must always be enabled")
		}
		if opts.Quick == includeSpeedtest || opts.SkipSpeedtest == includeSpeedtest {
			t.Fatalf("unexpected speedtest mode for includeSpeedtest=%v: %+v", includeSpeedtest, opts)
		}
		var region filternet.RegionConfig
		if err := json.Unmarshal(opts.RegionConfigJSON, &region); err != nil {
			t.Fatalf("invalid inline region config: %v", err)
		}
		if region.Region != "global" {
			t.Fatalf("unexpected region: %q", region.Region)
		}
		if opts.RegionConfigURL != "" || opts.CacheDir != "" || opts.InterfaceName != "" || opts.SourceIP != "" {
			t.Fatalf("request-independent network settings must remain server-controlled: %+v", opts)
		}
	}
}
