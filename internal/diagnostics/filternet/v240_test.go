package filternet

import "testing"

func TestV240DynamicDoHFallback(t *testing.T) {
	rep := &Report{
		Protocols: ProtocolSuite{
			DoHIP1111:  DoHCheckResult{OK: false, Err: "TIMEOUT"},
			DoHIP1111H2: DoHCheckResult{OK: false, Err: "TIMEOUT"},
			DoHIP9999:  DoHCheckResult{OK: true, HTTPCode: 200},
			DoHIP8888:  DoHCheckResult{OK: true, HTTPCode: 200},
		},
	}
	got := BuildDiagnosisSummary(rep)
	if !got.BareIPDoHWorks {
		t.Fatal("expected a working bare-IP DoH endpoint")
	}
	if got.RecommendedDNS != "https://9.9.9.9/dns-query" {
		t.Fatalf("unexpected DNS recommendation: %s", got.RecommendedDNS)
	}
	if got.Cloudflare1111H1Broken {
		t.Fatal("HTTP/2 fallback must not be reported when both Cloudflare probes fail")
	}
}

func TestV240FastlySixPOPVerdict(t *testing.T) {
	rep := &Report{Fastly: map[string]FastlyResult{
		"151.101.18.132_full":  {Stalled: true},
		"151.101.130.132_full": {Stalled: true},
		"151.101.66.132_full":  {Stalled: true},
		"146.75.118.132_full":  {Stalled: true},
		"151.101.2.132_full":   {Stalled: true},
		"151.101.194.132_full": {Stalled: true},
	}}
	got := BuildDiagnosisSummary(rep)
	if !got.FastlyAllStalled || got.FastlyStalledCount != 6 || got.FastlyHealthyPOP != "" {
		t.Fatalf("unexpected six-POP verdict: %+v", got)
	}
}

func TestV240InternationalSingleStreamRatio(t *testing.T) {
	rep := &Report{Speedtest: SpeedtestReport{
		International: SpeedtestSide{OK: true, SingleStreamMbps: 12, MultiStreamMbps: 30, MultiStreamCount: 4},
	}}
	got := BuildDiagnosisSummary(rep)
	if got.IntlSingleStreamRatio != 0.4 {
		t.Fatalf("unexpected single-stream ratio: %.2f", got.IntlSingleStreamRatio)
	}
}
