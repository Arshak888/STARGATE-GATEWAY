package filternet

import (
	"fmt"
	"strings"
)

type DiagnosisSummary struct {
	RootCauseVerdict     string   `json:"root_cause_verdict"`
	HealthScore          int      `json:"health_score"`
	CensorshipSeverity   string   `json:"censorship_severity"`
	DNSSpoofed           bool     `json:"dns_spoofed"`
	HTTPSRRStripped      bool     `json:"https_rr_stripped"`
	DoTBlocked           bool     `json:"dot_blocked"`
	QUICBlocked          bool     `json:"quic_blocked"`
	DomainDoHBlocked     bool     `json:"domain_doh_blocked"`
	BareIPDoHWorks         bool     `json:"bare_ip_doh_works"`
	SNIResetConfirmed      bool     `json:"sni_reset_confirmed"`
	InlineHTTP302Injected  bool     `json:"inline_http302_injected"`
	TCP53CleanFallback     bool     `json:"tcp53_clean_fallback"`
	AltPortsBlocked        bool     `json:"alt_ports_blocked"`
	BestEvasionMethod      string   `json:"best_evasion_method"`
	FastlyStalledCount   int      `json:"fastly_stalled_count"`
	FastlyHealthyPOP     string   `json:"fastly_healthy_pop"`
	CloudBlockedCount    int      `json:"cloud_blocked_count"`
	CloudTotalCount      int      `json:"cloud_total_count"`
	RecommendedProtocols []string `json:"recommended_protocols"`
	RecommendedFragment  string   `json:"recommended_fragment"`
	RecommendedDNS       string   `json:"recommended_dns"`
	HeadlineFA           string   `json:"headline_fa"`
	HeadlineEN           string   `json:"headline_en"`
	FindingsFA           []string `json:"findings_fa"`
	FindingsEN           []string `json:"findings_en"`
}

func BuildDiagnosisSummary(rep *Report) DiagnosisSummary {
	sum := DiagnosisSummary{
		HealthScore:          100,
		CensorshipSeverity:   "LOW",
		RootCauseVerdict:     "CLEAN_UNFILTERED_CONNECTION",
		BestEvasionMethod:    "none_needed",
		RecommendedProtocols: []string{"vless-reality-vision", "hysteria2", "wireguard"},
		RecommendedFragment:  "none",
		RecommendedDNS:       "https://1.1.1.1/dns-query",
	}

	for key, r := range rep.DNS {
		if strings.HasPrefix(r.Verdict, "SINKHOLE") || strings.HasPrefix(r.Verdict, "FORCED_SAFESEARCH") || strings.HasPrefix(r.Verdict, "PRIVATE_HIJACK") {
			sum.DNSSpoofed = true
		}
		if strings.Contains(key, "https_rr") && strings.Contains(r.Verdict, "STRIPPED") {
			sum.HTTPSRRStripped = true
		}
	}

	p := rep.Protocols
	sum.DoTBlocked = !p.DoT1111.TLSOK && !p.DoTAdGuard.TLSOK
	sum.QUICBlocked = !p.QUICCF443.OK && !p.DoQAdGuard853.OK && p.PortQuiz443.OK
	sum.DomainDoHBlocked = !p.DoHDomainCF.OK && !p.DoHDomainGoogle.OK
	sum.BareIPDoHWorks = p.DoHIP1111.OK
	if sum.DNSSpoofed {
		if t53, ok := rep.DNS["tcp53_1111_x"]; ok && strings.HasPrefix(t53.Verdict, "OK") {
			sum.TCP53CleanFallback = true
		}
	}
	if p.PortQuiz443.OK && (!p.PortQuiz8443.OK || !p.PortQuiz2083.OK || !p.PortQuiz51820.OK) {
		sum.AltPortsBlocked = true
	}

	d := rep.DPI
	if d != nil {
		if !d["synthetic_hetzner_404"].OK && d["synthetic_hetzner_ctrl"].OK {
			sum.SNIResetConfirmed = true
		}
		for _, dr := range d {
			if strings.HasPrefix(dr.Outcome, "RAW_HTTP_") {
				sum.InlineHTTP302Injected = true
				break
			}
		}
		if !d["x_normal"].OK {
			if d["x_split_2b"].OK && !d["x_rec_split_2"].OK && !d["x_rec_split_5"].OK {
				sum.BestEvasionMethod = "tcp_split_2b"
				sum.RecommendedFragment = "tlshello,2-10,1-3"
			} else if d["x_rec_split_2"].OK || d["x_rec_split_5"].OK {
				sum.BestEvasionMethod = "tls_record_fragment"
				sum.RecommendedFragment = "tlshello,10-30,1-5"
			} else if d["x_split_2b"].OK {
				sum.BestEvasionMethod = "tcp_split_2b"
				sum.RecommendedFragment = "tlshello,2-10,1-3"
			} else {
				sum.BestEvasionMethod = "reality_xhttp_recommended"
				sum.RecommendedFragment = "tlshello,10-30,1-5"
			}
		}
	}

	for _, fk := range []string{"151.101.18.132_full", "151.101.130.132_full", "151.101.66.132_full", "146.75.118.132_full"} {
		if fr, ok := rep.Fastly[fk]; ok {
			if fr.Stalled {
				sum.FastlyStalledCount++
			} else if sum.FastlyHealthyPOP == "" {
				sum.FastlyHealthyPOP = strings.TrimSuffix(fk, "_full")
			}
		}
	}

	for _, cr := range rep.Cloud {
		sum.CloudTotalCount++
		if !cr.OK {
			sum.CloudBlockedCount++
		}
	}

	penalty := 0
	if sum.DNSSpoofed {
		penalty += 18
	}
	if sum.HTTPSRRStripped {
		penalty += 7
	}
	if sum.DoTBlocked {
		penalty += 10
	}
	if sum.QUICBlocked {
		penalty += 15
	}
	if sum.DomainDoHBlocked {
		penalty += 10
	}
	if sum.SNIResetConfirmed {
		penalty += 20
	} else if sum.InlineHTTP302Injected {
		penalty += 20
	}
	if sum.AltPortsBlocked {
		penalty += 5
	}
	if sum.FastlyStalledCount > 0 {
		penalty += 10
	}
	if sum.CloudTotalCount > 0 && sum.CloudBlockedCount > 0 {
		penalty += 10
	}
	if penalty > 92 {
		penalty = 92
	}
	sum.HealthScore = 100 - penalty

	switch {
	case penalty >= 65:
		sum.CensorshipSeverity = "EXTREME"
	case penalty >= 40:
		sum.CensorshipSeverity = "HIGH"
	case penalty >= 15:
		sum.CensorshipSeverity = "MODERATE"
	default:
		sum.CensorshipSeverity = "LOW"
	}

	st := rep.Speedtest
	localRealLoss := st.LocalGateway.Target != "" &&
		((st.LocalGateway.LossPct >= 25 && st.LocalGateway.LossPct < 100) ||
			(st.LocalGateway.LossPct >= 25 && (st.DomesticTier.LossPct >= 15 || !st.DomesticTier.OK)))
	if localRealLoss {
		sum.RootCauseVerdict = "LOCAL_LINK_OR_SIGNAL_WEAK"
	} else if !st.DomesticTier.OK && st.DomesticTier.Sent > 0 && st.DomesticTier.LossPct >= 40 {
		sum.RootCauseVerdict = "DOMESTIC_BACKBONE_CONGESTED"
	} else if sum.DNSSpoofed || sum.SNIResetConfirmed || sum.InlineHTTP302Injected || sum.QUICBlocked || sum.FastlyStalledCount > 0 {
		sum.RootCauseVerdict = "ISP_CORE_FILTERING_CONFIRMED"
	} else if st.DownloadRatio >= 3.0 {
		sum.RootCauseVerdict = "INTERNATIONAL_THROTTLING_SEVERE"
	} else {
		sum.RootCauseVerdict = "CLEAN_UNFILTERED_CONNECTION"
	}

	if sum.QUICBlocked || sum.SNIResetConfirmed || sum.InlineHTTP302Injected {
		sum.RecommendedProtocols = []string{"vless-reality-xhttp", "vless-reality-vision", "vless-ws-cdn", "trojan-tls"}
	}

	if sum.RootCauseVerdict == "ISP_CORE_FILTERING_CONFIRMED" {
		sum.HeadlineEN = "Active ISP Core Censorship Confirmed (Not Your Antenna or Modem)"
		sum.HeadlineFA = "فیلترینگ فعال در هسته اپراتور تایید شد (مشکل از آنتن یا مودم شما نیست)"
	} else if sum.RootCauseVerdict == "LOCAL_LINK_OR_SIGNAL_WEAK" {
		sum.HeadlineEN = "Local Wi-Fi / Signal Loss Detected Before ISP Core"
		sum.HeadlineFA = "افت بسته در ارتباط داخلی بین دستگاه و مودم/آنتن مشاهده شد"
	} else if sum.RootCauseVerdict == "INTERNATIONAL_THROTTLING_SEVERE" {
		sum.HeadlineEN = "Domestic Network Fast While International Capacity Is Throttled"
		sum.HeadlineFA = "شبکه داخلی پرسرعت و سالم است اما پهنای باند بین‌الملل به‌شدت محدود شده"
	} else {
		sum.HeadlineEN = "No Heavy DPI or DNS Forgery Detected on Active Path"
		sum.HeadlineFA = "فیلترینگ سنگین یا مسمومیت DNS در مسیر فعلی مشاهده نشد"
	}

	if st.Domestic.OK || st.International.OK {
		domLabelEN := nonEmpty(rep.RegionLabelEN, "Domestic")
		domLabelFA := nonEmpty(rep.RegionLabelFA, "داخل کشور")
		domStreamsEN := fmt.Sprintf("%.2f Mbps", st.Domestic.DownloadMbps)
		domStreamsFA := fmt.Sprintf("%.2f Mbps", st.Domestic.DownloadMbps)
		if st.Domestic.SingleStreamMbps > 0 && st.Domestic.MultiStreamMbps > 0 {
			n := st.Domestic.MultiStreamCount
			if n <= 0 {
				n = 4
			}
			domStreamsEN = fmt.Sprintf("%.2f Mbps (1-conn %.2f / %d-conn %.2f)", st.Domestic.DownloadMbps, st.Domestic.SingleStreamMbps, n, st.Domestic.MultiStreamMbps)
			domStreamsFA = fmt.Sprintf("%.2f Mbps (تک‌کانکشن %.2f / %dکانکشن %.2f)", st.Domestic.DownloadMbps, st.Domestic.SingleStreamMbps, n, st.Domestic.MultiStreamMbps)
		}
		extStreamsEN := fmt.Sprintf("%.2f Mbps", st.International.DownloadMbps)
		extStreamsFA := fmt.Sprintf("%.2f Mbps", st.International.DownloadMbps)
		if st.International.SingleStreamMbps > 0 && st.International.MultiStreamMbps > 0 {
			n := st.International.MultiStreamCount
			if n <= 0 {
				n = 4
			}
			extStreamsEN = fmt.Sprintf("%.2f Mbps (1-conn %.2f / %d-conn %.2f)", st.International.DownloadMbps, st.International.SingleStreamMbps, n, st.International.MultiStreamMbps)
			extStreamsFA = fmt.Sprintf("%.2f Mbps (تک‌کانکشن %.2f / %dکانکشن %.2f)", st.International.DownloadMbps, st.International.SingleStreamMbps, n, st.International.MultiStreamMbps)
		}
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf(
			"Speed Comparison: Domestic (%s) %s achieved %s (p50 %.1f ms) vs International %s %s (p50 %.1f ms).",
			domLabelEN, st.Domestic.Provider, domStreamsEN, st.DomesticTier.MedianMs,
			st.International.Provider, extStreamsEN, st.ForeignTier.MedianMs,
		))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf(
			"مقایسه سرعت واقعی: دانلود داخل کشور (%s · %s) برابر %s با پینگ %.1f ms در برابر مسیر بین‌الملل (%s) برابر %s و پینگ %.1f ms.",
			domLabelFA, st.Domestic.Provider, domStreamsFA, st.DomesticTier.MedianMs,
			st.International.Provider, extStreamsFA, st.ForeignTier.MedianMs,
		))
	}
	if sum.DNSSpoofed {
		sum.FindingsEN = append(sum.FindingsEN, "Plaintext DNS (ports 53 & 5353) returned spoofed sinkhole/SafeSearch IPs. Use bare-IP DoH https://1.1.1.1/dns-query.")
		sum.FindingsFA = append(sum.FindingsFA, "درخواست‌های DNS عادی (پورت‌های 53 و 5353) با آی‌پی جعلی مسموم می‌شوند؛ از DoH مبتنی بر IP خالص (1.1.1.1) استفاده کنید.")
	}
	if sum.TCP53CleanFallback {
		sum.FindingsEN = append(sum.FindingsEN, "DNS over TCP/53 (1.1.1.1) returned clean unspoofed answers while UDP/53 was forged; pair bare-IP DoH with TCP/53 fallback.")
		sum.FindingsFA = append(sum.FindingsFA, "در حالی که UDP/53 مسموم شده، پرس‌وجوی TCP/53 روی 1.1.1.1 پاسخ واقعی برمی‌گرداند؛ در کنار DoH آی‌پی خالص، TCP/53 نیز سالم است.")
	}
	if sum.AltPortsBlocked {
		sum.FindingsEN = append(sum.FindingsEN, "Standard TCP/443 is open while alternate HTTPS/VPN ports (8443/2083/51820) are blocked; run tunnels on TCP port 443.")
		sum.FindingsFA = append(sum.FindingsFA, "پورت استاندارد TCP/443 باز است اما پورت‌های جایگزین (8443/2083/51820) مسدود هستند؛ تانل خود را فقط روی پورت TCP 443 تنظیم کنید.")
	}
	if sum.QUICBlocked {
		sum.FindingsEN = append(sum.FindingsEN, "QUIC / DoQ UDP ports (443 & 853) dropped 100% while TCP/443 remained open; prefer TCP Reality (Vision/XHTTP) over UDP/Hysteria2.")
		sum.FindingsFA = append(sum.FindingsFA, "ترافیک QUIC و DoQ روی UDP (پورت‌های 443 و 853) مسدود است در حالی که TCP/443 باز است؛ پروتکل‌های مبتنی بر TCP Reality ارجحیت دارند.")
	}
	if sum.InlineHTTP302Injected {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Middlebox injected fake HTTP 302 redirects directly inside TLS/443 streams; %s bypasses interception.", sum.BestEvasionMethod))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("سامانه DPI به‌جای ریست ساده، ریدایرکت جعلی HTTP 302 را مستقیماً داخل سوکت TLS پورت 443 تزریق می‌کند؛ روش %s از آن عبور می‌کند.", sum.BestEvasionMethod))
	}
	if sum.SNIResetConfirmed {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Dual-server synthetic 404 trap confirmed mid-path SNI interception; %s bypasses interception.", sum.BestEvasionMethod))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("آزمون دو-سروری SNI مصنوعی تزریق میان‌راه را تایید کرد؛ روش %s برای دور زدن موثر است.", sum.BestEvasionMethod))
	}
	if sum.FastlyStalledCount > 0 {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("%d Fastly POP(s) stalled mid-download (5.5 KB, ~41 KB or 128-256 KB thresholds, breaking apt/pip); healthy POP: %s.", sum.FastlyStalledCount, sum.FastlyHealthyPOP))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("%d سرور Fastly روی دانلود کامل (حد 5.5 KB، ~41 KB یا 128-256 KB) قفل می‌شوند که باعث خطای apt و pip است؛ نود سالم: %s.", sum.FastlyStalledCount, sum.FastlyHealthyPOP))
	}
	if sum.CloudBlockedCount > 0 {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("%d of %d cloud providers unreachable directly (e.g. Linode/DO/OVH blackholed); enable CDN fallback when hosting on affected ASNs.", sum.CloudBlockedCount, sum.CloudTotalCount))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("%d از %d دیتاسنتر ابری مسدود یا دچار تایم‌اوت هستند؛ برای سرورهای آسیب‌دیده حتماً از CDN یا رنج سالم استفاده کنید.", sum.CloudBlockedCount, sum.CloudTotalCount))
	}
	return sum
}
