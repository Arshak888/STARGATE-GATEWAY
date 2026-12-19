package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type DeepAuditTLSCheck struct {
	InboundID int `json:"inboundId"`
	Tag string `json:"tag"`
	Certificate string `json:"certificate"`
	Status string `json:"status"`
	NotAfter time.Time `json:"notAfter,omitempty"`
	DaysRemaining int `json:"daysRemaining,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type DeepAuditInboundCheck struct {
	InboundID int `json:"inboundId"`
	Tag string `json:"tag"`
	Protocol string `json:"protocol"`
	Port int `json:"port"`
	Enabled bool `json:"enabled"`
	Listening bool `json:"listening"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type DeepVPSAuditReport struct {
	GeneratedAtUTC time.Time `json:"generatedAtUtc"`
	TLSChecks []DeepAuditTLSCheck `json:"tlsChecks"`
	InboundChecks []DeepAuditInboundCheck `json:"inboundChecks"`
	PortConflicts []string `json:"portConflicts"`
	Warnings []string `json:"warnings"`
}

// RunDeepVPSAudit compares saved Xray inbounds with kernel socket tables and
// validates configured TLS certificate/key pairs. It never changes host state.
func RunDeepVPSAudit(ctx context.Context) (*DeepVPSAuditReport, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	report := &DeepVPSAuditReport{GeneratedAtUTC: time.Now().UTC(), TLSChecks: []DeepAuditTLSCheck{}, InboundChecks: []DeepAuditInboundCheck{}, PortConflicts: []string{}, Warnings: []string{}}
	if runtime.GOOS != "linux" { report.Warnings = append(report.Warnings, "Socket-listener comparison is only available on Linux.") }
	tcpPorts := map[int]bool{}
	if runtime.GOOS == "linux" {
		for _, p := range readAuditListenPorts("/proc/net/tcp", true) { tcpPorts[p] = true }
		for _, p := range readAuditListenPorts("/proc/net/tcp6", true) { tcpPorts[p] = true }
	}
	var inbounds []model.Inbound
	if err := database.GetDB().WithContext(ctx).Find(&inbounds).Error; err != nil { return nil, fmt.Errorf("load inbound records: %w", err) }
	owners := map[int][]string{}
	for _, in := range inbounds {
		if err := ctx.Err(); err != nil { return nil, err }
		if !in.Enable || in.Port < 1 || in.Port > 65535 { continue }
		label := in.Tag
		if label == "" { label = fmt.Sprintf("inbound-%d", in.Id) }
		owners[in.Port] = append(owners[in.Port], label)
		check := DeepAuditInboundCheck{InboundID:in.Id, Tag:in.Tag, Protocol:string(in.Protocol), Port:in.Port, Enabled:true, Listening:tcpPorts[in.Port], Status:"listening"}
		if !check.Listening {
			check.Status = "not-detected"
			check.Detail = "The configured TCP port was not found in the kernel TCP LISTEN table. UDP and non-kernel-managed listeners are not assessed here."
		}
		report.InboundChecks = append(report.InboundChecks, check)
		report.TLSChecks = append(report.TLSChecks, inspectInboundTLS(in)...)
	}
	for port, tags := range owners {
		if len(tags) > 1 { report.PortConflicts = append(report.PortConflicts, fmt.Sprintf("TCP/port %d is configured by multiple enabled inbounds: %v", port, tags)) }
	}
	sort.Strings(report.PortConflicts)
	return report, nil
}

func inspectInboundTLS(in model.Inbound) []DeepAuditTLSCheck {
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(in.StreamSettings), &root) != nil { return nil }
	var tlsSettings struct { Certificates []struct { CertificateFile string `json:"certificateFile"`; KeyFile string `json:"keyFile"` } `json:"certificates"` }
	raw, ok := root["tlsSettings"]
	if !ok || json.Unmarshal(raw, &tlsSettings) != nil { return nil }
	out := []DeepAuditTLSCheck{}
	for _, pair := range tlsSettings.Certificates {
		check := DeepAuditTLSCheck{InboundID:in.Id, Tag:in.Tag, Certificate:filepath.Base(pair.CertificateFile), Status:"invalid"}
		if pair.CertificateFile == "" || pair.KeyFile == "" { check.Detail = "Certificate or private-key path is missing."; out = append(out, check); continue }
		if !filepath.IsAbs(pair.CertificateFile) || !filepath.IsAbs(pair.KeyFile) { check.Detail = "Certificate and key paths must be absolute."; out = append(out, check); continue }
		pemBytes, err := os.ReadFile(pair.CertificateFile)
		if err != nil { check.Detail = "Certificate file is unreadable."; out = append(out, check); continue }
		block, _ := pem.Decode(pemBytes)
		if block == nil || block.Type != "CERTIFICATE" { check.Detail = "Certificate PEM could not be decoded."; out = append(out, check); continue }
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil { check.Detail = "X.509 certificate is invalid."; out = append(out, check); continue }
		check.NotAfter = cert.NotAfter.UTC()
		check.DaysRemaining = int(time.Until(cert.NotAfter).Hours()/24)
		if _, err := tls.LoadX509KeyPair(pair.CertificateFile, pair.KeyFile); err != nil { check.Detail = "Certificate and private key could not be loaded as a matching pair."; out = append(out, check); continue }
		switch {
		case time.Now().After(cert.NotAfter): check.Status = "expired"; check.Detail = "Certificate has expired."
		case time.Until(cert.NotAfter) <= 30*24*time.Hour: check.Status = "expiring"; check.Detail = "Certificate expires within 30 days."
		default: check.Status = "valid"; check.Detail = "Certificate is currently valid and the private key matches."
		}
		out = append(out, check)
	}
	return out
}
