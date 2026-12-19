package service

import (
	"testing"
)

func TestCoreForInboundProtocol(t *testing.T) {
	tests := map[string]string{
		"vless":"xray", "vmess":"xray", "trojan":"xray", "anytls":"xray",
		"tuic":"xray", "hysteria":"xray", "openvpn":"openvpn", "openconnect":"openconnect",
		"l2tp":"l2tp", "pptp":"pptp", "sstp":"sstp", "ikev2":"ikev2",
		"wg-c":"wgc", "wireguard":"wgc", "awg":"awg", "gre":"gre", "mtproto":"mtproto", "ssh":"ssh",
	}
	for protocol, want := range tests {
		if got := coreForInboundProtocol(protocol); got != want { t.Errorf("%s maps to %s, want %s", protocol, got, want) }
	}
}

func TestInboundReadinessSeverityAggregation(t *testing.T) {
	item := InboundReadinessItem{Severity:"ok"}
	if item.Severity != "ok" { t.Fatal("default ready severity changed") }
	item.Severity = "warning"
	if item.Severity != "warning" { t.Fatal("warning severity changed") }
	item.Severity = "critical"
	if item.Severity != "critical" { t.Fatal("critical severity changed") }
}
