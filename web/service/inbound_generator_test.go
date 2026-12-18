package service

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInboundGeneratorCreatesClientFreeRealityDraft(t *testing.T) {
	svc := &InboundGeneratorService{}
	result, err := svc.Generate(InboundGeneratorRequest{
		Profile: "vless-reality-vision",
		Port: 443,
		Tag: "edge-reality",
		ServerName: "www.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Inbound.Protocol != model.VLESS || result.Inbound.Port != 443 || !result.Inbound.Enable {
		t.Fatalf("unexpected inbound: %+v", result.Inbound)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(result.Inbound.Settings), &settings); err != nil {
		t.Fatal(err)
	}
	clients, ok := settings["clients"].([]any)
	if !ok || len(clients) != 0 {
		t.Fatalf("generator must not create customer clients: %#v", settings["clients"])
	}
	var stream map[string]any
	if err := json.Unmarshal([]byte(result.Inbound.StreamSettings), &stream); err != nil {
		t.Fatal(err)
	}
	reality := stream["realitySettings"].(map[string]any)
	privateKey, err := base64.RawURLEncoding.DecodeString(reality["privateKey"].(string))
	if err != nil || len(privateKey) != 32 {
		t.Fatalf("invalid Reality private key: %v", err)
	}
	if result.ClientInfo["realityPublicKey"] == "" || result.ClientInfo["realityShortID"] == "" {
		t.Fatal("client hints must include the derived Reality public key and short ID")
	}
	if strings.Contains(result.Inbound.Settings, "uuid") || strings.Contains(result.Inbound.Settings, "password") {
		t.Fatal("generated inbound must not contain synthetic credentials")
	}
}

func TestInboundGeneratorTLSRequiresAbsoluteCertificatePaths(t *testing.T) {
	_, err := (&InboundGeneratorService{}).Generate(InboundGeneratorRequest{
		Profile: "trojan-tls", Port: 443, Tag: "trojan", ServerName: "vpn.example.com",
		CertificateFile: "cert.pem", KeyFile: "/etc/ssl/private/key.pem",
	})
	if err == nil {
		t.Fatal("relative certificate path must be rejected")
	}
}

func TestInboundGeneratorRejectsUnsafeInput(t *testing.T) {
	cases := []InboundGeneratorRequest{
		{Profile: "vless-reality-vision", Port: 0, ServerName: "example.com"},
		{Profile: "vless-reality-vision", Port: 443, ServerName: "127.0.0.1"},
		{Profile: "vless-reality-xhttp", Port: 443, ServerName: "example.com", Path: "/bad path"},
		{Profile: "unmanaged-hysteria2", Port: 443, ServerName: "example.com"},
		{Profile: "vless-reality-vision", Port: 443, Tag: "bad tag", ServerName: "example.com"},
	}
	for _, tc := range cases {
		if _, err := (&InboundGeneratorService{}).Generate(tc); err == nil {
			t.Errorf("expected rejection for %+v", tc)
		}
	}
}
