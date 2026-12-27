package service

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

var (
	generatorTagPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	generatorPathPattern = regexp.MustCompile(`^/[a-zA-Z0-9/_.,~-]{1,127}$`)
	generatorDomainLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

type InboundGeneratorRequest struct {
	Profile         string `json:"profile" binding:"required"`
	Port            int    `json:"port" binding:"required"`
	Tag             string `json:"tag"`
	ServerName      string `json:"serverName"`
	Path            string `json:"path"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
}

type InboundGeneratorResult struct {
	Inbound         *model.Inbound  `json:"inbound"`
	Profile         string          `json:"profile"`
	ClientInfo      map[string]any  `json:"clientInfo,omitempty"`
	PortAvailability PortAvailability `json:"portAvailability"`
	Warnings        []string        `json:"warnings"`
}

type PortAvailability struct {
	TCPAvailable bool   `json:"tcpAvailable"`
	UDPAvailable bool   `json:"udpAvailable"`
	TCPError     string `json:"tcpError,omitempty"`
	UDPError     string `json:"udpError,omitempty"`
}

func checkGeneratorPort(port int) PortAvailability {
	address := net.JoinHostPort("0.0.0.0", fmt.Sprint(port))
	result := PortAvailability{}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		result.TCPError = err.Error()
	} else {
		result.TCPAvailable = true
		_ = listener.Close()
	}
	packet, err := net.ListenPacket("udp4", address)
	if err != nil {
		result.UDPError = err.Error()
	} else {
		result.UDPAvailable = true
		_ = packet.Close()
	}
	return result
}

// InboundGeneratorService creates a validated, client-free Xray inbound draft.
// It never writes to the database, starts a listener, or creates customer accounts.
type InboundGeneratorService struct{}

func (s *InboundGeneratorService) Generate(req InboundGeneratorRequest) (*InboundGeneratorResult, error) {
	if req.Port < 1 || req.Port > 65535 {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}
	if req.Tag == "" {
		req.Tag = req.Profile
	}
	if !generatorTagPattern.MatchString(req.Tag) {
		return nil, fmt.Errorf("tag must be 1-64 characters using letters, numbers, dot, underscore or hyphen")
	}

	settings := map[string]any{}
	stream := map[string]any{}
	clientInfo := map[string]any{}
	var protocol model.Protocol
	var sniffing = map[string]any{
		"enabled": true,
		"destOverride": []string{"http", "tls", "quic"},
	}

	switch req.Profile {
	case "vless-reality-vision", "vless-reality-xhttp", "vless-reality-grpc":
		if err := validateGeneratorDomain(req.ServerName); err != nil {
			return nil, fmt.Errorf("serverName: %w", err)
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating Reality keypair: %w", err)
		}
		shortBytes := make([]byte, 8)
		if _, err := rand.Read(shortBytes); err != nil {
			return nil, fmt.Errorf("generating Reality short ID: %w", err)
		}
		shortID := hex.EncodeToString(shortBytes)
		network := "tcp"
		reality := map[string]any{
			"show": false,
			"dest": net.JoinHostPort(req.ServerName, "443"),
			"xver": 0,
			"serverNames": []string{req.ServerName},
			"privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()),
			"shortIds": []string{shortID, ""},
		}
		stream["security"] = "reality"
		stream["realitySettings"] = reality
		switch req.Profile {
		case "vless-reality-vision":
			stream["network"] = "tcp"
			settings["clients"] = []any{}
			settings["decryption"] = "none"
			clientInfo["flow"] = "xtls-rprx-vision"
		case "vless-reality-xhttp":
			if !generatorPathPattern.MatchString(req.Path) {
				return nil, fmt.Errorf("path must start with / and contain only URL path characters")
			}
			network = "xhttp"
			stream["network"] = network
			stream["xhttpSettings"] = map[string]any{"path": req.Path, "mode": "auto"}
			settings["clients"] = []any{}
			settings["decryption"] = "none"
		case "vless-reality-grpc":
			serviceName := strings.TrimPrefix(strings.TrimSpace(req.Path), "/")
			if serviceName == "" || len(serviceName) > 128 || strings.ContainsAny(serviceName, "/?#") {
				return nil, fmt.Errorf("gRPC service name must be 1-128 characters and cannot contain /, ? or #")
			}
			stream["network"] = "grpc"
			stream["grpcSettings"] = map[string]any{"serviceName": serviceName}
			settings["clients"] = []any{}
			settings["decryption"] = "none"
		}
		protocol = model.VLESS
		clientInfo["realityPublicKey"] = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		clientInfo["realityShortID"] = shortID
		clientInfo["serverName"] = req.ServerName

	case "vless-ws-tls", "vmess-ws-tls", "trojan-tls":
		if err := validateGeneratorDomain(req.ServerName); err != nil {
			return nil, fmt.Errorf("serverName: %w", err)
		}
		if !filepath.IsAbs(req.CertificateFile) || !filepath.IsAbs(req.KeyFile) {
			return nil, fmt.Errorf("certificateFile and keyFile must be absolute server paths")
		}
		if strings.ContainsAny(req.CertificateFile+req.KeyFile, "\x00\r\n") {
			return nil, fmt.Errorf("certificate paths contain invalid characters")
		}
		certificates := []any{map[string]any{
			"certificateFile": filepath.Clean(req.CertificateFile),
			"keyFile": filepath.Clean(req.KeyFile),
		}}
		switch req.Profile {
		case "vless-ws-tls":
			if !generatorPathPattern.MatchString(req.Path) {
				return nil, fmt.Errorf("path must start with / and contain only URL path characters")
			}
			protocol = model.VLESS
			settings = map[string]any{"clients": []any{}, "decryption": "none"}
			stream = map[string]any{
				"network": "ws",
				"security": "tls",
				"wsSettings": map[string]any{"path": req.Path},
				"tlsSettings": map[string]any{"certificates": certificates},
			}
		case "vmess-ws-tls":
			if !generatorPathPattern.MatchString(req.Path) {
				return nil, fmt.Errorf("path must start with / and contain only URL path characters")
			}
			protocol = model.VMESS
			settings = map[string]any{"clients": []any{}}
			stream = map[string]any{
				"network": "ws",
				"security": "tls",
				"wsSettings": map[string]any{"path": req.Path},
				"tlsSettings": map[string]any{"certificates": certificates},
			}
		case "trojan-tls":
			protocol = model.Trojan
			settings = map[string]any{"clients": []any{}}
			stream = map[string]any{
				"network": "tcp",
				"security": "tls",
				"tlsSettings": map[string]any{"certificates": certificates},
			}
		}
		clientInfo["serverName"] = req.ServerName
	default:
		return nil, fmt.Errorf("unsupported generator profile %q", req.Profile)
	}

	settingsJSON, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding inbound settings: %w", err)
	}
	streamJSON, err := json.MarshalIndent(stream, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding stream settings: %w", err)
	}
	sniffingJSON, err := json.Marshal(sniffing)
	if err != nil {
		return nil, fmt.Errorf("encoding sniffing settings: %w", err)
	}

	inbound := &model.Inbound{
		Enable: true,
		Remark: req.Tag,
		Listen: "0.0.0.0",
		Port: req.Port,
		Protocol: protocol,
		Settings: string(settingsJSON),
		StreamSettings: string(streamJSON),
		Sniffing: string(sniffingJSON),
		Tag: req.Tag,
	}
	portAvailability := checkGeneratorPort(req.Port)
	warnings := []string{
			"This is a draft only. It has not been saved and no listener has been started.",
			"Customer accounts and credentials are intentionally empty; add them through Stargate Accounts after creating the inbound.",
			"Port availability is a point-in-time check only; another process may claim the port before the inbound starts.",
		}
	if !portAvailability.TCPAvailable {
		warnings = append(warnings, "TCP port probe: "+portAvailability.TCPError)
	}
	if !portAvailability.UDPAvailable {
		warnings = append(warnings, "UDP port probe: "+portAvailability.UDPError)
	}
	if strings.Contains(req.Profile, "tls") {
		warnings = append(warnings, "Certificate paths are syntax-checked only; file existence, key pairing and expiry must be verified by the runtime audit.")
	}
	return &InboundGeneratorResult{
		Inbound: inbound,
		Profile: req.Profile,
		ClientInfo: clientInfo,
		PortAvailability: portAvailability,
		Warnings: warnings,
		/*Warnings: []string{
			"This is a draft only. It has not been saved and no listener has been started.",
			"Customer accounts and credentials are intentionally empty; add them through Stargate Accounts after creating the inbound.",
			"Port availability and certificate validity are checked by the normal inbound creation/runtime path, not by this preview.",
		},*/
	}, nil
}

func validateGeneratorDomain(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 253 || strings.Contains(value, ":") || net.ParseIP(value) != nil {
		return fmt.Errorf("must be a DNS hostname, not an IP address or host:port")
	}
	for _, label := range strings.Split(value, ".") {
		if !generatorDomainLabel.MatchString(label) {
			return fmt.Errorf("invalid DNS hostname")
		}
	}
	return nil
}

