package service

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// NetworkTunnelHealth is a read-only assessment of a configured tunnel and its
// local carrier dependency. It deliberately does not claim end-to-end reachability.
type NetworkTunnelHealth struct {
	Tag             string `json:"tag"`
	Kind            string `json:"kind"`
	Interface       string `json:"interface,omitempty"`
	Enabled         bool   `json:"enabled"`
	Status          string `json:"status"`
	CarrierTag      string `json:"carrierTag,omitempty"`
	LinkState       string `json:"linkState,omitempty"`
	Detail          string `json:"detail"`
}

type networkInterfaceObservation struct {
	Exists    bool
	AdminUp   bool
	Carrier   string
	OperState string
}

func inspectNetworkTunnelHealth(topology []NetworkTunnelNode) ([]NetworkTunnelHealth, []string) {
	interfaces, err := observeNetworkInterfaces()
	warnings := []string{}
	if err != nil {
		warnings = append(warnings, "Live tunnel interface state could not be fully inspected.")
	}
	health := assessNetworkTunnelHealth(topology, interfaces)
	return health, warnings
}

func observeNetworkInterfaces() (map[string]networkInterfaceObservation, error) {
	raw, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make(map[string]networkInterfaceObservation, len(raw))
	for _, iface := range raw {
		observation := networkInterfaceObservation{
			Exists:  true,
			AdminUp: iface.Flags&net.FlagUp != 0,
		}
		if runtime.GOOS == "linux" {
			base := filepath.Join("/sys/class/net", iface.Name)
			if value, readErr := os.ReadFile(filepath.Join(base, "carrier")); readErr == nil {
				if carrier, parseErr := strconv.Atoi(strings.TrimSpace(string(value))); parseErr == nil {
					if carrier == 1 {
						observation.Carrier = "up"
					} else if carrier == 0 {
						observation.Carrier = "down"
					}
				}
			}
			if value, readErr := os.ReadFile(filepath.Join(base, "operstate")); readErr == nil {
				observation.OperState = strings.ToLower(strings.TrimSpace(string(value)))
			}
		}
		out[iface.Name] = observation
	}
	return out, nil
}

func assessNetworkTunnelHealth(topology []NetworkTunnelNode, interfaces map[string]networkInterfaceObservation) []NetworkTunnelHealth {
	nodes := make(map[string]NetworkTunnelNode, len(topology))
	for _, node := range topology {
		nodes[node.Tag] = node
	}
	observations := make(map[string]NetworkTunnelHealth, len(topology))
	visiting := map[string]bool{}
	var evaluate func(string) NetworkTunnelHealth
	evaluate = func(tag string) NetworkTunnelHealth {
		if cached, ok := observations[tag]; ok {
			return cached
		}
		node, ok := nodes[tag]
		if !ok {
			return NetworkTunnelHealth{Tag: tag, Status: "dependency-missing", Detail: "The configured carrier does not exist in the inspected topology."}
		}
		result := NetworkTunnelHealth{
			Tag: tag, Kind: node.Kind, Interface: node.Interface, Enabled: node.Enabled,
			CarrierTag: node.Via,
		}
		if visiting[tag] || len(node.Cycle) > 0 {
			result.Status = "dependency-cycle"
			result.Detail = "A carrier dependency cycle was detected; no healthy path can be inferred."
			observations[tag] = result
			return result
		}
		if node.MissingCarrier {
			result.Status = "dependency-missing"
			result.Detail = "The configured carrier tag could not be resolved."
			observations[tag] = result
			return result
		}
		if !node.Enabled {
			result.Status = "disabled"
			result.Detail = "This tunnel is disabled in its configuration."
			observations[tag] = result
			return result
		}

		visiting[tag] = true
		defer delete(visiting, tag)

		localReady := false
		if node.Interface != "" {
			if interfaces == nil {
				result.Status = "interface-state-unavailable"
				result.LinkState = "unknown"
				result.Detail = "The operating system did not provide an interface inventory; presence and carrier state cannot be determined."
				observations[tag] = result
				return result
			}
			observation, exists := interfaces[node.Interface]
			if !exists || !observation.Exists {
				result.Status = "interface-missing"
				result.LinkState = "missing"
				result.Detail = "The configured interface was not found in the operating system interface inventory."
				observations[tag] = result
				return result
			}
			if !observation.AdminUp {
				result.Status = "interface-admin-down"
				result.LinkState = "admin-down"
				result.Detail = "The interface exists but its administrative UP flag is not set."
				observations[tag] = result
				return result
			}
			result.LinkState = observation.Carrier
			if observation.Carrier == "down" || observation.OperState == "down" || observation.OperState == "lowerlayerdown" {
				result.Status = "link-down"
				result.Detail = "The interface is administratively up, but the kernel reports its carrier or operational state down."
				observations[tag] = result
				return result
			}
			if observation.Carrier == "up" || observation.OperState == "up" {
				localReady = true
			} else {
				result.Status = "carrier-unknown"
				result.LinkState = observation.OperState
				result.Detail = "The interface is administratively up, but the operating system did not expose a definitive carrier state. This is not proof of end-to-end connectivity."
			}
		}

		if node.Via != "" {
			parent := evaluate(node.Via)
			switch parent.Status {
			case "disabled":
				result.Status = "carrier-disabled"
				result.Detail = fmt.Sprintf("The configured carrier %q is disabled.", node.Via)
			case "interface-missing", "interface-admin-down", "link-down", "dependency-missing", "dependency-cycle", "carrier-blocked", "carrier-disabled":
				result.Status = "carrier-blocked"
				result.Detail = fmt.Sprintf("The configured carrier %q is not currently healthy (%s).", node.Via, parent.Status)
			case "ready":
				if localReady || node.Interface == "" {
					result.Status = "ready"
					result.Detail = fmt.Sprintf("The configured carrier chain through %q is locally available; remote reachability is not tested.", node.Via)
				}
			default:
				result.Status = "carrier-unknown"
				if localReady {
					result.Detail = fmt.Sprintf("The local interface is up, but the carrier %q has no verifiable local interface state.", node.Via)
				} else {
					result.Detail = fmt.Sprintf("The carrier %q has no verifiable local interface state.", node.Via)
				}
			}
		} else if node.Interface == "" {
			result.Status = "dependency-only"
			result.Detail = "No local interface is defined for this node; connection health cannot be verified from interface state."
		} else if localReady {
			result.Status = "ready"
			result.Detail = "The configured interface is present and reports link up. Remote reachability and tunnel handshake are not tested."
		}
		observations[tag] = result
		return result
	}

	out := make([]NetworkTunnelHealth, 0, len(topology))
	for _, node := range topology {
		out = append(out, evaluate(node.Tag))
	}
	return out
}
