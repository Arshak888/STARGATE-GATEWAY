package service

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type VPSAuditFinding struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Recommendation string `json:"recommendation"`
}

type VPSAuditInterface struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
	MTU  int    `json:"mtu"`
}

type VPSAuditResources struct {
	CPUCores int `json:"cpuCores"`
	Load1m string `json:"load1m"`
	Load5m string `json:"load5m"`
	Load15m string `json:"load15m"`
	MemoryTotalKB uint64 `json:"memoryTotalKb"`
	MemoryAvailableKB uint64 `json:"memoryAvailableKb"`
	MemoryUsedPercent float64 `json:"memoryUsedPercent"`
	SwapTotalKB uint64 `json:"swapTotalKb"`
	SwapFreeKB uint64 `json:"swapFreeKb"`
	UptimeSeconds uint64 `json:"uptimeSeconds"`
}

type VPSAuditReport struct {
	GeneratedAtUTC time.Time             `json:"generatedAtUtc"`
	Hostname       string                `json:"hostname"`
	OS             string                `json:"os"`
	Architecture   string                `json:"architecture"`
	Interfaces     []VPSAuditInterface   `json:"interfaces"`
	DNS            []string              `json:"dns"`
	DefaultRoute   bool                  `json:"defaultRouteDetected"`
	IPv4Forwarding string                `json:"ipv4Forwarding"`
	TCPSyncookies  string                `json:"tcpSyncookies"`
	ListeningTCP   []int                 `json:"listeningTcpPorts"`
	ListeningUDP   []int                 `json:"listeningUdpPorts"`
	Findings       []VPSAuditFinding     `json:"findings"`
	Warnings       []string              `json:"warnings"`
	Resources VPSAuditResources `json:"resources"`
}

// VPSAuditService performs bounded, read-only local inspection. It does not run
// commands, open outbound connections, modify files, or change kernel settings.
type VPSAuditService struct{}

func (s *VPSAuditService) Run(ctx context.Context) (*VPSAuditReport, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	host, err := os.Hostname()
	if err != nil { host = "unavailable" }
	report := &VPSAuditReport{
		GeneratedAtUTC: time.Now().UTC(), Hostname: host, OS: runtime.GOOS,
		Architecture: runtime.GOARCH, Interfaces: []VPSAuditInterface{},
		DNS: []string{}, ListeningTCP: []int{}, ListeningUDP: []int{},
		Findings: []VPSAuditFinding{}, Warnings: []string{},
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		report.Warnings = append(report.Warnings, "Network interfaces could not be enumerated.")
	} else {
		for _, iface := range ifaces {
			if err := ctx.Err(); err != nil { return nil, err }
			if iface.Flags&net.FlagLoopback != 0 { continue }
			report.Interfaces = append(report.Interfaces, VPSAuditInterface{
				Name: iface.Name, Up: iface.Flags&net.FlagUp != 0, MTU: iface.MTU,
			})
			if iface.Flags&net.FlagUp == 0 {
				report.Findings = append(report.Findings, VPSAuditFinding{
					Code:"INTERFACE_DOWN", Severity:"info", Title:"Network interface is down",
					Detail:fmt.Sprintf("Interface %s is not administratively up.", iface.Name),
					Recommendation:"Confirm that this interface is intentionally disabled.",
				})
			}
		}
	}
	report.DNS = readAuditDNS("/etc/resolv.conf")
	report.Resources = readAuditResources("/proc")
	report.DefaultRoute = hasAuditDefaultRoute("/proc/net/route")
	if runtime.GOOS == "linux" {
		report.IPv4Forwarding = readAuditValue("/proc/sys/net/ipv4/ip_forward")
		report.TCPSyncookies = readAuditValue("/proc/sys/net/ipv4/tcp_syncookies")
		report.ListeningTCP = readAuditListenPorts("/proc/net/tcp", true)
		report.ListeningTCP = append(report.ListeningTCP, readAuditListenPorts("/proc/net/tcp6", true)...)
		report.ListeningUDP = readAuditListenPorts("/proc/net/udp", false)
		report.ListeningUDP = append(report.ListeningUDP, readAuditListenPorts("/proc/net/udp6", false)...)
		report.ListeningTCP = sortedAuditPorts(report.ListeningTCP)
		report.ListeningUDP = sortedAuditPorts(report.ListeningUDP)
	} else {
		report.Warnings = append(report.Warnings, "Linux kernel settings and socket tables are unavailable on this operating system.")
	}
	if len(report.DNS)==0 {
		report.Findings=append(report.Findings,VPSAuditFinding{Code:"DNS_MISSING",Severity:"warning",Title:"No DNS resolver found",Detail:"No nameserver entry was found in /etc/resolv.conf.",Recommendation:"Check the host resolver configuration and service-manager DNS integration."})
	}
	if !report.DefaultRoute {
		report.Findings=append(report.Findings,VPSAuditFinding{Code:"DEFAULT_ROUTE_MISSING",Severity:"critical",Title:"Default IPv4 route not detected",Detail:"The kernel route table does not contain an active default IPv4 route.",Recommendation:"Verify the provider network configuration and routing table manually."})
	}
	if report.IPv4Forwarding=="0" {
		report.Findings=append(report.Findings,VPSAuditFinding{Code:"IP_FORWARDING_DISABLED",Severity:"warning",Title:"IPv4 forwarding is disabled",Detail:"The current kernel setting is 0.",Recommendation:"Enable forwarding only if this host is intended to route traffic; review the planned topology before changing it."})
	} else if report.IPv4Forwarding=="1" {
		report.Findings=append(report.Findings,VPSAuditFinding{Code:"IP_FORWARDING_ENABLED",Severity:"info",Title:"IPv4 forwarding is enabled",Detail:"The current kernel setting is 1.",Recommendation:"Confirm that forwarding is required and protected by the intended firewall policy."})
	}
	if report.TCPSyncookies=="0" {
		report.Findings=append(report.Findings,VPSAuditFinding{Code:"TCP_SYNCOOKIES_DISABLED",Severity:"warning",Title:"TCP SYN cookies are disabled",Detail:"The current kernel setting is 0.",Recommendation:"Review SYN-flood exposure and kernel tuning policy; no setting was changed."})
	}
	if report.Resources.MemoryTotalKB > 0 && report.Resources.MemoryUsedPercent >= 90 {
		report.Findings = append(report.Findings, VPSAuditFinding{Code:"MEMORY_PRESSURE", Severity:"warning", Title:"High memory utilization", Detail:fmt.Sprintf("Host memory utilization is %.1f%%.", report.Resources.MemoryUsedPercent), Recommendation:"Inspect memory consumers and available capacity before increasing workload."})
	}
	if report.Resources.SwapTotalKB > 0 && report.Resources.SwapFreeKB == 0 {
		report.Findings = append(report.Findings, VPSAuditFinding{Code:"SWAP_EXHAUSTED", Severity:"warning", Title:"Swap is fully utilized", Detail:"No free swap space was reported by the kernel.", Recommendation:"Review memory pressure and workload sizing; do not treat swap usage alone as proof of a fault."})
	}
	if len(report.Interfaces)==0 {
		report.Warnings=append(report.Warnings,"No non-loopback network interfaces were found.")
	}
	return report,nil
}

func readAuditValue(path string) string {
	b,err:=os.ReadFile(path); if err!=nil { return "unavailable" }
	return strings.TrimSpace(string(b))
}

func readAuditDNS(path string) []string {
	f,err:=os.Open(path); if err!=nil { return nil }; defer f.Close()
	out:=[]string{}; seen:=map[string]bool{}
	sc:=bufio.NewScanner(f)
	for sc.Scan() {
		fields:=strings.Fields(strings.SplitN(sc.Text(),"#",2)[0])
		if len(fields)>=2 && fields[0]=="nameserver" && net.ParseIP(fields[1])!=nil && !seen[fields[1]] {
			seen[fields[1]]=true; out=append(out,fields[1])
		}
	}
	return out
}

func hasAuditDefaultRoute(path string) bool {
	f,err:=os.Open(path); if err!=nil { return false }; defer f.Close()
	sc:=bufio.NewScanner(f); if sc.Scan() { /* header */ }
	for sc.Scan() {
		fields:=strings.Fields(sc.Text())
		if len(fields)>=4 && fields[1]=="00000000" {
			flags,err:=strconv.ParseUint(fields[3],16,32)
			if err==nil && flags&1!=0 { return true }
		}
	}
	return false
}

func readAuditListenPorts(path string, tcp bool) []int {
	f,err:=os.Open(path); if err!=nil { return nil }; defer f.Close()
	sc:=bufio.NewScanner(f); if sc.Scan() { /* header */ }
	seen:=map[int]bool{}; out:=[]int{}
	for sc.Scan() {
		fields:=strings.Fields(sc.Text())
		if len(fields)<4 { continue }
		state:=fields[3]
		if (tcp && state!="0A") || (!tcp && state!="07") { continue }
		local:=strings.Split(fields[1],":")
		if len(local)!=2 { continue }
		port64,err:=strconv.ParseUint(local[1],16,16); if err!=nil { continue }
		port:=int(port64); if port>0 && !seen[port] { seen[port]=true; out=append(out,port) }
	}
	return out
}

func readAuditResources(procRoot string) VPSAuditResources {
	r := VPSAuditResources{CPUCores: runtime.NumCPU()}
	load := readAuditValue(procRoot + "/loadavg")
	if load != "unavailable" {
		fields := strings.Fields(load)
		if len(fields) >= 3 { r.Load1m, r.Load5m, r.Load15m = fields[0], fields[1], fields[2] }
	}
	mem := parseAuditMemInfo(readAuditValue(procRoot + "/meminfo"))
	r.MemoryTotalKB = mem["MemTotal"]
	r.MemoryAvailableKB = mem["MemAvailable"]
	r.SwapTotalKB = mem["SwapTotal"]
	r.SwapFreeKB = mem["SwapFree"]
	if r.MemoryTotalKB > 0 && r.MemoryAvailableKB <= r.MemoryTotalKB {
		r.MemoryUsedPercent = float64(r.MemoryTotalKB-r.MemoryAvailableKB) * 100 / float64(r.MemoryTotalKB)
	}
	uptime := readAuditValue(procRoot + "/uptime")
	if uptime != "unavailable" {
		fields := strings.Fields(uptime)
		if len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil && seconds >= 0 {
				r.UptimeSeconds = uint64(seconds)
			}
		}
	}
	return r
}

func parseAuditMemInfo(raw string) map[string]uint64 {
	out := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 { continue }
		key := strings.TrimSuffix(fields[0], ":")
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil { out[key] = value }
	}
	return out
}

// sortedAuditPorts returns stable, deduplicated port ordering for API consumers.
func sortedAuditPorts(ports []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(ports))
	for _, port := range ports {
		if port > 0 && port <= 65535 && !seen[port] { seen[port] = true; out = append(out, port) }
	}
	sort.Ints(out)
	return out
}
