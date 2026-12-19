package service

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVPSAuditParsesDNSWithoutDuplicates(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"resolv.conf")
	if err:=os.WriteFile(path,[]byte("# resolver\nnameserver 1.1.1.1\nnameserver 8.8.8.8 # public\nnameserver 1.1.1.1\ninvalid nope\n"),0600); err!=nil { t.Fatal(err) }
	got:=readAuditDNS(path)
	want:=[]string{"1.1.1.1","8.8.8.8"}
	if !reflect.DeepEqual(got,want) { t.Fatalf("DNS = %#v, want %#v",got,want) }
}

func TestVPSAuditParsesDefaultRoute(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"route")
	data:="Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n"
	if err:=os.WriteFile(path,[]byte(data),0600); err!=nil { t.Fatal(err) }
	if !hasAuditDefaultRoute(path) { t.Fatal("expected active default route") }
}

func TestVPSAuditParsesListeningPorts(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"tcp")
	data:=" sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n 0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123\n 1: 0100007F:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000 0 0 124\n"
	if err:=os.WriteFile(path,[]byte(data),0600); err!=nil { t.Fatal(err) }
	got:=readAuditListenPorts(path,true)
	if !reflect.DeepEqual(got,[]int{443}) { t.Fatalf("ports = %#v, want [443]",got) }
}

func TestVPSAuditRunIsReadOnlyAndReturnsReport(t *testing.T) {
	report,err:=(&VPSAuditService{}).Run(context.Background())
	if err!=nil { t.Fatal(err) }
	if report.GeneratedAtUTC.IsZero() || report.OS=="" || report.Architecture=="" { t.Fatalf("missing host metadata: %+v",report) }
	if report.Findings==nil || report.Interfaces==nil || report.DNS==nil { t.Fatalf("expected initialized report collections: %+v",report) }
}

func TestVPSAuditHonorsCanceledContext(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background()); cancel()
	if _,err:=(&VPSAuditService{}).Run(ctx); err==nil { t.Fatal("expected canceled context error") }
}

func TestParseAuditMemInfo(t *testing.T) {
	got:=parseAuditMemInfo("MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 500 kB\nSwapFree: 125 kB\n")
	if got["MemTotal"]!=1000 || got["MemAvailable"]!=250 || got["SwapTotal"]!=500 || got["SwapFree"]!=125 { t.Fatalf("unexpected meminfo parse: %#v",got) }
}

func TestReadAuditResourcesFromFixture(t *testing.T) {
	root:=t.TempDir()
	if err:=os.WriteFile(filepath.Join(root,"loadavg"),[]byte("0.10 0.20 0.30 1/100 42"),0600); err!=nil { t.Fatal(err) }
	if err:=os.WriteFile(filepath.Join(root,"meminfo"),[]byte("MemTotal: 2000 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 400 kB\n"),0600); err!=nil { t.Fatal(err) }
	if err:=os.WriteFile(filepath.Join(root,"uptime"),[]byte("1234.50 9999.00"),0600); err!=nil { t.Fatal(err) }
	got:=readAuditResources(root)
	if got.Load1m!="0.10" || got.Load5m!="0.20" || got.Load15m!="0.30" { t.Fatalf("unexpected load averages: %+v",got) }
	if got.MemoryTotalKB!=2000 || got.MemoryAvailableKB!=500 || got.MemoryUsedPercent!=75 { t.Fatalf("unexpected memory metrics: %+v",got) }
	if got.SwapTotalKB!=1000 || got.SwapFreeKB!=400 || got.UptimeSeconds!=1234 { t.Fatalf("unexpected swap/uptime metrics: %+v",got) }
}
