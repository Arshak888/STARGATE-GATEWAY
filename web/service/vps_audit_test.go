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
