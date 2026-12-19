package service

import (
	"testing"
)

func TestParseNetworkPolicyRules(t *testing.T) {
	raw := `[{"priority":0,"table":"local"},{"priority":100,"src":"0.0.0.0/0","fwmark":"0x1","table":100,"action":"lookup"}]`
	got,err:=parseNetworkPolicyRules(raw)
	if err!=nil { t.Fatal(err) }
	if len(got)!=2 || got[1].Priority!="100" || got[1].FirewallMark!="0x1" || got[1].Table!="100" { t.Fatalf("unexpected rules: %#v",got) }
}
func TestParseNetworkRoutes(t *testing.T) {
	raw := `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","table":"main"},{"dev":"lo","type":"local"}]`
	got,err:=parseNetworkRoutes(raw)
	if err!=nil { t.Fatal(err) }
	if len(got)!=2 || got[0].Gateway!="192.0.2.1" || got[1].Destination!="default" { t.Fatalf("unexpected routes: %#v",got) }
}
func TestSummarizeNetworkFirewall(t *testing.T) {
	raw := "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -j TPROXY --on-port 1234 --tproxy-mark 0x1\n-A POSTROUTING -j MASQUERADE\n-A OUTPUT -j MARK --set-mark 0x1\nCOMMIT\n"
	got:=summarizeNetworkFirewall(raw,"iptables")
	if got.TProxyRules==0 || got.NATRules==0 || got.MarkRules==0 || got.Chains!=1 { t.Fatalf("unexpected summary: %#v",got) }
}
