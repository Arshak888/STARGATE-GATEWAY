package service

import (
	"context"
	"testing"
)

func TestBuildNetworkTunnelTopologyAcrossVPNAndSSH(t *testing.T) {
	vpns := []VpnOutboundConfig{
		{Tag:"vpn-carrier",Kind:VpnOutWireguard,Enable:true,Iface:"wg-carrier"},
		{Tag:"vpn-rider",Kind:VpnOutOpenVPN,Enable:true,Iface:"tun-rider",Via:"ssh-hop"},
	}
	sshs := []SshOutboundConfig{{Tag:"ssh-hop",Via:"vpn-carrier",SocksPort:12080}}
	nodes,warnings:=buildNetworkTunnelTopology(vpns,sshs,nil)
	if len(nodes)!=3 { t.Fatalf("got %d nodes, want 3: %#v",len(nodes),nodes) }
	if len(warnings)!=0 { t.Fatalf("unexpected warnings: %#v",warnings) }
	byTag:=map[string]NetworkTunnelNode{};for _,n:=range nodes{byTag[n.Tag]=n}
	rider:=byTag["vpn-rider"]
	want:=[]string{"vpn-rider","ssh-hop","vpn-carrier"}
	if len(rider.Chain)!=len(want){t.Fatalf("unexpected chain: %#v",rider.Chain)}
	for i:=range want{if rider.Chain[i]!=want[i]{t.Fatalf("chain=%#v want %#v",rider.Chain,want)}}
	if rider.Interface!="tun-rider" || !rider.Enabled {t.Fatalf("VPN node metadata missing: %#v",rider)}
}

func TestBuildNetworkTunnelTopologyDetectsCrossProtocolCycle(t *testing.T) {
	vpns:=[]VpnOutboundConfig{{Tag:"vpn-a",Kind:VpnOutWireguard,Enable:true,Via:"ssh-b"}}
	sshs:=[]SshOutboundConfig{{Tag:"ssh-b",Via:"vpn-a"}}
	nodes,warnings:=buildNetworkTunnelTopology(vpns,sshs,nil)
	if len(warnings)==0 {t.Fatal("expected cycle warning")}
	for _,n:=range nodes{if n.Tag=="vpn-a" && len(n.Cycle)==0 {t.Fatalf("expected cycle on vpn-a: %#v",n)}}
}

func TestBuildNetworkTunnelTopologyDetectsMissingCarrier(t *testing.T) {
	nodes,warnings:=buildNetworkTunnelTopology([]VpnOutboundConfig{{Tag:"vpn-a",Kind:VpnOutIKEv2,Enable:true,Via:"not-present"}},nil,nil)
	if len(nodes)!=1 || !nodes[0].MissingCarrier || len(warnings)==0 {t.Fatalf("missing carrier not reported: nodes=%#v warnings=%#v",nodes,warnings)}
}

func TestInspectNetworkTunnelTopologyHonorsCanceledContext(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	nodes,warnings:=inspectNetworkTunnelTopology(ctx)
	if len(nodes)!=0 || len(warnings)==0 {t.Fatalf("expected early cancellation: %#v %#v",nodes,warnings)}
}
