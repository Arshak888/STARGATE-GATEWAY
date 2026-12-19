package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInspectInboundTLSValidPair(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	tmpl := &x509.Certificate{SerialNumber:big.NewInt(1), Subject:pkix.Name{CommonName:"audit.test"}, NotBefore:time.Now().Add(-time.Hour), NotAfter:time.Now().Add(45*24*time.Hour), KeyUsage:x509.KeyUsageDigitalSignature, ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid:true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil { t.Fatal(err) }
	root:=t.TempDir()
	certPath,keyPath:=filepath.Join(root,"cert.pem"),filepath.Join(root,"key.pem")
	if err=os.WriteFile(certPath,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600); err!=nil { t.Fatal(err) }
	if err=os.WriteFile(keyPath,pem.EncodeToMemory(&pem.Block{Type:"EC PRIVATE KEY",Bytes:keyDER}),0600); err!=nil { t.Fatal(err) }
	in:=model.Inbound{Id:7,Tag:"tls-test",StreamSettings: `{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"`+certPath+`","keyFile":"`+keyPath+`"}]}}`}
	got:=inspectInboundTLS(in)
	if len(got)!=1 || got[0].Status!="valid" { t.Fatalf("unexpected TLS inspection: %+v",got) }
	if got[0].DaysRemaining<40 { t.Fatalf("unexpected expiry window: %+v",got[0]) }
}

func TestInspectInboundTLSRejectsRelativePaths(t *testing.T) {
	in:=model.Inbound{Id:8,StreamSettings:`{"tlsSettings":{"certificates":[{"certificateFile":"cert.pem","keyFile":"key.pem"}]}}`}
	got:=inspectInboundTLS(in)
	if len(got)!=1 || got[0].Status!="invalid" { t.Fatalf("expected invalid relative certificate paths, got %+v",got) }
}

func TestInboundTransportDistinguishesUDPNetworks(t *testing.T) {
	for _, network := range []string{"kcp", "mkcp", "quic"} {
		if got:=inboundTransport(`{"network":"`+network+`"}`); got!="udp" { t.Fatalf("network %s mapped to %s",network,got) }
	}
	if got:=inboundTransport(`{"network":"tcp"}`); got!="tcp" { t.Fatalf("tcp mapped to %s",got) }
	if got:=inboundTransport(""); got!="tcp" { t.Fatalf("default mapped to %s",got) }
}
