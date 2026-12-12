package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
)

func newRemoteTestPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestRequestRemoteCert(t *testing.T) {
	oldCert, oldKey := newRemoteTestPair(t)
	newCert, newKey := newRemoteTestPair(t)

	for _, tt := range []struct {
		name     string
		existing bool
		cert     string
		key      string
		wantErr  bool
	}{
		{name: "first install", cert: newCert, key: newKey},
		{name: "replace existing", existing: true, cert: newCert, key: newKey},
		{name: "same pair", existing: true, cert: oldCert, key: oldKey},
		{name: "mismatched key", existing: true, cert: newCert, key: oldKey, wantErr: true},
		{name: "invalid certificate", existing: true, cert: "invalid", key: newKey, wantErr: true},
		{name: "missing key", existing: true, cert: newCert, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cert := &panel.CertInfo{
				CertMode: "remote",
				CertFile: filepath.Join(dir, "node.cer"),
				KeyFile:  filepath.Join(dir, "node.key"),
				TlsCert:  tt.cert,
				TlsKey:   tt.key,
			}
			if tt.existing {
				if err := os.WriteFile(cert.CertFile, []byte(oldCert), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cert.KeyFile, []byte(oldKey), 0600); err != nil {
					t.Fatal(err)
				}
			}
			c := &Controller{info: &panel.NodeInfo{Common: &panel.CommonNode{CertInfo: cert}}}
			if err := c.requestCert(); (err != nil) != tt.wantErr {
				t.Fatalf("requestCert() error = %v, want error = %v", err, tt.wantErr)
			}
			wantCert, wantKey := tt.cert, tt.key
			if tt.wantErr {
				wantCert, wantKey = oldCert, oldKey
			}
			for _, f := range []struct{ path, want string }{
				{cert.CertFile, wantCert},
				{cert.KeyFile, wantKey},
			} {
				got, err := os.ReadFile(f.path)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != f.want {
					t.Errorf("unexpected content in %s", filepath.Base(f.path))
				}
			}
		})
	}
}
