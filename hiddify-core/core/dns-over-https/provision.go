package shield

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

func certificate(ip netip.Addr, expires time.Time) (crt, key []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	leaf := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature}
	if ip.IsValid() {
		leaf.IPAddresses = []net.IP{ip.AsSlice()}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		return nil, nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
}

// Provision creates a new single-tenant installation without overwriting
// any existing state. The client subdirectory has no scheduling rights.
func Provision(dir string, addr netip.AddrPort, resolver, heartbeat, proxy string) error {
	if !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return ErrInvalid
	}
	expires := time.Now().Add(365 * 24 * time.Hour)
	crt, key, err := certificate(addr.Addr(), expires)
	if err != nil {
		return err
	}
	cc, ck, err := certificate(netip.Addr{}, expires)
	if err != nil {
		return err
	}
	leaf, _ := pem.Decode(cc)
	token := randomKey()
	cfg := Account{Tenant: "local", StateKey: randomKey(), Admin: digest([]byte(token)),
		ExpiresMS: expires.UnixMilli(), ClientCert: digest(leaf.Bytes), Resolver: resolver, PoolHeartbeat: heartbeat, MixedProxy: proxy}
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dir, "client"), 0700); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"access.json": encode([]Account{cfg}), "admin.header": []byte("Authorization: Bearer " + token + "\n"),
		"server.key": key, "server.crt": crt, "client/server.crt": crt,
		"client/client.key": ck, "client/client.crt": cc, "client/address": []byte(addr.String() + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func randomKey() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
