// Package ovpn keeps the OpenVPN server's certificate authority: CA,
// server certificate, tls-crypt key, one certificate per client and the
// revocation list. Everything lives in one directory (0700).
package ovpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type PKI struct {
	Dir string
}

type index struct {
	Clients map[string]clientCert `json:"clients"` // by name
	Revoked []revoked             `json:"revoked"`
}

type clientCert struct {
	Serial  string    `json:"serial"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
}

type revoked struct {
	Serial string    `json:"serial"`
	Name   string    `json:"name"`
	Time   time.Time `json:"time"`
}

func (p PKI) path(n string) string { return filepath.Join(p.Dir, n) }

func (p PKI) loadIndex() index {
	ix := index{Clients: map[string]clientCert{}}
	if b, err := os.ReadFile(p.path("index.json")); err == nil {
		json.Unmarshal(b, &ix)
	}
	if ix.Clients == nil {
		ix.Clients = map[string]clientCert{}
	}
	return ix
}

func (p PKI) saveIndex(ix index) error {
	b, _ := json.MarshalIndent(ix, "", "  ")
	return write(p.path("index.json"), b)
}

func write(path string, b []byte) error {
	os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	return k, pemBlock("EC PRIVATE KEY", der), err
}

func (p PKI) loadCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err1 := os.ReadFile(p.path("ca.crt"))
	kb, err2 := os.ReadFile(p.path("ca.key"))
	if err1 != nil || err2 != nil {
		return nil, nil, errors.New("CA OpenVPN belum dibuat")
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	if cblk == nil || kblk == nil {
		return nil, nil, errors.New("CA OpenVPN rusak")
	}
	ca, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kblk.Bytes)
	return ca, key, err
}

// Ensure creates the CA, server certificate, tls-crypt key and CRL when
// missing.
func (p PKI) Ensure(name string) error {
	if _, err := os.Stat(p.path("ca.crt")); errors.Is(err, os.ErrNotExist) {
		key, keyPEM, err := newKey()
		if err != nil {
			return err
		}
		now := time.Now()
		tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name + " OpenVPN CA", Organization: []string{"Bentara OS"}},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return err
		}
		if err := write(p.path("ca.key"), keyPEM); err != nil {
			return err
		}
		if err := write(p.path("ca.crt"), pemBlock("CERTIFICATE", der)); err != nil {
			return err
		}
	}
	ca, caKey, err := p.loadCA()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.path("server.crt")); errors.Is(err, os.ErrNotExist) {
		if err := p.issue("server", ca, caKey, true, "server"); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.path("tc.key")); errors.Is(err, os.ErrNotExist) {
		b := make([]byte, 256)
		rand.Read(b)
		h := hex.EncodeToString(b)
		var s strings.Builder
		s.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
		for i := 0; i < len(h); i += 32 {
			s.WriteString(h[i:i+32] + "\n")
		}
		s.WriteString("-----END OpenVPN Static key V1-----\n")
		if err := write(p.path("tc.key"), []byte(s.String())); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.path("crl.pem")); errors.Is(err, os.ErrNotExist) {
		return p.writeCRL(p.loadIndex(), ca, caKey)
	}
	return nil
}

// issue writes <file>.crt/.key signed by the CA.
func (p PKI) issue(cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, server bool, file string) error {
	key, keyPEM, err := newKey()
	if err != nil {
		return err
	}
	now := time.Now()
	sn := serial()
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := write(p.path(file+".key"), keyPEM); err != nil {
		return err
	}
	if err := write(p.path(file+".crt"), pemBlock("CERTIFICATE", der)); err != nil {
		return err
	}
	if !server {
		ix := p.loadIndex()
		ix.Clients[cn] = clientCert{Serial: sn.Text(16), Issued: now, Expires: tmpl.NotAfter}
		return p.saveIndex(ix)
	}
	return nil
}

// Sync issues certificates for the active clients and revokes those of
// clients that were disabled or removed, then rewrites the CRL.
func (p PKI) Sync(active []string) (changed bool, err error) {
	ca, caKey, err := p.loadCA()
	if err != nil {
		return false, err
	}
	ix := p.loadIndex()
	for name, cc := range ix.Clients {
		if !slices.Contains(active, name) {
			ix.Revoked = append(ix.Revoked, revoked{Serial: cc.Serial, Name: name, Time: time.Now()})
			delete(ix.Clients, name)
			os.Remove(p.path("clients/" + name + ".crt"))
			os.Remove(p.path("clients/" + name + ".key"))
			changed = true
		}
	}
	if changed {
		if err := p.saveIndex(ix); err != nil {
			return changed, err
		}
	}
	for _, name := range active {
		if _, ok := ix.Clients[name]; !ok {
			if err := p.issue(name, ca, caKey, false, "clients/"+name); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	if changed {
		err = p.writeCRL(p.loadIndex(), ca, caKey)
	}
	return changed, err
}

func (p PKI) writeCRL(ix index, ca *x509.Certificate, caKey *ecdsa.PrivateKey) error {
	var entries []x509.RevocationListEntry
	for _, r := range ix.Revoked {
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if ok {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.Time})
		}
	}
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(now.Unix()), ThisUpdate: now,
		NextUpdate: now.AddDate(10, 0, 0), RevokedCertificateEntries: entries}, ca, caKey)
	if err != nil {
		return err
	}
	b := pemBlock("X509 CRL", der)
	if err := write(p.path("crl.pem"), b); err != nil {
		return err
	}
	// openvpn reads the CRL after dropping privileges.
	return os.Chmod(p.path("crl.pem"), 0o644)
}

// ClientConfig builds a client's .ovpn with everything inline.
func (p PKI) ClientConfig(name, remote string, port int, proto string) ([]byte, error) {
	read := func(n string) (string, error) {
		b, err := os.ReadFile(p.path(n))
		return strings.TrimSpace(string(b)), err
	}
	ca, err := read("ca.crt")
	if err != nil {
		return nil, err
	}
	cert, err := read("clients/" + name + ".crt")
	if err != nil {
		return nil, fmt.Errorf("sertifikat klien %s belum dibuat: Terapkan dulu", name)
	}
	key, _ := read("clients/" + name + ".key")
	tc, _ := read("tc.key")
	if proto == "tcp" {
		proto = "tcp-client"
	}
	return []byte(fmt.Sprintf(`# Bentara OS OpenVPN: %s
client
dev tun
proto %s
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
verb 3
<ca>
%s
</ca>
<cert>
%s
</cert>
<key>
%s
</key>
<tls-crypt>
%s
</tls-crypt>
`, name, proto, remote, port, ca, cert, key, tc)), nil
}

// Clients lists the issued client certificates.
func (p PKI) Clients() map[string]time.Time {
	out := map[string]time.Time{}
	for n, c := range p.loadIndex().Clients {
		out[n] = c.Expires
	}
	return out
}
