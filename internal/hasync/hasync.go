// Package hasync carries the primary's configuration to the secondary of
// an HA pair: encrypted and authenticated with the shared secret, with
// the WireGuard keys so the VPN works on either node.
package hasync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fwos/internal/backup"
	"fwos/internal/config"
)

// Payload is what the primary sends.
type Payload struct {
	From   string            `json:"from"`
	Time   time.Time         `json:"time"`
	Config []byte            `json:"config"`
	Files  map[string][]byte `json:"files"` // under /etc/fwos (WireGuard keys)
}

// Path is the endpoint on the secondary.
const Path = "/api/ha/sync"

const maxAge = 5 * time.Minute

func SecretPath(stateDir string) string { return filepath.Join(stateDir, "ha-secret") }

func LoadSecret(stateDir string) string {
	b, _ := os.ReadFile(SecretPath(stateDir))
	return strings.TrimSpace(string(b))
}

func SaveSecret(stateDir, secret string) error {
	if len(secret) < 16 {
		return errors.New("rahasia HA minimal 16 karakter (isi yang sama di kedua node)")
	}
	return os.WriteFile(SecretPath(stateDir), []byte(secret+"\n"), 0o600)
}

// Pack builds the encrypted message from this node's state.
func Pack(stateDir, from string, cfg []byte, secret string) ([]byte, error) {
	p := Payload{From: from, Time: time.Now(), Config: cfg, Files: map[string][]byte{}}
	filepath.WalkDir(filepath.Join(stateDir, "wireguard"), func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, err := os.ReadFile(path); err == nil {
				rel, _ := filepath.Rel(stateDir, path)
				p.Files[filepath.ToSlash(rel)] = b
			}
		}
		return nil
	})
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return backup.Encrypt(b, secret)
}

// Unpack decrypts and checks a message.
func Unpack(data []byte, secret string, now time.Time) (Payload, error) {
	var p Payload
	plain, err := backup.Decrypt(data, secret)
	if err != nil {
		return p, errors.New("pesan sinkronisasi tidak bisa dibuka: rahasia HA berbeda?")
	}
	if err := json.Unmarshal(plain, &p); err != nil {
		return p, err
	}
	if d := now.Sub(p.Time); d > maxAge || d < -maxAge {
		return p, fmt.Errorf("pesan sinkronisasi kedaluwarsa (%s); jam kedua node harus sinkron (NTP)", d.Round(time.Second))
	}
	for rel := range p.Files {
		if !strings.HasPrefix(rel, "wireguard/") || strings.Contains(rel, "..") {
			return p, fmt.Errorf("file %q tidak boleh disinkronkan", rel)
		}
	}
	return p, nil
}

// Merge takes the primary's configuration and keeps what belongs to this
// node: hostname, its addresses on each interface, the HA section and
// management access.
func Merge(local, incoming *config.Config) *config.Config {
	out := *incoming
	out.System.Hostname = local.System.Hostname
	out.HA = local.HA
	out.Management = local.Management
	out.Interfaces = append([]config.Interface(nil), incoming.Interfaces...)
	for i := range out.Interfaces {
		if l := local.Iface(out.Interfaces[i].Name); l != nil {
			out.Interfaces[i].Addresses = l.Addresses
		}
	}
	return &out
}

// Push sends a message to the peer's panel. The peer's certificate is
// self-signed; the payload's own encryption authenticates both ends.
func Push(ctx context.Context, peer string, port int, msg []byte) error {
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, err := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("https://%s:%d%s", peer, port, Path), bytes.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		return fmt.Errorf("node cadangan menolak: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
