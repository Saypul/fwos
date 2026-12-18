// Package backup packs the firewall's state (/etc/fwos: configuration,
// keys, certificates, passwords, manual lists, history) into one archive,
// optionally encrypted with a password, and restores it.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"fwos/internal/config"
)

// Manifest describes an archive.
type Manifest struct {
	Product string    `json:"product"`
	Version string    `json:"version"`
	Host    string    `json:"host"`
	Time    time.Time `json:"time"`
	Files   []string  `json:"files"`
}

// skip are paths under /etc/fwos that are caches or transient: they are
// rebuilt from the configuration or downloaded again.
var skip = []string{"rollback", "blocklist/cache", "blocklist/feeds.nft", "blocklist/geo.nft", "geoip", "dns/lists", "dns/filter.conf",
	"ids/rules", "traffic.json", "nftables.nft", "suricata.yaml", "suricata.env", "suricata-drop.conf", "dnsmasq.conf", "snmpd.conf"}

const maxFile = 8 << 20

func skipped(rel string) bool {
	for _, s := range skip {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return strings.HasSuffix(rel, ".tmp")
}

// Create archives stateDir (/etc/fwos) as tar.gz.
func Create(stateDir, version, host string) ([]byte, Manifest, error) {
	m := Manifest{Product: "Bentara OS", Version: version, Host: host, Time: time.Now()}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(stateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(stateDir, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if skipped(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFile {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: "etc/fwos/" + rel, Mode: int64(info.Mode().Perm()), Size: int64(len(b)), ModTime: info.ModTime()}); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
		m.Files = append(m.Files, rel)
		return nil
	})
	if err != nil {
		return nil, m, err
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(mb)), ModTime: m.Time})
	tw.Write(mb)
	if err := tw.Close(); err != nil {
		return nil, m, err
	}
	if err := gz.Close(); err != nil {
		return nil, m, err
	}
	return buf.Bytes(), m, nil
}

const magic = "BENTARA-BACKUP-1\n"
const kdfIter = 600000

// Encrypt seals an archive with a password (PBKDF2-SHA256 + AES-256-GCM).
func Encrypt(data []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, kdfIter, 32)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(blk)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	out := append([]byte(magic), salt...)
	out = append(out, nonce...)
	return g.Seal(out, nonce, data, []byte(magic)), nil
}

// Encrypted reports whether data is an encrypted backup.
func Encrypted(data []byte) bool { return bytes.HasPrefix(data, []byte(magic)) }

func Decrypt(data []byte, password string) ([]byte, error) {
	if !Encrypted(data) {
		return nil, errors.New("bukan backup terenkripsi")
	}
	rest := data[len(magic):]
	if len(rest) < 16+12+16 {
		return nil, errors.New("file backup rusak")
	}
	key, err := pbkdf2.Key(sha256.New, password, rest[:16], kdfIter, 32)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(blk)
	plain, err := g.Open(nil, rest[16:16+g.NonceSize()], rest[16+g.NonceSize():], []byte(magic))
	if err != nil {
		return nil, errors.New("password salah atau file backup rusak")
	}
	return plain, nil
}

// Contents reads an archive (decrypting it first when needed).
func Contents(data []byte, password string) (Manifest, map[string][]byte, error) {
	var m Manifest
	if Encrypted(data) {
		if password == "" {
			return m, nil, errors.New("backup ini terenkripsi: isi passwordnya")
		}
		var err error
		if data, err = Decrypt(data, password); err != nil {
			return m, nil, err
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return m, nil, errors.New("bukan file backup Bentara OS (tar.gz)")
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, nil, fmt.Errorf("arsip rusak: %w", err)
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxFile+1))
		if err != nil || len(b) > maxFile {
			return m, nil, fmt.Errorf("%s terlalu besar atau rusak", name)
		}
		switch {
		case name == "manifest.json":
			json.Unmarshal(b, &m)
		case strings.HasPrefix(name, "etc/fwos/") && !strings.Contains(name, ".."):
			files[strings.TrimPrefix(name, "etc/fwos/")] = b
		}
	}
	if m.Product == "" {
		return m, nil, errors.New("arsip tidak punya manifest Bentara OS")
	}
	return m, files, nil
}

// Restore writes an archive's files back into stateDir. The configuration
// that was running becomes the candidate (to be applied by the admin), the
// running state itself is left alone. withPassword controls whether the
// panel accounts (passwords, second factors) are replaced too. It returns the restored paths.
func Restore(stateDir string, data []byte, password string, withPassword bool) (Manifest, []string, error) {
	m, files, err := Contents(data, password)
	if err != nil {
		return m, nil, err
	}
	cfg := files["running.yaml"]
	if cfg == nil {
		cfg = files["config.yaml"]
	}
	if cfg == nil {
		return m, nil, errors.New("backup tidak berisi config.yaml")
	}
	tmp, err := os.CreateTemp("", "fwos-restore-*.yaml")
	if err != nil {
		return m, nil, err
	}
	tmp.Write(cfg)
	tmp.Close()
	defer os.Remove(tmp.Name())
	c, err := config.Load(tmp.Name())
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		return m, nil, fmt.Errorf("config di backup tidak valid: %w", err)
	}
	var done []string
	write := func(rel string, b []byte, mode os.FileMode) error {
		dst := filepath.Join(stateDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		t := dst + ".tmp"
		if err := os.WriteFile(t, b, mode); err != nil {
			return err
		}
		if err := os.Rename(t, dst); err != nil {
			return err
		}
		done = append(done, rel)
		return nil
	}
	if err := write("config.yaml", cfg, 0o600); err != nil {
		return m, done, err
	}
	for rel, b := range files {
		switch {
		case rel == "config.yaml" || rel == "running.yaml" || skipped(rel):
			continue
		case (rel == "admin.pass" || rel == "users.json") && !withPassword:
			continue
		}
		if err := write(rel, b, 0o600); err != nil {
			return m, done, err
		}
	}
	return m, done, nil
}
