// Package radius is a small RADIUS client (RFC 2865, PAP) for signing in
// panel users and captive portal guests. Requests carry a
// Message-Authenticator and replies must carry a valid one (Blast-RADIUS,
// CVE-2024-3596) unless Legacy allows old servers without it.
package radius

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	codeAccessRequest   = 1
	codeAccessAccept    = 2
	codeAccessReject    = 3
	codeAccessChallenge = 11

	attrUserName         = 1
	attrUserPassword     = 2
	attrServiceType      = 6
	attrFilterID         = 11
	attrReplyMessage     = 18
	attrSessionTimeout   = 27
	attrClass            = 25
	attrCallingStationID = 31
	attrNASIdentifier    = 32
	attrMessageAuth      = 80
)

// Config describes the servers to ask.
type Config struct {
	Servers []string // host or host:port (1812), tried in order
	Secret  string
	NASID   string
	Timeout time.Duration // per attempt (default 3 s)
	Retries int           // attempts per server (default 2)
	Legacy  bool          // accept replies without Message-Authenticator
}

// Request is one sign-in.
type Request struct {
	User, Password string
	CallingStation string // client IP or MAC
}

// Reply of an accepted sign-in: Filter-Id and Class values, used for roles.
type Reply struct {
	FilterIDs []string
	Classes   []string
	Message   string
	Server    string
	// SessionTimeout is the server's limit for the session (0 = none).
	SessionTimeout time.Duration
}

var (
	ErrRejected    = errors.New("ditolak server RADIUS")
	ErrUnreachable = errors.New("server RADIUS tidak menjawab")
)

// Authenticate asks the servers in turn until one answers.
func Authenticate(ctx context.Context, cfg Config, req Request) (Reply, error) {
	if req.Password == "" || req.User == "" {
		return Reply{}, ErrRejected
	}
	if len(req.Password) > 128 || len(req.User) > 253 {
		return Reply{}, errors.New("nama atau password terlalu panjang")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Retries <= 0 {
		cfg.Retries = 2
	}
	var errs []string
	for _, srv := range cfg.Servers {
		addr := srv
		if _, _, err := net.SplitHostPort(srv); err != nil {
			addr = net.JoinHostPort(strings.Trim(srv, "[]"), "1812")
		}
		rep, err := exchange(ctx, cfg, addr, req)
		if err == nil || errors.Is(err, ErrRejected) {
			rep.Server = srv
			return rep, err
		}
		errs = append(errs, srv+": "+err.Error())
	}
	if len(errs) == 0 {
		return Reply{}, errors.New("belum ada server RADIUS")
	}
	return Reply{}, fmt.Errorf("%w (%s)", ErrUnreachable, strings.Join(errs, "; "))
}

func attr(t byte, v []byte) []byte { return append([]byte{t, byte(len(v) + 2)}, v...) }

// hidePassword is the User-Password encoding of RFC 2865 5.2.
func hidePassword(pw, secret string, ra []byte) []byte {
	p := []byte(pw)
	if n := len(p) % 16; n != 0 || len(p) == 0 {
		p = append(p, make([]byte, 16-n)...)
	}
	out := make([]byte, len(p))
	prev := ra
	for i := 0; i < len(p); i += 16 {
		h := md5.Sum(append([]byte(secret), prev...))
		for j := 0; j < 16; j++ {
			out[i+j] = p[i+j] ^ h[j]
		}
		prev = out[i : i+16]
	}
	return out
}

func buildRequest(cfg Config, req Request, id byte, ra []byte) []byte {
	var attrs []byte
	attrs = append(attrs, attr(attrMessageAuth, make([]byte, 16))...)
	attrs = append(attrs, attr(attrUserName, []byte(req.User))...)
	attrs = append(attrs, attr(attrUserPassword, hidePassword(req.Password, cfg.Secret, ra))...)
	attrs = append(attrs, attr(attrServiceType, []byte{0, 0, 0, 1})...) // Login-User
	if cfg.NASID != "" {
		attrs = append(attrs, attr(attrNASIdentifier, []byte(cfg.NASID))...)
	}
	if req.CallingStation != "" {
		attrs = append(attrs, attr(attrCallingStationID, []byte(req.CallingStation))...)
	}
	pkt := make([]byte, 20, 20+len(attrs))
	pkt[0], pkt[1] = codeAccessRequest, id
	binary.BigEndian.PutUint16(pkt[2:], uint16(20+len(attrs)))
	copy(pkt[4:20], ra)
	pkt = append(pkt, attrs...)
	m := hmac.New(md5.New, []byte(cfg.Secret))
	m.Write(pkt)
	copy(pkt[22:38], m.Sum(nil)) // the Message-Authenticator value (first attribute)
	return pkt
}

// parseAttrs splits attributes; ok is false when they are malformed.
func parseAttrs(b []byte) (list [][2][]byte, ok bool) {
	for len(b) > 0 {
		if len(b) < 2 || b[1] < 2 || int(b[1]) > len(b) {
			return nil, false
		}
		list = append(list, [2][]byte{{b[0]}, b[2:b[1]]})
		b = b[b[1]:]
	}
	return list, true
}

func checkReply(cfg Config, reqPkt, resp []byte) (Reply, error) {
	if len(resp) < 20 || resp[1] != reqPkt[1] || int(binary.BigEndian.Uint16(resp[2:])) != len(resp) {
		return Reply{}, errors.New("balasan tidak cocok")
	}
	h := md5.New()
	h.Write(resp[:4])
	h.Write(reqPkt[4:20])
	h.Write(resp[20:])
	h.Write([]byte(cfg.Secret))
	if !hmac.Equal(h.Sum(nil), resp[4:20]) {
		return Reply{}, errors.New("balasan tidak sah (shared secret salah?)")
	}
	attrs, ok := parseAttrs(resp[20:])
	if !ok {
		return Reply{}, errors.New("atribut balasan rusak")
	}
	var rep Reply
	off, haveMA := 20, false
	for _, a := range attrs {
		switch a[0][0] {
		case attrMessageAuth:
			if len(a[1]) != 16 {
				return Reply{}, errors.New("Message-Authenticator rusak")
			}
			chk := append([]byte(nil), resp...)
			copy(chk[4:20], reqPkt[4:20])
			copy(chk[off+2:off+18], make([]byte, 16))
			m := hmac.New(md5.New, []byte(cfg.Secret))
			m.Write(chk)
			if !hmac.Equal(m.Sum(nil), a[1]) {
				return Reply{}, errors.New("Message-Authenticator balasan tidak sah")
			}
			haveMA = true
		case attrFilterID:
			rep.FilterIDs = append(rep.FilterIDs, string(a[1]))
		case attrClass:
			rep.Classes = append(rep.Classes, string(a[1]))
		case attrReplyMessage:
			rep.Message = string(a[1])
		case attrSessionTimeout:
			if len(a[1]) == 4 {
				rep.SessionTimeout = time.Duration(binary.BigEndian.Uint32(a[1])) * time.Second
			}
		}
		off += 2 + len(a[1])
	}
	if !haveMA && !cfg.Legacy {
		return Reply{}, errors.New("balasan tanpa Message-Authenticator; perbarui server RADIUS (Blast-RADIUS) atau aktifkan mode legacy")
	}
	switch resp[0] {
	case codeAccessAccept:
		return rep, nil
	case codeAccessReject, codeAccessChallenge:
		return rep, ErrRejected
	}
	return Reply{}, fmt.Errorf("kode balasan %d tidak dikenal", resp[0])
}

func exchange(ctx context.Context, cfg Config, addr string, req Request) (Reply, error) {
	var idb [1]byte
	ra := make([]byte, 16)
	rand.Read(idb[:])
	rand.Read(ra)
	pkt := buildRequest(cfg, req, idb[0], ra)
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	buf := make([]byte, 4096)
	var last error = ErrUnreachable
	for try := 0; try < cfg.Retries; try++ {
		if _, err := conn.Write(pkt); err != nil {
			return Reply{}, err
		}
		deadline := time.Now().Add(cfg.Timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetReadDeadline(deadline)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					last = errors.New("tidak ada jawaban")
					break
				}
				return Reply{}, err
			}
			rep, err := checkReply(cfg, pkt, bytes.Clone(buf[:n]))
			if err != nil && !errors.Is(err, ErrRejected) && err.Error() == "balasan tidak cocok" {
				continue // a stale reply to an earlier attempt
			}
			return rep, err
		}
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
	}
	return Reply{}, last
}

// Role picks the panel role named in Filter-Id or Class ("admin",
// "operator", "viewer", optionally prefixed "fwos:"); the most powerful
// one wins, def when none is named.
func (r Reply) Role(def string) string {
	best := ""
	rank := map[string]int{"viewer": 1, "operator": 2, "admin": 3}
	for _, v := range append(append([]string(nil), r.FilterIDs...), r.Classes...) {
		v = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "fwos:"))
		if rank[v] > rank[best] {
			best = v
		}
	}
	if best == "" {
		return def
	}
	return best
}
