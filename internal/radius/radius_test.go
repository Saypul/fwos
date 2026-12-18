package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeServer answers every request with code and attrs; withMA adds a
// Message-Authenticator (corrupted when badMA).
func fakeServer(t *testing.T, secret string, code byte, attrs []byte, withMA, badMA bool) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			// The request must carry a valid Message-Authenticator first.
			chk := append([]byte(nil), req...)
			copy(chk[22:38], make([]byte, 16))
			m := hmac.New(md5.New, []byte(secret))
			m.Write(chk)
			if req[20] != attrMessageAuth || !hmac.Equal(m.Sum(nil), req[22:38]) {
				continue
			}
			var a []byte
			if withMA {
				a = append(a, attr(attrMessageAuth, make([]byte, 16))...)
			}
			a = append(a, attrs...)
			resp := make([]byte, 20, 20+len(a))
			resp[0], resp[1] = code, req[1]
			binary.BigEndian.PutUint16(resp[2:], uint16(20+len(a)))
			copy(resp[4:20], req[4:20])
			resp = append(resp, a...)
			if withMA {
				m := hmac.New(md5.New, []byte(secret))
				m.Write(resp)
				copy(resp[22:38], m.Sum(nil))
				if badMA {
					resp[22] ^= 1
				}
			}
			h := md5.New()
			h.Write(resp[:4])
			h.Write(req[4:20])
			h.Write(resp[20:])
			h.Write([]byte(secret))
			copy(resp[4:20], h.Sum(nil))
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	req := Request{User: "budi", Password: "rahasia"}
	cfg := func(addr string) Config {
		return Config{Servers: []string{addr}, Secret: "s3cret", Timeout: 300 * time.Millisecond, Retries: 1}
	}
	rep, err := Authenticate(ctx, cfg(fakeServer(t, "s3cret", codeAccessAccept, attr(attrFilterID, []byte("operator")), true, false)), req)
	if err != nil || rep.FilterIDs[0] != "operator" {
		t.Errorf("accept: %+v %v", rep, err)
	}
	if _, err := Authenticate(ctx, cfg(fakeServer(t, "s3cret", codeAccessReject, nil, true, false)), req); !errors.Is(err, ErrRejected) {
		t.Errorf("reject: %v", err)
	}
	if _, err := Authenticate(ctx, cfg(fakeServer(t, "s3cret", codeAccessChallenge, nil, true, false)), req); !errors.Is(err, ErrRejected) {
		t.Errorf("challenge must not sign in: %v", err)
	}
	noMA := fakeServer(t, "s3cret", codeAccessAccept, nil, false, false)
	if _, err := Authenticate(ctx, cfg(noMA), req); err == nil || !strings.Contains(err.Error(), "Message-Authenticator") {
		t.Errorf("reply without Message-Authenticator accepted: %v", err)
	}
	legacy := cfg(noMA)
	legacy.Legacy = true
	if _, err := Authenticate(ctx, legacy, req); err != nil {
		t.Errorf("legacy: %v", err)
	}
	if _, err := Authenticate(ctx, cfg(fakeServer(t, "s3cret", codeAccessAccept, nil, true, true)), req); err == nil {
		t.Error("forged Message-Authenticator accepted")
	}
	// A server with another secret: the reply authenticator does not match.
	if _, err := Authenticate(ctx, cfg(fakeServer(t, "lain", codeAccessAccept, nil, true, false)), req); err == nil {
		t.Error("reply signed with another secret accepted")
	}
}

func TestHidePassword(t *testing.T) {
	ra := []byte("0123456789abcdef")
	h := hidePassword("x", "s", ra)
	if len(h) != 16 {
		t.Fatal(len(h))
	}
	// Unhide: p1 = c1 xor MD5(S + RA).
	k := md5.Sum(append([]byte("s"), ra...))
	if h[0]^k[0] != 'x' || h[1]^k[1] != 0 {
		t.Error("hiding")
	}
	if len(hidePassword(strings.Repeat("a", 17), "s", ra)) != 32 {
		t.Error("padding")
	}
}
