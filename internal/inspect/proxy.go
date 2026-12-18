// Package inspect is the transparent HTTPS inspection proxy: connections
// redirected to it are either relayed untouched (bypass domains, no SNI)
// or terminated with a certificate from the Bentara OS CA and forwarded,
// request by request, to the original destination after checking the
// real site's certificate.
package inspect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Policy decides about traffic; every field may be nil.
type Policy struct {
	// Bypass reports hosts relayed without decryption.
	Bypass func(host string) bool
	// Block returns a reason when a request must get the block page.
	Block func(host, path string, dst netip.Addr) (reason string, blocked bool)
	// BlockPage renders the page shown for a blocked request.
	BlockPage func(w http.ResponseWriter, host, path, reason string)
	// Log receives one line per inspected request.
	Log func(client, host, path string)
}

type Proxy struct {
	CA     *CA
	Policy func() Policy
	// Roots verifies the real sites (nil = system roots).
	Roots *x509.CertPool
	// OrigDst returns where a redirected connection was going.
	OrigDst func(c net.Conn) (netip.AddrPort, error)
	// Static answers requests under StaticPrefix locally (the block
	// page's own CSS and icons, requested over the intercepted host).
	Static       http.Handler
	StaticPrefix string

	once      sync.Once
	conns     chan net.Conn
	transport *http.Transport
}

type ctxKey struct{}

// conn carries what the handler needs about the client connection.
type conn struct {
	net.Conn
	r      io.Reader // replays the peeked ClientHello
	dst    netip.AddrPort
	client string
}

func (c *conn) Read(b []byte) (int, error) { return c.r.Read(b) }

type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l chanListener) Close() error   { return nil }
func (l chanListener) Addr() net.Addr { return l.addr }

func (p *Proxy) setup() {
	p.conns = make(chan net.Conn, 64)
	if p.OrigDst == nil {
		p.OrigDst = OriginalDst
	}
	p.transport = &http.Transport{
		// Always connect to the address the client was going to; the
		// certificate is still checked against the requested host name, so
		// a forged SNI cannot reach elsewhere.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dst, _ := ctx.Value(ctxKey{}).(netip.AddrPort)
			if !dst.IsValid() {
				return nil, errors.New("tujuan asli tidak diketahui")
			}
			return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", dst.String())
		},
		TLSClientConfig:     &tls.Config{RootCAs: p.Roots},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	srv := &http.Server{Handler: http.HandlerFunc(p.serveHTTP), ReadHeaderTimeout: 30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				if ic, ok := tc.NetConn().(*conn); ok {
					return context.WithValue(ctx, ctxKey{}, ic)
				}
			}
			return ctx
		}}
	go srv.Serve(chanListener{p.conns, &net.TCPAddr{}})
}

// Serve handles redirected connections from ln.
func (p *Proxy) Serve(ln net.Listener) error {
	p.once.Do(p.setup)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go p.handle(c)
	}
}

func (p *Proxy) handle(c net.Conn) {
	dst, err := p.OrigDst(c)
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	hello, sni, err := peekSNI(c)
	c.SetReadDeadline(time.Time{})
	if err != nil && len(hello) == 0 {
		c.Close()
		return
	}
	pol := p.Policy()
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	if sni == "" || (pol.Bypass != nil && pol.Bypass(sni)) {
		relay(c, hello, dst)
		return
	}
	ic := &conn{Conn: c, r: io.MultiReader(bytes.NewReader(hello), c), dst: dst, client: host}
	tc := tls.Server(ic, &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return p.CA.For(sni) },
		NextProtos:     []string{"h2", "http/1.1"},
	})
	p.conns <- tc
}

// relay passes a connection through untouched.
func relay(c net.Conn, hello []byte, dst netip.AddrPort) {
	defer c.Close()
	up, err := net.DialTimeout("tcp", dst.String(), 15*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	up.Write(hello)
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	ic, _ := r.Context().Value(ctxKey{}).(*conn)
	if ic == nil {
		http.Error(w, "no connection context", 500)
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	if p.Static != nil && p.StaticPrefix != "" && strings.HasPrefix(r.URL.Path, p.StaticPrefix) {
		p.Static.ServeHTTP(w, r)
		return
	}
	pol := p.Policy()
	if pol.Block != nil {
		if reason, blocked := pol.Block(host, r.URL.Path, ic.dst.Addr()); blocked {
			if pol.BlockPage != nil {
				pol.BlockPage(w, host, r.URL.Path, reason)
			} else {
				http.Error(w, "diblokir: "+reason, http.StatusForbidden)
			}
			return
		}
	}
	if pol.Log != nil {
		pol.Log(ic.client, host, r.URL.Path)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "https", r.Host
			pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), ctxKey{}, ic.dst))
		},
		Transport: p.transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("inspect: %s%s: %v", host, r.URL.Path, err)
			http.Error(w, "Situs tidak bisa dihubungi atau sertifikatnya tidak sah: "+err.Error(), http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// peekSNI reads the ClientHello (one TLS record is enough in practice)
// and returns the bytes read and the server name.
func peekSNI(c net.Conn) ([]byte, string, error) {
	br := bufio.NewReaderSize(c, 16384)
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, "", err
	}
	if hdr[0] != 0x16 { // not a TLS handshake
		b, _ := br.Peek(br.Buffered())
		return b, "", errors.New("not TLS")
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	rec, err := br.Peek(5 + n)
	if err != nil {
		return rec, "", err
	}
	out := append([]byte(nil), rec...)
	return out, parseSNI(rec[5:]), nil
}

// parseSNI extracts server_name from a ClientHello handshake message.
func parseSNI(b []byte) string {
	if len(b) < 42 || b[0] != 1 {
		return ""
	}
	p := 4 + 2 + 32 // type+len, version, random
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p]) // session id
	if p+2 > len(b) {
		return ""
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:])) // cipher suites
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p]) // compression
	if p+2 > len(b) {
		return ""
	}
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	for p+4 <= end && end <= len(b) {
		typ, l := binary.BigEndian.Uint16(b[p:]), int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+l > len(b) {
			return ""
		}
		if typ == 0 && l > 5 { // server_name
			ext := b[p : p+l]
			nl := int(binary.BigEndian.Uint16(ext[3:5]))
			if ext[2] == 0 && 5+nl <= len(ext) {
				return strings.ToLower(string(ext[5 : 5+nl]))
			}
		}
		p += l
	}
	return ""
}

// OriginalDst reads where a connection redirected by nft was going
// (SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST).
func OriginalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not TCP")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var out netip.AddrPort
	var serr error
	raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		var buf [28]byte
		l := uint32(len(buf))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_IP, soOriginalDst, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0)
		if e == 0 {
			port := binary.BigEndian.Uint16(buf[2:4])
			out = netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])), port)
			return
		}
		l = uint32(len(buf))
		_, _, e = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_IPV6, soOriginalDst, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0)
		if e != 0 {
			serr = e
			return
		}
		port := binary.BigEndian.Uint16(buf[2:4])
		out = netip.AddrPortFrom(netip.AddrFrom16([16]byte(buf[8:24])).Unmap(), port)
	})
	return out, serr
}
