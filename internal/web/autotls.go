package web

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// autoTLS serves TLS and plain HTTP on the same port: a connection whose
// first byte is a TLS handshake record goes to the HTTPS server, anything
// else gets a redirect to https:// on the same host:port. Typing
// http://fwos:8443 (or a NAT'd public port) then lands on the panel instead
// of Go's "Client sent an HTTP request to an HTTPS server".
type autoTLS struct {
	net.Listener
	conf  *tls.Config
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error
}

func listenAutoTLS(addr string, conf *tls.Config) (net.Listener, error) {
	inner, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := &autoTLS{Listener: inner, conf: conf, conns: make(chan net.Conn), done: make(chan struct{})}
	go l.loop()
	return l, nil
}

func (l *autoTLS) loop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			l.stop(err)
			return
		}
		// Sniffing waits for the client, so never in the accept loop.
		go l.sniff(c)
	}
}

func (l *autoTLS) stop(err error) {
	l.once.Do(func() { l.err = err; close(l.done) })
}

func (l *autoTLS) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *autoTLS) Close() error {
	err := l.Listener.Close()
	l.stop(net.ErrClosed)
	return err
}

func (l *autoTLS) sniff(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	pc := &peekedConn{Conn: c, r: br}
	if first[0] != 0x16 { // TLS record type "handshake"
		redirectHTTPS(pc)
		return
	}
	select {
	case l.conns <- tls.Server(pc, l.conf):
	case <-l.done:
		c.Close()
	}
}

// peekedConn replays the bytes read while sniffing.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func redirectHTTPS(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(c))
	resp := &http.Response{StatusCode: http.StatusBadRequest, ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Connection": {"close"}}, Close: true}
	if err == nil && req.Host != "" && !strings.ContainsAny(req.Host, " \t\r\n/\\@?#") {
		u := url.URL{Scheme: "https", Host: req.Host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}
		resp.StatusCode = http.StatusMovedPermanently
		resp.Header.Set("Location", u.String())
	}
	resp.Write(c)
}
