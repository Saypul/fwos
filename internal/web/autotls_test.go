package web

import (
	"crypto/tls"
	"io"
	"net/http"
	"testing"
)

func TestAutoTLSRedirectsPlainHTTP(t *testing.T) {
	cert, err := loadOrCreateCert(t.TempDir(), "fwos")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenAutoTLS("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("request without TLS reached the handler")
		}
		io.WriteString(w, "panel")
	})}
	go srv.Serve(ln)
	defer srv.Close()
	addr := ln.Addr().String()

	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := plain.Get("http://" + addr + "/login?next=%2Frules")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if want := "https://" + addr + "/login?next=%2Frules"; resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != want {
		t.Errorf("plain HTTP: %d %q, want 301 %q", resp.StatusCode, resp.Header.Get("Location"), want)
	}

	secure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err = secure.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "panel" {
		t.Errorf("HTTPS body = %q", body)
	}

	// Following the redirect from http:// ends on the panel.
	follow := &http.Client{Transport: secure.Transport}
	resp, err = follow.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "panel" {
		t.Errorf("after redirect body = %q", body)
	}
}
