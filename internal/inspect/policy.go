package inspect

import (
	"net/netip"
	"strings"

	"fwos/internal/config"
)

// underDomain reports whether host is d or a subdomain of it.
func underDomain(host, d string) bool {
	d = strings.TrimPrefix(strings.ToLower(d), "*.")
	return host == d || strings.HasSuffix(host, "."+d)
}

// BasicPolicy applies the configuration's bypass list and URL rules.
func BasicPolicy(in config.Inspect) Policy {
	return Policy{
		Bypass: func(host string) bool {
			for _, d := range in.Bypass {
				if underDomain(host, d) {
					return true
				}
			}
			return false
		},
		Block: func(host, path string, _ netip.Addr) (string, bool) {
			for _, u := range in.BlockURLs {
				u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
				h, p, hasPath := strings.Cut(u, "/")
				if !underDomain(host, h) {
					continue
				}
				if !hasPath || strings.HasPrefix(strings.ToLower(path), "/"+strings.ToLower(p)) {
					return "URL ini diblokir oleh kebijakan (" + u + ").", true
				}
			}
			return "", false
		},
	}
}
