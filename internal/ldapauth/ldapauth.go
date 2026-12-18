// Package ldapauth signs panel users in against a directory (Active
// Directory or OpenLDAP) and maps their groups to panel roles.
package ldapauth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"fwos/internal/config"
)

var ErrNoUser = errors.New("pengguna tidak ada di direktori")

// Result is a successful directory sign-in.
type Result struct {
	DN     string
	Role   string
	Groups []string
}

func dial(cfg config.LDAP) (*ldap.Conn, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: cfg.SkipVerify}
	l, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, fmt.Errorf("tidak bisa terhubung ke %s: %w", cfg.URL, err)
	}
	l.SetTimeout(10 * time.Second)
	if cfg.StartTLS && u.Scheme == "ldap" {
		if err := l.StartTLS(tc); err != nil {
			l.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return l, nil
}

// cn returns the first RDN value of a DN ("cn=FW-Admins,ou=…" -> FW-Admins).
func cn(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, ok := strings.Cut(first, "=")
	if !ok {
		return dn
	}
	return v
}

func matches(groups []string, want string) bool {
	if want == "" {
		return false
	}
	for _, g := range groups {
		if strings.EqualFold(g, want) || strings.EqualFold(cn(g), want) {
			return true
		}
	}
	return false
}

// Authenticate looks the user up with the service account, binds as the
// user to check the password and derives the role from the groups.
func Authenticate(cfg config.LDAP, bindPassword, user, password string) (Result, error) {
	if password == "" {
		return Result{}, errors.New("password kosong") // an empty password would be an anonymous bind
	}
	l, err := dial(cfg)
	if err != nil {
		return Result{}, err
	}
	defer l.Close()
	if cfg.BindDN != "" {
		if err := l.Bind(cfg.BindDN, bindPassword); err != nil {
			return Result{}, fmt.Errorf("akun layanan LDAP ditolak: %w", err)
		}
	}
	filter := strings.ReplaceAll(cfg.UserFilter, "%s", ldap.EscapeFilter(user))
	sr, err := l.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		filter, []string{"dn", "memberOf"}, nil))
	if err != nil {
		return Result{}, fmt.Errorf("pencarian LDAP: %w", err)
	}
	if len(sr.Entries) != 1 {
		return Result{}, ErrNoUser
	}
	e := sr.Entries[0]
	groups := e.GetAttributeValues("memberOf")
	// OpenLDAP without the memberOf overlay: look for groups naming the user.
	if len(groups) == 0 {
		gf := fmt.Sprintf("(|(member=%s)(uniqueMember=%s)(memberUid=%s))", ldap.EscapeFilter(e.DN), ldap.EscapeFilter(e.DN), ldap.EscapeFilter(user))
		if gr, err := l.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false,
			gf, []string{"dn"}, nil)); err == nil {
			for _, g := range gr.Entries {
				groups = append(groups, g.DN)
			}
		}
	}
	if err := l.Bind(e.DN, password); err != nil {
		return Result{}, errors.New("password salah")
	}
	res := Result{DN: e.DN, Groups: groups}
	switch {
	case matches(groups, cfg.AdminGroup):
		res.Role = "admin"
	case matches(groups, cfg.OperatorGroup):
		res.Role = "operator"
	case matches(groups, cfg.ViewerGroup):
		res.Role = "viewer"
	default:
		return res, errors.New("akun direktori ini bukan anggota grup panel mana pun")
	}
	return res, nil
}

// Test checks the service account and the search base.
func Test(cfg config.LDAP, bindPassword string) error {
	l, err := dial(cfg)
	if err != nil {
		return err
	}
	defer l.Close()
	if cfg.BindDN != "" {
		if err := l.Bind(cfg.BindDN, bindPassword); err != nil {
			return fmt.Errorf("akun layanan ditolak: %w", err)
		}
	}
	_, err = l.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"dn"}, nil))
	return err
}
