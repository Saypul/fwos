package ldapauth

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

// TestDockerOpenLDAP signs in against a real slapd (no memberOf overlay,
// so roles come from the group search).
// FWOS_DOCKER=1 go test ./internal/ldapauth -run Docker
func TestDockerOpenLDAP(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	name := fmt.Sprintf("fwos-ldap-%d", time.Now().UnixNano()%100000)
	setup := `apk add -q openldap openldap-back-mdb openldap-clients >/dev/null &&
mkdir -p /var/lib/openldap/data /run/openldap &&
cat > /etc/openldap/slapd.conf <<'CONF'
include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema
include /etc/openldap/schema/nis.schema
modulepath /usr/lib/openldap
moduleload back_mdb.so
database mdb
suffix "dc=kantor,dc=local"
rootdn "cn=admin,dc=kantor,dc=local"
rootpw rahasia-root
directory /var/lib/openldap/data
CONF
PW=$(slappasswd -s rahasia-budi-1)
cat > /tmp/data.ldif <<LDIF
dn: dc=kantor,dc=local
objectClass: dcObject
objectClass: organization
o: Kantor
dc: kantor

dn: ou=People,dc=kantor,dc=local
objectClass: organizationalUnit
ou: People

dn: uid=budi,ou=People,dc=kantor,dc=local
objectClass: inetOrgPerson
uid: budi
cn: Budi
sn: Budi
userPassword: $PW

dn: uid=sari,ou=People,dc=kantor,dc=local
objectClass: inetOrgPerson
uid: sari
cn: Sari
sn: Sari
userPassword: $PW

dn: uid=tamu,ou=People,dc=kantor,dc=local
objectClass: inetOrgPerson
uid: tamu
cn: Tamu
sn: Tamu
userPassword: $PW

dn: cn=FW-Admins,dc=kantor,dc=local
objectClass: groupOfNames
cn: FW-Admins
member: uid=budi,ou=People,dc=kantor,dc=local

dn: cn=FW-Viewers,dc=kantor,dc=local
objectClass: groupOfNames
cn: FW-Viewers
member: uid=sari,ou=People,dc=kantor,dc=local
LDIF
slapadd -f /etc/openldap/slapd.conf -l /tmp/data.ldif && slapd -f /etc/openldap/slapd.conf -h ldap:/// && touch /ready && sleep 3600`
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "python:3.12-alpine", "sh", "-c", setup).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	for i := 0; exec.Command("docker", "exec", name, "test", "-f", "/ready").Run() != nil; i++ {
		if i > 120 {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("slapd setup timed out\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	ip, _ := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	cfg := config.LDAP{Enabled: true, URL: "ldap://" + strings.TrimSpace(string(ip)), BaseDN: "dc=kantor,dc=local",
		BindDN: "cn=admin,dc=kantor,dc=local", UserFilter: "(|(sAMAccountName=%s)(uid=%s))", AdminGroup: "FW-Admins",
		ViewerGroup: "cn=FW-Viewers,dc=kantor,dc=local"}
	if err := Test(cfg, "rahasia-root"); err != nil {
		t.Fatal(err)
	}
	if err := Test(cfg, "salah"); err == nil {
		t.Error("bad service password accepted")
	}
	if r, err := Authenticate(cfg, "rahasia-root", "budi", "rahasia-budi-1"); err != nil || r.Role != "admin" {
		t.Errorf("budi: %+v %v", r, err)
	}
	if r, err := Authenticate(cfg, "rahasia-root", "sari", "rahasia-budi-1"); err != nil || r.Role != "viewer" {
		t.Errorf("sari (group by DN): %+v %v", r, err)
	}
	if _, err := Authenticate(cfg, "rahasia-root", "budi", "salah"); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := Authenticate(cfg, "rahasia-root", "budi", ""); err == nil {
		t.Error("empty password accepted (anonymous bind)")
	}
	if _, err := Authenticate(cfg, "rahasia-root", "tamu", "rahasia-budi-1"); err == nil || !strings.Contains(err.Error(), "bukan anggota") {
		t.Errorf("user without a group: %v", err)
	}
	if _, err := Authenticate(cfg, "rahasia-root", "*)(uid=*", "x"); err != ErrNoUser {
		t.Errorf("filter injection: %v", err)
	}
}
