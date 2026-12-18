package web

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestSNMPPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if page := body(t)(cl.PostForm(ts.URL+"/snmp", url.Values{"csrf": {csrf}, "zones": {"dist"}, "allow": {"0.0.0.0/0"}, "community": {"rahasia-ro"}})); !strings.Contains(page, "open to everyone") {
		t.Error("SNMP open to everyone accepted")
	}
	if page := body(t)(cl.PostForm(ts.URL+"/snmp", url.Values{"csrf": {csrf}, "community": {"pendek"}})); !strings.Contains(page, "minimal 8") {
		t.Error("short community accepted")
	}
	body(t)(cl.PostForm(ts.URL+"/snmp", url.Values{"csrf": {csrf}, "zones": {"dist"}, "allow": {"10.10.0.20/32"}, "community": {"rahasia-ro"},
		"location": {"Rak 2"}, "trap_host": {"10.10.0.20"}}))
	cand := string(mustRead(t, a.CandidatePath()))
	if !strings.Contains(cand, "trap_host: 10.10.0.20") || strings.Contains(cand, "rahasia-ro") {
		t.Fatalf("candidate:\n%s", cand)
	}
	c, _ := config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	conf := string(mustRead(t, a.Root+"/etc/fwos/snmpd.conf"))
	if !strings.Contains(conf, "rocommunity rahasia-ro 10.10.0.20/32") || !strings.Contains(conf, "trap2sink 10.10.0.20:162 rahasia-ro") {
		t.Errorf("snmpd.conf:\n%s", conf)
	}
	for _, f := range []string{"/etc/fwos/snmpd.conf", "/etc/fwos/snmp-secret.json"} {
		if st, _ := os.Stat(a.Root + f); st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", f, st.Mode())
		}
	}
	// A new community alone reaches the running agent (no config change).
	body(t)(cl.PostForm(ts.URL+"/snmp", url.Values{"csrf": {csrf}, "zones": {"dist"}, "allow": {"10.10.0.20/32"}, "community": {"baru-rahasia"},
		"location": {"Rak 2"}, "trap_host": {"10.10.0.20"}}))
	if conf := string(mustRead(t, a.Root+"/etc/fwos/snmpd.conf")); !strings.Contains(conf, "rocommunity baru-rahasia") {
		t.Errorf("new community not loaded:\n%s", conf)
	}
	if page := body(t)(cl.Get(ts.URL + "/snmp")); !strings.Contains(page, "tersimpan; kosongkan untuk tetap") || strings.Contains(page, "baru-rahasia") {
		t.Error("page leaks or lacks the community state")
	}
}
