package ids

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Shapes copied from Suricata 7.0.10 eve.json (NFQ lab run), trimmed.
const (
	eveAlert = `{"timestamp":"2026-12-16T12:28:13.672636+0000","flow_id":1481577762295142,"in_iface":"ens18","event_type":"alert","src_ip":"203.0.113.77","dest_ip":"10.255.1.2","proto":"ICMP","icmp_type":8,"icmp_code":0,"pkt_src":"wire/pcap","alert":{"action":"blocked","gid":1,"signature_id":9900001,"rev":1,"signature":"FWOS IPS TEST ping masuk","category":"","severity":3},"direction":"to_server"}`
	eveTCP   = `{"timestamp":"2026-12-16T12:29:01.100000+0000","event_type":"alert","src_ip":"198.51.100.9","src_port":51234,"dest_ip":"10.10.0.5","dest_port":445,"proto":"TCP","app_proto":"smb","alert":{"action":"allowed","signature_id":2024217,"signature":"ET EXPLOIT Possible ETERNALBLUE","category":"Attempted Administrator Privilege Gain","severity":1}}`
	eveStats = `{"timestamp":"2026-12-16T12:28:19.865144+0000","event_type":"stats","stats":{"uptime":8,"decoder":{"pkts":4},"detect":{"alert":4},"ips":{"accepted":0,"blocked":4,"rejected":0,"replaced":0}}}`
	eveFlow  = `{"timestamp":"2026-12-16T12:28:20.000000+0000","event_type":"flow","src_ip":"10.10.0.5","dest_ip":"1.1.1.1"}`
)

func TestReadAlertsIncremental(t *testing.T) {
	m := New(t.TempDir())
	m.EvePath = filepath.Join(t.TempDir(), "eve.json")

	if a, _, cur, err := m.ReadAlerts(""); err != nil || len(a) != 0 || cur != "" {
		t.Fatalf("missing eve.json should be empty, not an error: %v %v", a, err)
	}

	os.WriteFile(m.EvePath, []byte(eveFlow+"\n"+eveAlert+"\n"+eveStats+"\n"), 0o644)
	alerts, stats, cur, err := m.ReadAlerts("")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].SID != 9900001 || alerts[0].Action != "blocked" || alerts[0].Proto != "icmp" || alerts[0].Severity != 3 {
		t.Fatalf("alerts = %+v", alerts)
	}
	if want := time.Date(2026, 12, 16, 12, 28, 13, 672636000, time.UTC).UnixMilli(); alerts[0].Time != want {
		t.Errorf("time = %d, want %d", alerts[0].Time, want)
	}
	if stats == nil || stats.Blocked != 4 || stats.Packets != 4 || stats.Alerts != 4 {
		t.Errorf("stats = %+v", stats)
	}

	// Appended data, including a half-written line, is read from the cursor.
	f, _ := os.OpenFile(m.EvePath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(eveTCP + "\n" + eveAlert[:40])
	f.Close()
	alerts, _, cur2, _ := m.ReadAlerts(cur)
	if len(alerts) != 1 || alerts[0].SID != 2024217 || alerts[0].DstPort != 445 || alerts[0].App != "smb" {
		t.Fatalf("incremental read = %+v", alerts)
	}
	f, _ = os.OpenFile(m.EvePath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(eveAlert[40:] + "\n")
	f.Close()
	if alerts, _, _, _ := m.ReadAlerts(cur2); len(alerts) != 1 || alerts[0].SID != 9900001 {
		t.Fatalf("partial line not completed on next read: %+v", alerts)
	}

	// Log rotation (new inode): start over from the new file.
	os.Rename(m.EvePath, m.EvePath+".1")
	os.WriteFile(m.EvePath, []byte(eveTCP+"\n"), 0o644)
	if alerts, _, _, _ := m.ReadAlerts(cur2); len(alerts) != 1 || alerts[0].SID != 2024217 {
		t.Fatalf("rotated file not reread: %+v", alerts)
	}
}

type fakeExec struct {
	calls  []string
	fail   map[string]error
	active bool
}

func (f *fakeExec) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	for k, err := range f.fail {
		if strings.Contains(cmd, k) {
			return []byte("boom"), err
		}
	}
	if name == "systemctl" && args[0] == "is-active" && !f.active {
		return nil, errors.New("inactive")
	}
	return nil, nil
}

func newTest(t *testing.T) (*Manager, *fakeExec, *time.Time) {
	dir := t.TempDir()
	fe := &fakeExec{fail: map[string]error{}}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	m := New(dir)
	m.RulesPath = filepath.Join(dir, "suricata.rules")
	m.Exec, m.Now = fe.run, func() time.Time { return now }
	os.WriteFile(m.DropConf, []byte("group:emerging-malware.rules\n"), 0o644)
	return m, fe, &now
}

func TestUpdateFlow(t *testing.T) {
	m, fe, now := newTest(t)
	if build, fetch := m.NeedsBuild(24); !build || !fetch {
		t.Fatal("first run must build and fetch")
	}
	fe.active = true
	if err := m.Update(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fe.calls[0], "suricata-update --suricata-conf /etc/suricata/suricata.yaml --disable-conf") ||
		!strings.Contains(fe.calls[0], "--drop-conf "+m.DropConf) || strings.Contains(fe.calls[0], "--offline") {
		t.Errorf("update args: %s", fe.calls[0])
	}
	if last := fe.calls[len(fe.calls)-1]; last != "systemctl reload fwos-suricata" {
		t.Errorf("running engine must be reloaded, got %q", last)
	}
	os.WriteFile(m.RulesPath, []byte("# x\nalert tcp any any -> any any (sid:1;)\ndrop tcp any any -> any any (sid:2;)\n# alert disabled (sid:3;)\n"), 0o644)
	if build, _ := m.NeedsBuild(24); build {
		t.Error("nothing changed, no rebuild expected")
	}

	// Disabling a SID needs an offline rebuild, not a download.
	if err := m.Disable(2, "false positive"); err != nil {
		t.Fatal(err)
	}
	if err := m.Disable(2, ""); err == nil {
		t.Error("double disable accepted")
	}
	build, fetch := m.NeedsBuild(24)
	if !build || fetch {
		t.Fatalf("disable should need an offline build: build=%v fetch=%v", build, fetch)
	}
	fe.calls = nil
	if err := m.Update(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(fe.calls[0], "--offline") {
		t.Errorf("rebuild must be offline: %s", fe.calls[0])
	}
	dis, _ := os.ReadFile(filepath.Join(m.Dir, "disable.conf"))
	if !strings.Contains(string(dis), "\n2\n") {
		t.Errorf("disable.conf: %q", dis)
	}

	st := m.Status(context.Background())
	if !st.Active || st.Rules != 2 || st.DropRules != 1 || len(st.Disabled) != 1 || st.Disabled[0].Note != "false positive" {
		t.Errorf("status: %+v", st)
	}

	// Drop list changed by an apply: rebuild without download.
	os.WriteFile(m.DropConf, []byte("group:emerging-exploit.rules\n"), 0o644)
	if build, fetch := m.NeedsBuild(24); !build || fetch {
		t.Error("changed drop.conf should trigger an offline build")
	}
	*now = now.Add(25 * time.Hour)
	if _, fetch := m.NeedsBuild(24); !fetch {
		t.Error("stale rules should be fetched")
	}
}

func TestUpdateFailures(t *testing.T) {
	m, fe, _ := newTest(t)
	// No cache yet: --offline fails and falls back to a download.
	fe.fail["--offline"] = errors.New("no cache")
	if err := m.Update(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(fe.calls) < 2 || strings.Contains(fe.calls[1], "--offline") {
		t.Errorf("expected download fallback: %q", fe.calls)
	}
	os.WriteFile(m.RulesPath, []byte("alert ip any any -> any any (sid:1;)\n"), 0o644)
	if _, fetch := m.NeedsBuild(24); fetch {
		t.Error("fallback download should count as a fetch")
	}
	if fe.calls[len(fe.calls)-1] == "systemctl reload fwos-suricata" {
		t.Error("inactive engine must not be reloaded")
	}

	fe.fail = map[string]error{"suricata-update": errors.New("exit 1")}
	if err := m.Update(context.Background(), true); err == nil {
		t.Fatal("expected failure")
	}
	if st := m.Status(context.Background()); !strings.Contains(st.LastError, "exit 1") {
		t.Errorf("error not recorded: %+v", st)
	}

	m.busy.Lock()
	if err := m.Update(context.Background(), true); err != ErrBusy {
		t.Errorf("concurrent update must be refused, got %v", err)
	}
	m.busy.Unlock()
}
