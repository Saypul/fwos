package wan

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

func testConfig(mode string) *config.Config {
	return &config.Config{
		Interfaces: []config.Interface{
			{Name: "isp1", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "isp2", Dev: "ens20", Zone: "wan", Addresses: []string{"100.64.0.2/24"}},
		},
		WAN: config.WAN{Mode: mode, Interval: 1, DownAfter: 3, Gateways: []config.Gateway{
			{Name: "isp1", Interface: "isp1", Via: "45.0.0.1", Monitor: "1.1.1.1", Priority: 1, Weight: 2},
			{Name: "isp2", Interface: "isp2", Via: "100.64.0.1", Monitor: "8.8.8.8", Priority: 2, Weight: 1},
		}},
	}
}

func newTest(t *testing.T, c *config.Config, down map[string]bool) (*Monitor, *[]string) {
	var cmds []string
	m := New(func() (*config.Config, error) { return c, nil }, t.TempDir()+"/wan.json")
	m.Probe = func(_ context.Context, dev string, _ netip.Addr, _ time.Duration) (time.Duration, error) {
		if down[dev] {
			return 0, errors.New("timeout")
		}
		return 12 * time.Millisecond, nil
	}
	m.Run = func(name string, args ...string) error {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	return m, &cmds
}

func last(cmds *[]string) string { return (*cmds)[len(*cmds)-1] }

func TestFailover(t *testing.T) {
	down := map[string]bool{}
	m, cmds := newTest(t, testConfig("failover"), down)
	ctx := context.Background()
	m.Round(ctx)
	if got := last(cmds); got != "ip route replace default via 45.0.0.1 dev ens18 metric 10" {
		t.Fatalf("start: %s", got)
	}
	// One or two lost probes do not switch (hysteresis).
	down["ens18"] = true
	m.Round(ctx)
	m.Round(ctx)
	if got := last(cmds); !strings.Contains(got, "45.0.0.1") {
		t.Fatalf("switched too early: %s", got)
	}
	m.Round(ctx)
	if got := last(cmds); got != "ip route replace default via 100.64.0.1 dev ens20 metric 10" {
		t.Fatalf("after 3 failures: %s", got)
	}
	st := m.Status()
	if st.Gateways[0].Up || !st.Gateways[1].Active || st.Route != "isp2" || !strings.Contains(st.Events[0].Text, "route default lewat isp2") {
		t.Errorf("state = %+v", st)
	}
	// Back after two good probes.
	down["ens18"] = false
	m.Round(ctx)
	if got := last(cmds); !strings.Contains(got, "100.64.0.1") {
		t.Fatalf("switched back after one probe: %s", got)
	}
	m.Round(ctx)
	if got := last(cmds); !strings.Contains(got, "45.0.0.1") {
		t.Fatalf("not back on isp1: %s", got)
	}
	// Both down: the monitor's route goes, networkd's fallback remains.
	down["ens18"], down["ens20"] = true, true
	for range 3 {
		m.Round(ctx)
	}
	if got := last(cmds); got != "ip route del default metric 10" {
		t.Fatalf("all down: %s", got)
	}
	if st, err := LoadState(m.StatePath); err != nil || st.Route != "" || len(st.Gateways) != 2 {
		t.Errorf("state file: %+v %v", st, err)
	}
}

func TestBalance(t *testing.T) {
	down := map[string]bool{}
	m, cmds := newTest(t, testConfig("balance"), down)
	m.Round(context.Background())
	want := "ip route replace default metric 10 nexthop via 45.0.0.1 dev ens18 weight 2 nexthop via 100.64.0.1 dev ens20 weight 1"
	if got := last(cmds); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	// A gateway that is dead from the start is never used.
	down["ens18"] = true
	m2, cmds2 := newTest(t, testConfig("balance"), down)
	m2.Round(context.Background())
	if got := last(cmds2); got != "ip route replace default via 100.64.0.1 dev ens20 metric 10" {
		t.Fatalf("dead at start: %s", got)
	}
}

func TestDisabledAndOff(t *testing.T) {
	c := testConfig("failover")
	c.WAN.Gateways[0].Disabled = true
	m, cmds := newTest(t, c, map[string]bool{})
	m.Round(context.Background())
	if got := last(cmds); !strings.Contains(got, "100.64.0.1") {
		t.Fatalf("disabled gateway used: %s", got)
	}
	c.WAN.Gateways = nil
	m.Round(context.Background())
	if got := last(cmds); got != "ip route del default metric 10" {
		t.Fatalf("wan off: %s", got)
	}
}

func TestChecksum(t *testing.T) {
	// Echo request id 1 seq 1, no data: known checksum 0xf7fd.
	if got := checksum([]byte{8, 0, 0, 0, 0, 1, 0, 1}); got != 0xf7fd {
		t.Errorf("checksum = %#x", got)
	}
}

func TestBalanceBackup(t *testing.T) {
	c := testConfig("balance")
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "lte", Dev: "ens21", Zone: "wan", Addresses: []string{"192.168.8.2/24"}})
	c.WAN.Gateways[0].Weight, c.WAN.Gateways[1].Weight = 2, 3
	c.WAN.Gateways = append(c.WAN.Gateways, config.Gateway{Name: "lte", Interface: "lte", Via: "192.168.8.1", Monitor: "9.9.9.9", Priority: 3, Weight: 1, Backup: true})
	down := map[string]bool{}
	m, cmds := newTest(t, c, down)
	ctx := context.Background()
	m.Round(ctx)
	want := "ip route replace default metric 10 nexthop via 45.0.0.1 dev ens18 weight 2 nexthop via 100.64.0.1 dev ens20 weight 3"
	if got := last(cmds); got != want {
		t.Fatalf("both up:\n got %s\nwant %s", got, want)
	}
	down["ens18"] = true
	for range 3 {
		m.Round(ctx)
	}
	if got := last(cmds); got != "ip route replace default via 100.64.0.1 dev ens20 metric 10" {
		t.Fatalf("isp1 down: %s", got)
	}
	down["ens20"] = true
	for range 3 {
		m.Round(ctx)
	}
	if got := last(cmds); got != "ip route replace default via 192.168.8.1 dev ens21 metric 10" {
		t.Fatalf("both down, backup: %s", got)
	}
	if st := m.Status(); st.Route != "lte" {
		t.Errorf("route = %q", st.Route)
	}
	down["ens18"] = false
	for range 2 {
		m.Round(ctx)
	}
	if got := last(cmds); got != "ip route replace default via 45.0.0.1 dev ens18 metric 10" {
		t.Fatalf("isp1 back: %s", got)
	}
}
