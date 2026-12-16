package blocklist

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// Same shapes as the real Spamhaus / FireHOL files.
const (
	jsonFeed = `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"1.19.0.0/16","sblid":"SBL434604","rir":"apnic"}
{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
{"type":"metadata","timestamp":1797366404,"records":3}
`
	textFeed = `; Spamhaus DROP List 2026/12/15
1.10.16.0/20 ; SBL256894
1.19.5.0/24 ; SBL1
garbage-line
0.0.0.0/0 ; must be refused
,
`
	netsetFeed = `#
# firehol_level1
#
0.0.0.0/8
10.0.0.0/8
192.0.2.15
`
)

func TestParseFeed(t *testing.T) {
	ps, _, err := ParseFeed([]byte(jsonFeed))
	if err != nil || len(ps) != 3 || ps[2].String() != "2001:678:254::/48" {
		t.Fatalf("json: %v %v", ps, err)
	}
	ps, skipped, err := ParseFeed([]byte(textFeed))
	if err != nil || len(ps) != 2 || skipped != 2 {
		t.Fatalf("text: %v skipped=%d %v", ps, skipped, err)
	}
	ps, _, err = ParseFeed([]byte(netsetFeed))
	if err != nil || len(ps) != 3 || ps[2].String() != "192.0.2.15/32" {
		t.Fatalf("netset: %v %v", ps, err)
	}
	if _, _, err := ParseFeed([]byte("<html><body>503 Service Unavailable</body></html>")); err == nil {
		t.Fatal("an HTML error page must not be accepted as an (empty) feed")
	}
}

func TestAggregate(t *testing.T) {
	var in []netip.Prefix
	for _, s := range []string{"1.19.5.0/24", "1.19.0.0/16", "1.10.16.0/20", "1.19.0.0/16", "2001:db8::/32", "2001:db8:1::/48"} {
		in = append(in, netip.MustParsePrefix(s))
	}
	got := aggregate(in)
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if strings.Join(s, " ") != "1.10.16.0/20 1.19.0.0/16 2001:db8::/32" {
		t.Errorf("aggregate = %v", s)
	}
}

type fakeNft struct {
	calls []string
	fail  error
}

func (f *fakeNft) run(stdin []byte, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " ")+"\n"+string(stdin))
	return nil, f.fail
}

func newTest(t *testing.T, feeds map[string]string) (*Manager, *fakeNft, *time.Time) {
	t.Helper()
	fn := &fakeNft{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	m := &Manager{Dir: t.TempDir(), Nft: fn.run, Now: func() time.Time { return now },
		Fetch: func(_ context.Context, url string) (io.ReadCloser, error) {
			body, ok := feeds[url]
			if !ok {
				return nil, errors.New("HTTP 503")
			}
			return io.NopCloser(strings.NewReader(body)), nil
		}}
	return m, fn, &now
}

var testFeeds = []config.Feed{{Name: "a", URL: "https://a/"}, {Name: "b", URL: "https://b/"}, {Name: "off", URL: "https://off/", Disabled: true}}

func TestUpdateAtomicAndFallback(t *testing.T) {
	feeds := map[string]string{"https://a/": jsonFeed, "https://b/": textFeed}
	m, fn, _ := newTest(t, feeds)
	if err := m.Update(context.Background(), testFeeds); err != nil {
		t.Fatal(err)
	}
	tx := fn.calls[len(fn.calls)-1]
	if !strings.HasPrefix(tx, "-f -\nflush set inet fwos bl_feed_v4\nflush set inet fwos bl_feed_v6\n") {
		t.Fatalf("update must flush and refill in one transaction:\n%s", tx)
	}
	// 1.19.5.0/24 (feed b) is inside 1.19.0.0/16 (feed a) and is merged away.
	if !strings.Contains(tx, "add element inet fwos bl_feed_v4 { 1.10.16.0/20, 1.19.0.0/16 }") ||
		!strings.Contains(tx, "bl_feed_v6 { 2001:678:254::/48 }") {
		t.Fatalf("unexpected elements:\n%s", tx)
	}
	file, _ := os.ReadFile(filepath.Join(m.Dir, "feeds.nft"))
	if !strings.Contains(string(file), "1.19.0.0/16") || strings.Contains(string(file), "flush") {
		t.Errorf("feeds.nft must hold only elements: %s", file)
	}
	st := m.Status()
	if st.Feeds["a"].Count != 3 || st.Feeds["b"].Count != 2 || len(st.Feeds) != 2 {
		t.Errorf("status: %+v", st.Feeds)
	}

	// Feed a goes down: its last good copy keeps protecting.
	delete(feeds, "https://a/")
	err := m.Update(context.Background(), testFeeds)
	if err == nil || !strings.Contains(err.Error(), "last good copy") {
		t.Fatalf("expected partial failure, got %v", err)
	}
	if tx := fn.calls[len(fn.calls)-1]; !strings.Contains(tx, "1.10.16.0/20") {
		t.Errorf("cached feed a dropped after a failed download:\n%s", tx)
	}
	if st := m.Status(); st.Feeds["a"].Error == "" || st.Feeds["a"].Count != 3 {
		t.Errorf("failure not recorded: %+v", st.Feeds["a"])
	}
}

func TestUpdateRejectedByNftKeepsFile(t *testing.T) {
	m, fn, _ := newTest(t, map[string]string{"https://a/": jsonFeed, "https://b/": textFeed})
	if err := m.Update(context.Background(), testFeeds); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(filepath.Join(m.Dir, "feeds.nft"))
	fn.fail = errors.New("table missing")
	if err := m.Update(context.Background(), testFeeds[:1]); err == nil {
		t.Fatal("expected error")
	}
	now, _ := os.ReadFile(filepath.Join(m.Dir, "feeds.nft"))
	if string(now) != string(good) {
		t.Error("feeds.nft must only change after nft accepted it")
	}
}

func TestManualBlocks(t *testing.T) {
	m, fn, now := newTest(t, nil)
	protected := []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("10.255.0.1/32")}

	if err := m.Add("10.255.0.1", "", 0, protected); err == nil || !strings.Contains(err.Error(), "dilindungi") {
		t.Fatalf("gateway must be protected: %v", err)
	}
	if err := m.Add("10.0.0.0/7", "", 0, protected); err == nil {
		t.Fatal("too-wide prefix accepted")
	}
	if err := m.Add("203.0.113.9", "scanner", time.Hour, protected); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fn.calls[len(fn.calls)-1], "bl_manual_v4 { 203.0.113.9/32 timeout 3600s }") {
		t.Errorf("live add wrong: %v", fn.calls)
	}
	if err := m.Add("203.0.113.0/24", "", 0, protected); err == nil || !strings.Contains(err.Error(), "tercakup") {
		t.Fatalf("overlapping manual block must be refused: %v", err)
	}
	if err := m.Add("2001:db8::/32", "", 0, protected); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(30 * time.Minute)
	if err := m.Sync(); err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(filepath.Join(m.Dir, "manual.nft"))
	if !strings.Contains(string(file), "203.0.113.9/32 timeout 1800s") || !strings.Contains(string(file), "bl_manual_v6 { 2001:db8::/32 }") {
		t.Errorf("sync should write remaining timeouts: %s", file)
	}

	*now = now.Add(31 * time.Minute)
	if got := m.Status().Manual; len(got) != 1 || got[0].Addr != "2001:db8::/32" {
		t.Errorf("expired block still listed: %+v", got)
	}
	if err := m.Remove("2001:db8::/32"); err != nil {
		t.Fatal(err)
	}
	if len(m.Status().Manual) != 0 {
		t.Error("remove failed")
	}
}

func TestAutoBansParse(t *testing.T) {
	m, _, _ := newTest(t, nil)
	m.Nft = func(_ []byte, args ...string) ([]byte, error) {
		if args[len(args)-1] == "bl_auto_v4" {
			return []byte(`{"nftables": [{"metainfo": {"version": "1.0.2"}}, {"set": {"family": "inet", "name": "bl_auto_v4", "table": "fwos", "type": "ipv4_addr", "flags": ["timeout"], "timeout": 3600, "elem": [{"elem": {"val": "192.0.2.7", "timeout": 3600, "expires": 599}}, {"elem": {"val": "198.51.100.1", "timeout": 3600, "expires": 3000}}]}}]}`), nil
		}
		return []byte(`{"nftables": [{"set": {"name": "bl_auto_v6"}}]}`), nil
	}
	bans := m.AutoBans()
	if len(bans) != 2 || bans[0].Addr != "198.51.100.1" || bans[1].Expires != 599 {
		t.Errorf("bans = %+v", bans)
	}
}

// TestKernelIntegration loads a real rendered ruleset into a throw-away
// network namespace and drives the manager against the real nft.
func TestKernelIntegration(t *testing.T) {
	if os.Geteuid() != 0 || exec.Command("ip", "netns", "add", "fwosbltest").Run() != nil {
		t.Skip("needs root and ip netns")
	}
	defer exec.Command("ip", "netns", "del", "fwosbltest").Run()
	netnsNft := func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", "fwosbltest", "nft"}, args...)...)
		if stdin != nil {
			cmd.Stdin = strings.NewReader(string(stdin))
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return out, errors.New(string(out))
		}
		return out, nil
	}

	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ruleset, err := render.Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ruleset = strings.Replace(ruleset, render.BlocklistDir, dir, 1)
	if _, err := netnsNft([]byte(ruleset), "-f", "-"); err != nil {
		t.Fatalf("ruleset: %v", err)
	}

	feeds := map[string]string{"https://a/": jsonFeed, "https://b/": textFeed + netsetFeed}
	list := append([]config.Feed{}, testFeeds...)
	// Optionally exercise real downloaded lists: FWOS_FEED_DIR=/path/with/*.json|txt|netset
	if d := os.Getenv("FWOS_FEED_DIR"); d != "" {
		files, _ := filepath.Glob(filepath.Join(d, "*"))
		for i, f := range files {
			b, _ := os.ReadFile(f)
			feeds["https://real/"+filepath.Base(f)] = string(b)
			list = append(list, config.Feed{Name: "real" + string(rune('a'+i)), URL: "https://real/" + filepath.Base(f)})
		}
	}
	m, _, _ := newTest(t, feeds)
	m.Dir, m.Nft, m.Now = dir, netnsNft, time.Now
	if err := m.Update(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	if err := m.Update(context.Background(), list); err != nil {
		t.Fatalf("second update (flush + refill) failed: %v", err)
	}
	if err := m.Add("203.0.113.9", "x", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Add("2001:db8::/32", "", 0, nil); err != nil {
		t.Fatal(err)
	}
	// Domains overlapping each other and a manual block load cleanly.
	m.Resolve = fakeDNS(map[string][]string{"a.example": {"203.0.113.9", "198.51.100.20", "3fff::5"}, "b.example": {"198.51.100.20"}})
	if _, err := m.AddDomain(context.Background(), "a.example", "", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddDomain(context.Background(), "b.example", "", 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := netnsNft(nil, "add", "element", "inet", "fwos", "bl_auto_v4", "{ 192.0.2.7 timeout 10m }"); err != nil {
		t.Fatal(err)
	}
	bans := m.AutoBans()
	if len(bans) != 1 || bans[0].Addr != "192.0.2.7" || bans[0].Expires < 590 {
		t.Fatalf("auto bans from kernel: %+v", bans)
	}

	// The boot path: the full ruleset reloads together with the element files.
	if _, err := netnsNft([]byte(ruleset), "-f", "-"); err != nil {
		t.Fatalf("reload with element files: %v", err)
	}
	m.RestoreAutoBans(bans)
	out, _ := netnsNft(nil, "list", "table", "inet", "fwos")
	for _, want := range []string{"1.19.0.0/16", "2001:678:254::/48", "203.0.113.9 timeout ", "2001:db8::/32", "192.0.2.7 timeout", "198.51.100.20,", "3fff::5 timeout"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("after reload, table lacks %s", want)
		}
	}
	if err := m.Unban("192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove("203.0.113.9/32"); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedIncludesVPNServer(t *testing.T) {
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, _, _ := newTest(t, nil)
	if err := m.Add("10.99.0.1", "", time.Hour, Protected(c)); err == nil {
		t.Error("blocking the VPN server address must be refused")
	}
}
