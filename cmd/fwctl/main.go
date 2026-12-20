// fwctl manages an fwos firewall: validate, render, apply with
// commit-confirm, and serve the web UI.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"fwos/internal/apply"
	"fwos/internal/backup"
	"fwos/internal/blocklist"
	"fwos/internal/brand"
	"fwos/internal/config"
	"fwos/internal/hasync"
	"fwos/internal/inspect"
	"fwos/internal/netinfo"
	"fwos/internal/render"
	"fwos/internal/setup"
	"fwos/internal/update"
	"fwos/internal/users"
	"fwos/internal/wan"
	"fwos/internal/web"
)

// version is set at build time (-ldflags "-X main.version=0.10.1").
var version = "dev"

// updateRepo is where 'fwctl update' looks for releases.
const updateRepo = "Saypul/fwos"

const usage = `fwctl - Bentara OS (fwos) firewall control

  fwctl validate [-c file]        check the candidate config
  fwctl render   [-c file] [-o dir]  print the ruleset, or write all files to dir
  fwctl apply    [-confirm 120]   activate the candidate (0 = no auto-rollback)
  fwctl confirm                   keep the last apply
  fwctl rollback                  return to the last confirmed state
  fwctl status                    show pending/dirty state
  fwctl passwd [-u name]          set a panel account's password (default admin)
  fwctl user list|add <name> <role>|del <name>|role <name> <role>|reset-2fa <name>
                                  panel accounts (roles: admin, operator, viewer)
  fwctl serve                     run the web UI
  fwctl setup                     first-boot console wizard (run by fwos-setup.service)
  fwctl init [-allow cidr,...]    write config.yaml from the installer's network (run by the ISO installer)
  fwctl netcheck <cidr>...        print the networks of the given prefixes, or fail if one is invalid
  fwctl blocklist status          feeds, manual blocks and active auto-bans
  fwctl blocklist update          download feeds now
  fwctl blocklist add <ip/cidr|domain> [-for 24h] [-comment text]
  fwctl blocklist del <ip/cidr|domain>   remove a manual block
  fwctl blocklist unban <ip>      lift an auto-ban
  fwctl wan                       multi-WAN gateway health and the active default route
  fwctl wan-monitor [-c file]     run the gateway monitor in the foreground (fwos-web runs it normally)
  fwctl ha status|secret|sync      high availability: state, set the shared secret, push the config to the secondary
  fwctl ha-notify <type> <name> <state> [prio]  VRRP transition hook (run by keepalived)
  fwctl token list|add <name> <role> [allowed-cidr...]|del <name>   API tokens (/api/v1)
  fwctl inspect-proxy [-c file]    run the TLS inspection proxy in the foreground (fwos-web runs it normally)
  fwctl backup [-o file] [-password]   archive /etc/fwos (config, keys, passwords); asks for an encryption password
  fwctl restore <file> [-with-password]  restore a backup (its config becomes the candidate) or a config.yaml
  fwctl history [show|restore <id>]     applied configuration versions
  fwctl packages                  install the Debian packages newer features need (dnsmasq-base, chrony)
  fwctl version                   print the installed version
  fwctl update [-check] [-tag v0.11.0] [-force]
                                  install the latest (or given) GitHub release in place
  fwctl update -set-token         store the GitHub token used to read a private repository
  fwctl boot-check                revert an apply left unconfirmed by a reboot (run by systemd)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	self, _ := os.Executable()
	a := apply.New(self)
	bl := blocklist.New(filepath.Join(a.StateDir(), "blocklist"))
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("c", a.CandidatePath(), "config file")
	outDir := fs.String("o", "", "output directory (render) or file (backup)")
	confirm := fs.Int("confirm", 120, "seconds before automatic rollback (apply)")
	check := fs.Bool("check", false, "only show whether an update is available (update)")
	tag := fs.String("tag", "", "release to install, e.g. v0.11.0 (update; default: latest)")
	force := fs.Bool("force", false, "reinstall even if the release is not newer (update)")
	setToken := fs.Bool("set-token", false, "store a GitHub token in /etc/fwos/github-token (update)")
	encrypt := fs.Bool("password", false, "encrypt the backup with a password (backup)")
	userName := fs.String("u", "admin", "account (passwd)")
	withPass := fs.Bool("with-password", false, "also restore the panel password (restore)")
	allow := fs.String("allow", "", "networks allowed to reach SSH and the web UI (init; default: the management subnet)")
	fs.Parse(args)

	var err error
	switch cmd {
	case "validate":
		var c *config.Config
		if c, err = config.Load(*cfgPath); err == nil {
			_, err = render.All(c, nil)
		}
		if err == nil {
			fmt.Println("config OK")
		}
	case "render":
		err = renderCmd(*cfgPath, *outDir)
	case "apply":
		var c *config.Config
		if c, err = config.Load(*cfgPath); err == nil {
			err = bl.Preserve(func() error { return a.ApplyNote(c, time.Duration(*confirm)*time.Second, "fwctl") })
		}
		if err == nil && *confirm > 0 {
			fmt.Printf("applied. Run 'fwctl confirm' within %ds or it will be rolled back.\n", *confirm)
		} else if err == nil {
			fmt.Println("applied.")
		}
	case "confirm":
		if err = a.Confirm(); err == nil {
			fmt.Println("confirmed.")
		}
	case "rollback":
		if err = bl.Preserve(a.Rollback); err == nil {
			fmt.Println("rolled back to last confirmed state.")
		}
	case "boot-check":
		var reverted bool
		if reverted, err = a.BootCheck(); reverted && err == nil {
			fmt.Println("unconfirmed apply found at boot: reverted to last confirmed state")
		}
	case "status":
		if t, ok := a.Pending(); ok {
			fmt.Printf("PENDING: auto-rollback in %s\n", time.Until(t).Round(time.Second))
		} else {
			fmt.Println("no pending apply")
			if out, err := a.Outdated(); err == nil && len(out) > 0 {
				fmt.Printf("rules of this version not applied yet (%s): run 'fwctl apply' to apply the running config again\n", strings.Join(out, ", "))
			}
		}
	case "passwd":
		err = passwd(users.New(a.StateDir()), *userName)
	case "blocklist":
		err = blocklistCmd(a, bl, fs.Args())
	case "setup":
		err = setup.Run(setup.Env{In: stdin, Out: os.Stdout, Secret: readSecret, Hash: web.HashPassword,
			NICs: netinfo.Physical(), Detected: setup.LoadDetected(filepath.Join(a.StateDir(), "installer-net")), Applier: a})
	case "init":
		err = initCmd(a, *allow)
	case "wan":
		err = wanStatus(wan.StatePath)
	case "wan-monitor":
		path := *cfgPath
		if path == a.CandidatePath() {
			path = a.RunningPath()
		}
		state := wan.StatePath
		if v := os.Getenv("FWOS_WAN_STATE"); v != "" {
			state = v
		}
		m := wan.New(func() (*config.Config, error) { return config.Load(path) }, state)
		m.Loop(context.Background())
	case "ha-notify":
		err = haNotify(fs.Args())
	case "ha":
		err = haCmd(a, fs.Args())
	case "inspect-proxy":
		path := *cfgPath
		if path == a.CandidatePath() {
			path = a.RunningPath()
		}
		err = inspectProxy(path, filepath.Join(a.StateDir(), "tlsinspect"))
	case "token":
		err = tokenCmd(users.New(a.StateDir()), fs.Args())
	case "user":
		err = userCmd(users.New(a.StateDir()), fs.Args())
	case "backup":
		err = backupCmd(a, *outDir, *encrypt)
	case "restore":
		err = restoreCmd(a, fs.Args(), *withPass)
	case "history":
		err = historyCmd(a, fs.Args())
	case "packages":
		var got []string
		if got, err = update.EnsurePackages(context.Background()); err == nil {
			if len(got) == 0 {
				fmt.Println("all packages present")
			} else {
				fmt.Println("installed:", strings.Join(got, " "))
			}
		}
	case "version":
		fmt.Println(version)
	case "update":
		err = updateCmd(a, *check, *force, *setToken, *tag)
	case "netcheck":
		err = netcheck(fs.Args())
	case "serve":
		var s *web.Server
		if s, err = web.New(a); err == nil {
			s.Version, s.UpdateRepo = version, updateRepo
			err = s.ListenAndServe()
		}
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// initCmd builds the candidate config from the network the Debian
// installer configured, so first boot applies it without questions.
func initCmd(a *apply.Applier, allow string) error {
	if _, err := os.Stat(a.CandidatePath()); err == nil {
		return fmt.Errorf("%s already exists", a.CandidatePath())
	}
	d := setup.LoadDetected(filepath.Join(a.StateDir(), "installer-net"))
	if d.Dev == "" || d.Addr == "" {
		return fmt.Errorf("installer network unknown (installer-net has no DEV/ADDR)")
	}
	p := netip.MustParsePrefix(d.Addr)
	ans := setup.Answers{Dev: d.Dev, VLAN: d.VLAN, Addr: d.Addr, Gateway: d.Gateway, DNS: d.DNS,
		MgmtAllow: strings.FieldsFunc(allow, func(r rune) bool { return r == ',' || r == ' ' })}
	d.Links(&ans)
	if len(ans.DNS) == 0 && ans.Gateway != "" {
		ans.DNS = []string{ans.Gateway}
	}
	if len(ans.MgmtAllow) == 0 {
		ans.MgmtAllow = []string{p.Masked().String()}
	}
	c, err := setup.Build(ans)
	if err != nil {
		return err
	}
	if err := c.Save(a.CandidatePath()); err != nil {
		return err
	}
	dev := d.Dev
	if d.VLAN > 0 {
		dev = fmt.Sprintf("%s VLAN %d", d.Dev, d.VLAN)
	}
	fmt.Printf("config written: %s on %s, SSH & web from %s\n", d.Addr, dev, strings.Join(ans.MgmtAllow, ", "))
	return nil
}

func updateCmd(a *apply.Applier, check, force, setToken bool, tag string) error {
	if setToken {
		tok, err := readSecret("GitHub token (read-only access to " + updateRepo + "): ")
		if err != nil {
			return err
		}
		if err := update.SaveToken(a.StateDir(), tok); err != nil {
			return err
		}
		fmt.Println("token saved to", update.TokenPath(a.StateDir()))
		return nil
	}
	token := update.LoadToken(a.StateDir())
	u := &update.Updater{Repo: updateRepo, Token: token, API: "https://api.github.com", Client: &http.Client{Timeout: 5 * time.Minute}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r, err := u.Release(ctx, tag)
	if err != nil {
		return err
	}
	fmt.Printf("installed: %s   available: %s\n", version, r.Version())
	if tag == "" && !force && !update.Newer(r.Version(), version) {
		fmt.Println("already up to date")
		return nil
	}
	if check {
		return nil
	}
	files, err := u.Upgrade(ctx, r, a.Root)
	for _, f := range files {
		fmt.Println("  updated", f)
	}
	if err != nil {
		return err
	}
	if err := a.Run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	// The firewall keeps its active ruleset; only the panel runs the old
	// binary until restarted.
	if err := a.Run("systemctl", "try-restart", "fwos-web.service"); err != nil {
		return err
	}
	fmt.Printf(brand.Name+" %s installed. Ruleset changes of the new version take effect on the next apply (panel: Terapkan, or 'fwctl apply').\n", r.Version())
	return nil
}

func netcheck(args []string) error {
	var nets []string
	for _, arg := range args {
		for _, v := range strings.FieldsFunc(arg, func(r rune) bool { return r == ',' || r == ' ' }) {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return fmt.Errorf("%q is not a CIDR prefix", v)
			}
			nets = append(nets, p.Masked().String())
		}
	}
	if len(nets) == 0 {
		return fmt.Errorf("no network given")
	}
	fmt.Println(strings.Join(nets, ", "))
	return nil
}

func renderCmd(path, out string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	files, err := render.All(c, nil)
	if err != nil {
		return err
	}
	if out == "" {
		fmt.Print(files[render.NftFile])
		return nil
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(out, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(files[n]), 0o644); err != nil {
			return err
		}
		fmt.Println(p)
	}
	return nil
}

// stdin is shared: a second bufio.Reader on os.Stdin could swallow input
// buffered by the first.
var stdin = bufio.NewReader(os.Stdin)

// readSecret reads a line without echo when attached to a terminal.
func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if exec.Command("stty", "-F", "/dev/tty", "-echo").Run() == nil {
		defer func() { exec.Command("stty", "-F", "/dev/tty", "echo").Run(); fmt.Fprintln(os.Stderr) }()
	}
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readNewPassword() (string, error) {
	p1, err := readSecret("New password: ")
	if err != nil {
		return "", err
	}
	if len(p1) < users.MinPassword {
		return "", fmt.Errorf("password must be at least %d characters", users.MinPassword)
	}
	p2, err := readSecret("Repeat: ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", fmt.Errorf("passwords do not match")
	}
	return p1, nil
}

func passwd(st *users.Store, name string) error {
	pw, err := readNewPassword()
	if err != nil {
		return err
	}
	if err := st.SetPassword(name, pw); err != nil {
		return err
	}
	fmt.Println("password updated for", name)
	return nil
}

func userCmd(st *users.Store, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		for _, u := range st.List() {
			twofa := "-"
			if u.Has2FA() {
				twofa = "2fa"
			}
			last := "never"
			if !u.LastLogin.IsZero() {
				last = u.LastLogin.Local().Format("2006-01-02 15:04") + " " + u.LastIP
			}
			fmt.Printf("%-16s %-9s %-4s %s\n", u.Name, u.Role, twofa, last)
		}
		return nil
	}
	need := map[string]int{"add": 3, "del": 2, "role": 3, "reset-2fa": 2}[args[0]]
	if need == 0 || len(args) != need {
		return fmt.Errorf("usage: fwctl user list|add <name> <role>|del <name>|role <name> <role>|reset-2fa <name>")
	}
	switch args[0] {
	case "add":
		pw, err := readNewPassword()
		if err != nil {
			return err
		}
		return st.Add(args[1], args[2], pw)
	case "del":
		return st.Delete(args[1])
	case "role":
		if !slices.Contains(users.Roles, args[2]) {
			return fmt.Errorf("role must be one of %v", users.Roles)
		}
		return st.Update(args[1], func(u *users.User) error { u.Role = args[2]; return nil })
	default:
		if err := st.Update(args[1], func(u *users.User) error { u.TOTP, u.Recovery, u.TOTPLast = "", nil, 0; return nil }); err != nil {
			return err
		}
		fmt.Println("second factor removed; the account sets it up again after signing in")
		return nil
	}
}

func blocklistCmd(a *apply.Applier, bl *blocklist.Manager, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: fwctl blocklist status|update|add|del|unban")
	}
	running := func() (*config.Config, error) {
		c, err := config.Load(a.RunningPath())
		if err != nil {
			return nil, fmt.Errorf("no running config yet, run 'fwctl apply' first: %w", err)
		}
		return c, nil
	}
	arg := func() (string, error) {
		if len(args) < 2 {
			return "", fmt.Errorf("missing address")
		}
		return args[1], nil
	}
	switch args[0] {
	case "status":
		st := bl.Status()
		fmt.Printf("last feed update: %s\n", st.LastUpdate.Local().Format(time.DateTime))
		for name, f := range st.Feeds {
			fmt.Printf("  feed %-20s %6d entries  %s\n", name, f.Count, f.Error)
		}
		for _, e := range st.Manual {
			exp := "permanent"
			if !e.Expires.IsZero() {
				exp = "until " + e.Expires.Local().Format(time.DateTime)
			}
			fmt.Printf("  manual %-20s %s %s\n", e.Addr, exp, e.Comment)
		}
		for _, e := range st.Domains {
			exp := "permanent"
			if !e.Expires.IsZero() {
				exp = "until " + e.Expires.Local().Format(time.DateTime)
			}
			fmt.Printf("  domain %-20s %s %s -> %s %s\n", e.Name, exp, e.Comment, strings.Join(e.Addrs, ","), e.Error)
		}
		for _, b := range bl.AutoBans() {
			fmt.Printf("  auto   %-20s %s left\n", b.Addr, time.Duration(b.Expires)*time.Second)
		}
		return nil
	case "update":
		c, err := running()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := bl.Update(ctx, c.Blocklist.Feeds); err != nil {
			return err
		}
		fmt.Println("feeds updated")
		return nil
	case "add":
		addr, err := arg()
		if err != nil {
			return err
		}
		sub := flag.NewFlagSet("add", flag.ExitOnError)
		dur := sub.Duration("for", 0, "block duration (0 = permanent)")
		comment := sub.String("comment", "", "comment")
		sub.Parse(args[2:])
		c, err := running()
		if err != nil {
			return err
		}
		if !blocklist.IsAddr(addr) {
			e, err := bl.AddDomain(context.Background(), addr, *comment, *dur, blocklist.Protected(c))
			if err == nil {
				fmt.Printf("blocked %s: %s (re-resolved every %s by fwos-web)\n", e.Name, strings.Join(e.Addrs, ", "), blocklist.ResolveEvery)
			}
			return err
		}
		return bl.Add(addr, *comment, *dur, blocklist.Protected(c))
	case "del":
		addr, err := arg()
		if err != nil {
			return err
		}
		if p, perr := config.ParsePrefix(addr); perr == nil {
			return bl.Remove(p.String())
		}
		name, err := blocklist.NormalizeDomain(addr)
		if err != nil {
			return err
		}
		return bl.RemoveDomain(name)
	case "unban":
		addr, err := arg()
		if err != nil {
			return err
		}
		return bl.Unban(addr)
	}
	return fmt.Errorf("unknown blocklist command %q", args[0])
}

func wanStatus(path string) error {
	st, err := wan.LoadState(path)
	if err != nil {
		return fmt.Errorf("no monitor state (multi-WAN off, or fwos-web not running): %w", err)
	}
	route := st.Route
	if route == "" {
		route = "fallback by priority (no healthy gateway or monitor idle)"
	}
	fmt.Printf("mode %s, default route: %s (updated %s)\n\n", st.Mode, route, st.Updated.Local().Format("15:04:05"))
	fmt.Printf("%-12s %-10s %-16s %-16s %-5s %-8s %-6s %s\n", "GATEWAY", "DEV", "VIA", "MONITOR", "UP", "RTT", "LOSS", "ACTIVE")
	for _, g := range st.Gateways {
		up := "down"
		switch {
		case g.Disabled:
			up = "off"
		case g.Up:
			up = "up"
		}
		fmt.Printf("%-12s %-10s %-16s %-16s %-5s %-8s %-6s %v\n", g.Name, g.Dev, g.Via, g.Monitor, up,
			g.RTT.Round(100*time.Microsecond), fmt.Sprintf("%d%%", g.Loss), g.Active)
	}
	for i, e := range st.Events {
		if i == 10 {
			break
		}
		fmt.Printf("%s  %s\n", e.Time.Local().Format("02/01 15:04:05"), e.Text)
	}
	return nil
}

func backupCmd(a *apply.Applier, out string, encrypt bool) error {
	host := "bentara"
	if c, err := config.Load(a.RunningPath()); err == nil {
		host = c.System.Hostname
	}
	data, m, err := backup.Create(a.StateDir(), version, host)
	if err != nil {
		return err
	}
	ext := ".tar.gz"
	if encrypt {
		pw, err := readSecret("Backup password (min 8): ")
		if err != nil {
			return err
		}
		pw2, err := readSecret("Again: ")
		if err != nil {
			return err
		}
		if pw != pw2 || len(pw) < 8 {
			return fmt.Errorf("passwords differ or shorter than 8 characters")
		}
		if data, err = backup.Encrypt(data, pw); err != nil {
			return err
		}
		ext = ".bbk"
	}
	if out == "" {
		out = fmt.Sprintf("%s-backup-%s%s", host, time.Now().Format("20060102-1504"), ext)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		return err
	}
	fmt.Printf("%s: %d files, %d bytes%s\n", out, len(m.Files), len(data), map[bool]string{true: ", encrypted", false: " (NOT encrypted: contains keys and passwords)"}[encrypt])
	return nil
}

func restoreCmd(a *apply.Applier, args []string, withPass bool) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: fwctl restore <file>")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if !backup.Encrypted(data) && !strings.HasPrefix(string(data), "\x1f\x8b") {
		c, err := config.Load(args[0])
		if err == nil {
			err = c.Validate()
		}
		if err != nil {
			return err
		}
		if err := c.Save(a.CandidatePath()); err != nil {
			return err
		}
		fmt.Println("config restored as the candidate; review with 'fwctl render' and run 'fwctl apply'")
		return nil
	}
	pw := ""
	if backup.Encrypted(data) {
		if pw, err = readSecret("Backup password: "); err != nil {
			return err
		}
	}
	m, files, err := backup.Restore(a.StateDir(), data, pw, withPass)
	if err != nil {
		return err
	}
	fmt.Printf("restored %d files from %s (%s, version %s); the configuration is now the candidate: run 'fwctl apply'\n",
		len(files), m.Host, m.Time.Local().Format("2006-01-02 15:04"), m.Version)
	return nil
}

func historyCmd(a *apply.Applier, args []string) error {
	if len(args) == 2 && (args[0] == "show" || args[0] == "restore") {
		b, err := a.VersionData(args[1])
		if err != nil {
			return err
		}
		if args[0] == "show" {
			os.Stdout.Write(b)
			return nil
		}
		return restoreCmd(a, []string{writeTemp(b)}, false)
	}
	for _, v := range a.Versions() {
		fmt.Printf("%-18s %s  %-11s %s\n", v.ID, v.Time.Local().Format("2006-01-02 15:04"), v.Status, v.Note)
	}
	return nil
}

func writeTemp(b []byte) string {
	f, err := os.CreateTemp("", "fwos-version-*.yaml")
	if err != nil {
		return ""
	}
	f.Write(b)
	f.Close()
	return f.Name()
}

const haStateFile = "/run/fwos/ha-state.json"

// haNotify records a VRRP transition and moves the connection state the
// way conntrackd's primary-backup script does.
func haNotify(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: fwctl ha-notify <type> <name> <state> [priority]")
	}
	state := strings.ToUpper(args[2])
	os.MkdirAll(filepath.Dir(haStateFile), 0o755)
	b, _ := json.Marshal(map[string]any{"state": state, "time": time.Now()})
	os.WriteFile(haStateFile, b, 0o644)
	conf := "/etc/fwos/conntrackd.conf"
	if _, err := os.Stat(conf); err != nil {
		return nil
	}
	ctd := func(flag string) { exec.Command("conntrackd", "-C", conf, flag).Run() }
	switch state {
	case "MASTER":
		ctd("-c") // commit the replicated connections into the kernel
		ctd("-f") // flush the caches
		ctd("-R") // resync with the kernel table
		ctd("-B") // send a bulk update to the backup
	case "BACKUP":
		ctd("-t") // shorten the kernel timers of stale entries
		ctd("-n") // ask the master for a resync
	case "FAULT":
		ctd("-t")
	}
	return nil
}

func haCmd(a *apply.Applier, args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "secret":
		sec, err := readSecret("Shared HA secret (same on both nodes, min 16): ")
		if err != nil {
			return err
		}
		return hasync.SaveSecret(a.StateDir(), sec)
	case "status":
		c, err := config.Load(a.RunningPath())
		if err != nil {
			return err
		}
		if !c.HA.Enabled {
			fmt.Println("HA off")
			return nil
		}
		st := "unknown (keepalived not started yet)"
		if b, err := os.ReadFile(haStateFile); err == nil {
			var v struct {
				State string    `json:"state"`
				Time  time.Time `json:"time"`
			}
			json.Unmarshal(b, &v)
			st = v.State + " since " + v.Time.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Printf("role %s, peer %s, state %s\n", c.HA.Role, c.HA.Peer, st)
		for _, v := range c.HA.Virtual {
			fmt.Printf("  virtual %s on %s\n", v.Address, v.Interface)
		}
		return nil
	case "sync":
		c, err := config.Load(a.RunningPath())
		if err != nil {
			return err
		}
		if !c.HA.Enabled || c.HA.Role != "primary" {
			return fmt.Errorf("only the primary of an enabled HA pair pushes its config")
		}
		secret := hasync.LoadSecret(a.StateDir())
		if secret == "" {
			return fmt.Errorf("no HA secret: fwctl ha secret")
		}
		cfg, err := os.ReadFile(a.RunningPath())
		if err != nil {
			return err
		}
		msg, err := hasync.Pack(a.StateDir(), c.System.Hostname, cfg, secret)
		if err != nil {
			return err
		}
		if err := hasync.Push(context.Background(), c.HA.Peer, c.Management.WebPort, msg); err != nil {
			return err
		}
		fmt.Println("configuration pushed to", c.HA.Peer)
		return nil
	}
	return fmt.Errorf("usage: fwctl ha status|secret|sync")
}

func tokenCmd(st *users.Store, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		for _, t := range users.Tokens(st) {
			exp, last := "never", "never"
			if !t.Expires.IsZero() {
				exp = t.Expires.Local().Format("2006-01-02")
			}
			if !t.LastUsed.IsZero() {
				last = t.LastUsed.Local().Format("2006-01-02 15:04") + " " + t.LastIP
			}
			fmt.Printf("%-16s %-9s expires %-10s used %s %s\n", t.Name, t.Role, exp, last, strings.Join(t.Allow, ","))
		}
		return nil
	}
	switch {
	case args[0] == "add" && len(args) >= 3:
		secret, err := st.CreateToken(args[1], args[2], args[3:], 0)
		if err != nil {
			return err
		}
		fmt.Println(secret)
		fmt.Fprintln(os.Stderr, "keep this token: it is not shown again")
		return nil
	case args[0] == "del" && len(args) == 2:
		return st.DeleteToken(args[1])
	}
	return fmt.Errorf("usage: fwctl token list|add <name> <role> [cidr...]|del <name>")
}

func inspectProxy(cfgPath, caDir string) error {
	if v := os.Getenv("FWOS_INSPECT_CA_DIR"); v != "" {
		caDir = v
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ca, err := inspect.LoadCA(caDir, c.System.Hostname)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", config.InspectPort))
	if err != nil {
		return err
	}
	p := &inspect.Proxy{CA: ca, Policy: func() inspect.Policy {
		pol := inspect.BasicPolicy(c.Inspect)
		pol.BlockPage = func(w http.ResponseWriter, host, path, reason string) {
			http.Error(w, "BLOCKED "+host+path+": "+reason, http.StatusForbidden)
		}
		return pol
	}}
	return p.Serve(ln)
}
