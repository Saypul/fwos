// Package config defines the fwos configuration model: a single YAML file
// that is the source of truth for interfaces, routes and firewall policy.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"fwos/internal/apps"
)

type Config struct {
	System     System      `yaml:"system"`
	Management Management  `yaml:"management"`
	Interfaces []Interface `yaml:"interfaces"`
	Bonds      []Bond      `yaml:"bonds,omitempty"`
	Bridges    []Bridge    `yaml:"bridges,omitempty"`
	Routes     []Route     `yaml:"routes,omitempty"`
	Objects    []Object    `yaml:"objects,omitempty"`
	Rules      []Rule      `yaml:"rules,omitempty"`
	Blocklist  Blocklist   `yaml:"blocklist,omitempty"`
	WireGuard  WireGuard   `yaml:"wireguard,omitempty"`
	IDS        IDS         `yaml:"ids,omitempty"`
	DDoS       DDoS        `yaml:"ddos,omitempty"`
	NAT        NAT         `yaml:"nat,omitempty"`
	WAN        WAN         `yaml:"wan,omitempty"`
	DHCP       DHCP        `yaml:"dhcp,omitempty"`
	DNS        DNS         `yaml:"dns,omitempty"`
	NTP        NTP         `yaml:"ntp,omitempty"`
	GeoIP      GeoIP       `yaml:"geoip,omitempty"`
	Notify     Notify      `yaml:"notify,omitempty"`
	Logging    Logging     `yaml:"logging,omitempty"`
	QoS        QoS         `yaml:"qos,omitempty"`
	HA         HA          `yaml:"ha,omitempty"`
	IPsec      IPsec       `yaml:"ipsec,omitempty"`
	OpenVPN    OpenVPN     `yaml:"openvpn,omitempty"`
	Captive    Captive     `yaml:"captive,omitempty"`
	Inspect    Inspect     `yaml:"tls_inspect,omitempty"`
	SNMP       SNMP        `yaml:"snmp,omitempty"`
	RADIUS     RADIUS      `yaml:"radius,omitempty"`
	Routing    Routing     `yaml:"routing,omitempty"`
	Apps       Apps        `yaml:"apps,omitempty"`
}

// Apps blocks applications for client zones: the addresses their domains
// resolve to through the firewall's DNS (so the zones must use it, ideally
// with dns.force), fixed ranges, and for some protocols Suricata in IPS
// mode. Rules may apply on a schedule.
type Apps struct {
	Rules  []AppRule   `yaml:"rules,omitempty"`
	Custom []CustomApp `yaml:"custom,omitempty"`
}

type AppRule struct {
	Name  string   `yaml:"name"`
	Zones []string `yaml:"zones"`
	Apps  []string `yaml:"apps"`
	// Days (mon..sun) and From/To ("08:00") limit the rule in time;
	// empty = always. To before From spans midnight.
	Days     []string `yaml:"days,omitempty"`
	From     string   `yaml:"from,omitempty"`
	To       string   `yaml:"to,omitempty"`
	Disabled bool     `yaml:"disabled,omitempty"`
}

// CustomApp is an application defined by its domains and address ranges.
type CustomApp struct {
	ID       string   `yaml:"id"`
	Name     string   `yaml:"name"`
	Domains  []string `yaml:"domains,omitempty"`
	Networks []string `yaml:"networks,omitempty"`
}

// Weekdays are the day names of app rules, Monday first.
var Weekdays = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

// App returns a catalog or custom application.
func (c *Config) App(id string) (apps.App, bool) {
	for _, a := range c.Apps.Custom {
		if a.ID == id {
			return apps.App{ID: a.ID, Name: a.Name, Category: "Kustom", Domains: a.Domains, Networks: a.Networks}, true
		}
	}
	a, ok := apps.Catalog[id]
	return a, ok
}

// UsedApps lists the applications of enabled rules, sorted.
func (c *Config) UsedApps() []string {
	var ids []string
	for _, r := range c.Apps.Rules {
		if r.Disabled {
			continue
		}
		for _, id := range r.Apps {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids
}

// Routing is dynamic routing with FRR: OSPF inside the network, BGP with
// providers or other sites.
type Routing struct {
	RouterID string `yaml:"router_id,omitempty"` // default: first interface address
	OSPF     OSPF   `yaml:"ospf,omitempty"`
	BGP      BGP    `yaml:"bgp,omitempty"`
}

type OSPF struct {
	Enabled    bool            `yaml:"enabled,omitempty"`
	Interfaces []OSPFInterface `yaml:"interfaces,omitempty"`
	// Redistribute: connected, static.
	Redistribute []string `yaml:"redistribute,omitempty"`
	// DefaultOriginate announces this firewall as the way to the internet.
	DefaultOriginate bool `yaml:"default_originate,omitempty"`
}

type OSPFInterface struct {
	Interface string `yaml:"interface"`
	Area      string `yaml:"area,omitempty"` // dotted or number, default 0
	Cost      int    `yaml:"cost,omitempty"`
	// Passive announces the subnet without forming neighbors on it.
	Passive bool `yaml:"passive,omitempty"`
	// MTUIgnore forms the adjacency although the neighbor's MTU differs
	// (it otherwise stays in ExStart). Better: the same MTU on both sides.
	MTUIgnore bool `yaml:"mtu_ignore,omitempty"`
}

type BGP struct {
	ASN uint32 `yaml:"asn,omitempty"` // 0 = off
	// Networks are the prefixes announced; nothing else is (no transit).
	Networks  []string      `yaml:"networks,omitempty"`
	Neighbors []BGPNeighbor `yaml:"neighbors,omitempty"`
}

type BGPNeighbor struct {
	Address     string `yaml:"address"`
	RemoteAS    uint32 `yaml:"remote_as"`
	Description string `yaml:"description,omitempty"`
	// Multihop allows a neighbor more than one hop away (eBGP).
	Multihop int `yaml:"multihop,omitempty"`
	// DefaultOriginate sends a default route to this neighbor.
	DefaultOriginate bool `yaml:"default_originate,omitempty"`
	// MaxPrefixes caps what the neighbor may send (default 100000).
	MaxPrefixes int  `yaml:"max_prefixes,omitempty"`
	Disabled    bool `yaml:"disabled,omitempty"`
}

func (r Routing) Active() bool { return r.OSPF.Enabled || r.BGP.ASN != 0 }

// RADIUS servers sign in panel accounts that are not local (Panel) and
// captive portal guests (captive.mode radius). The shared secret is kept
// outside config.yaml.
type RADIUS struct {
	Servers []string `yaml:"servers,omitempty"` // host or host:port, tried in order
	NASID   string   `yaml:"nas_id,omitempty"`
	Panel   bool     `yaml:"panel,omitempty"`
	// DefaultRole applies when the reply names no role in Filter-Id or
	// Class; empty refuses such users.
	DefaultRole string `yaml:"default_role,omitempty"`
	// Legacy accepts replies without Message-Authenticator (servers not
	// yet patched against Blast-RADIUS).
	Legacy bool `yaml:"legacy,omitempty"`
}

// SNMP lets monitoring systems (Zabbix, PRTG, LibreNMS) read the
// firewall's interfaces, load, memory and disks. It answers on the
// addresses of Zones, to sources in Allow only. The v2c community and the
// v3 passwords are kept outside config.yaml (fwctl snmp / panel).
type SNMP struct {
	Zones    []string `yaml:"zones,omitempty"` // empty = off
	Allow    []string `yaml:"allow,omitempty"` // managers that may poll (CIDR)
	Location string   `yaml:"location,omitempty"`
	Contact  string   `yaml:"contact,omitempty"`
	// V3User is a read-only SNMPv3 user (authPriv, SHA + AES).
	V3User string `yaml:"v3_user,omitempty"`
	// TrapHost receives v2c traps (start, link up/down, failed auth),
	// host or host:port.
	TrapHost string `yaml:"trap_host,omitempty"`
}

func (s SNMP) Active() bool { return len(s.Zones) > 0 }

// Inspect decrypts HTTPS from the clients of Zones (SSL inspection): a
// transparent proxy presents certificates from Bentara OS's own CA, which
// the clients must trust, and connects to the real site itself (checking
// its certificate). Bypass domains are relayed without decryption. Mind
// the privacy and legal obligations of decrypting users' traffic.
type Inspect struct {
	Zones     []string `yaml:"zones,omitempty"`      // empty = off
	Bypass    []string `yaml:"bypass,omitempty"`     // domains (and subdomains) never decrypted
	BlockURLs []string `yaml:"block_urls,omitempty"` // "host/path-prefix" or "host"
	LogURLs   bool     `yaml:"log_urls,omitempty"`
	BlockQUIC bool     `yaml:"block_quic,omitempty"`
}

func (i Inspect) Active() bool { return len(i.Zones) > 0 }

// InspectPort is where the TLS inspection proxy listens.
const InspectPort = 8083

// Captive puts the clients of Zones behind a login page: until a device
// signs in (accepting the terms, with the shared password or a voucher)
// its web requests go to the portal and everything else is dropped.
type Captive struct {
	Zones    []string `yaml:"zones,omitempty"` // empty = off
	Mode     string   `yaml:"mode,omitempty"`  // click | password | voucher | radius
	Minutes  int      `yaml:"minutes,omitempty"`
	Title    string   `yaml:"title,omitempty"`
	Message  string   `yaml:"message,omitempty"`
	Allow    []string `yaml:"allow,omitempty"` // walled garden: reachable without login
	Redirect string   `yaml:"redirect,omitempty"`
}

func (c Captive) Active() bool { return len(c.Zones) > 0 }

// CaptivePort serves the portal.
const CaptivePort = 8082

// OpenVPN is a remote-access VPN server for clients that cannot use
// WireGuard. Bentara OS keeps its own certificate authority; each client
// has a certificate, revoked when the client is disabled or removed.
type OpenVPN struct {
	Enabled     bool         `yaml:"enabled,omitempty"`
	Port        int          `yaml:"port,omitempty"`
	Proto       string       `yaml:"proto,omitempty"` // udp | tcp
	Network     string       `yaml:"network,omitempty"`
	Zone        string       `yaml:"zone,omitempty"`
	ListenZones []string     `yaml:"listen_zones,omitempty"`
	Endpoint    string       `yaml:"endpoint,omitempty"` // host name or address clients dial
	Routes      []string     `yaml:"routes,omitempty"`   // networks pushed to clients
	FullTunnel  bool         `yaml:"full_tunnel,omitempty"`
	DNS         []string     `yaml:"dns,omitempty"`
	Clients     []OVPNClient `yaml:"clients,omitempty"`
}

type OVPNClient struct {
	Name     string `yaml:"name"`
	Disabled bool   `yaml:"disabled,omitempty"`
	Comment  string `yaml:"comment,omitempty"`
}

// OVPNDevice is the OpenVPN server's tun interface.
const OVPNDevice = "ovpn0"

// IPsec runs route-based site-to-site tunnels (strongSwan, IKEv2 or
// IKEv1, pre-shared key): each tunnel is an XFRM interface ipsecN in a
// zone, so rules, NAT, QoS and IDS treat it like any other interface.
// The pre-shared keys are kept outside config.yaml.
type IPsec struct {
	Tunnels []IPsecTunnel `yaml:"tunnels,omitempty"`
}

type IPsecTunnel struct {
	Name          string   `yaml:"name"`
	Remote        string   `yaml:"remote"`          // peer address or host name
	Local         string   `yaml:"local,omitempty"` // own address; empty = any
	LocalID       string   `yaml:"local_id,omitempty"`
	RemoteID      string   `yaml:"remote_id,omitempty"`
	LocalSubnets  []string `yaml:"local_subnets"`
	RemoteSubnets []string `yaml:"remote_subnets"`
	Zone          string   `yaml:"zone,omitempty"`    // default "ipsec"
	Version       int      `yaml:"version,omitempty"` // 2 (default) or 1
	Proposals     string   `yaml:"proposals,omitempty"`
	ESPProposals  string   `yaml:"esp_proposals,omitempty"`
	Passive       bool     `yaml:"passive,omitempty"` // wait for the peer instead of initiating
	Disabled      bool     `yaml:"disabled,omitempty"`
	Comment       string   `yaml:"comment,omitempty"`
}

// IPsecDevice is the XFRM interface of the i-th tunnel; IPsecIfID its
// interface id (the SA mark tying traffic to it).
func IPsecDevice(i int) string { return fmt.Sprintf("ipsec%d", i) }
func IPsecIfID(i int) int      { return 100 + i }

// HA pairs two firewalls: VRRP (keepalived) moves the virtual addresses
// (the gateways clients use) to the healthy node, conntrackd keeps the
// connection table in step so sessions survive a failover, and the
// primary pushes its configuration to the secondary after every apply.
// Hostname, interface addresses and this section stay per node.
type HA struct {
	Enabled       bool        `yaml:"enabled,omitempty"`
	Role          string      `yaml:"role,omitempty"` // primary | secondary
	Peer          string      `yaml:"peer,omitempty"` // the other node's address on SyncInterface
	SyncInterface string      `yaml:"sync_interface,omitempty"`
	VRID          int         `yaml:"vrid,omitempty"`
	Virtual       []HAVirtual `yaml:"virtual,omitempty"`
	ConfigSync    bool        `yaml:"config_sync,omitempty"`
	StateSync     bool        `yaml:"state_sync,omitempty"`
	NoPreempt     bool        `yaml:"no_preempt,omitempty"` // primary does not take over again when back
}

type HAVirtual struct {
	Interface string `yaml:"interface"`
	Address   string `yaml:"address"` // CIDR, e.g. 10.10.1.1/24
}

// HAPort is conntrackd's sync port.
const HAPort = 3780

// QoS shapes the internet links with CAKE (no bufferbloat, fair sharing
// per device, four priority tins), classifies traffic into those tins and
// caps the bandwidth of hosts or groups.
type QoS struct {
	Links   []QoSLink  `yaml:"links,omitempty"`
	Classes []QoSClass `yaml:"classes,omitempty"`
	Limits  []QoSLimit `yaml:"limits,omitempty"`
}

// QoSLink shapes one interface a little below the line's real speed.
type QoSLink struct {
	Interface    string `yaml:"interface"`
	UploadMbit   int    `yaml:"upload_mbit"`
	DownloadMbit int    `yaml:"download_mbit,omitempty"` // 0 = do not shape downloads
}

// QoSClass puts matching connections into a priority tin.
type QoSClass struct {
	Name     string   `yaml:"name"`
	Priority string   `yaml:"priority"`        // voice | video | normal | bulk
	Proto    string   `yaml:"proto,omitempty"` // tcp | udp | tcp_udp | any
	Ports    []string `yaml:"ports,omitempty"` // destination ports
	Src      []string `yaml:"src,omitempty"`
	Dst      []string `yaml:"dst,omitempty"`
	Disabled bool     `yaml:"disabled,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
}

// QoSLimit caps the bandwidth of Addresses, each host on its own
// (PerHost) or the group together.
type QoSLimit struct {
	Name         string   `yaml:"name"`
	Addresses    []string `yaml:"addresses"`
	DownloadMbit float64  `yaml:"download_mbit,omitempty"`
	UploadMbit   float64  `yaml:"upload_mbit,omitempty"`
	PerHost      bool     `yaml:"per_host,omitempty"`
	Disabled     bool     `yaml:"disabled,omitempty"`
}

// QoSPriorities maps the priorities to the DSCP values CAKE's diffserv4
// tins read (CS1 bulk, best effort, AF41 video, EF voice).
var QoSPriorities = map[string]int{"bulk": 8, "normal": 0, "video": 34, "voice": 46}

// Notify sends events (gateway down, IDS alerts, attacks, logins, ...) by
// email, webhook and Telegram. Passwords and tokens are kept outside
// config.yaml (/etc/fwos/notify-secrets.json).
type Notify struct {
	MinLevel    string         `yaml:"min_level,omitempty"` // info | warning | critical
	Cooldown    int            `yaml:"cooldown_minutes,omitempty"`
	Events      []string       `yaml:"events,omitempty"` // empty = all kinds
	DailyReport bool           `yaml:"daily_report,omitempty"`
	ReportHour  int            `yaml:"report_hour,omitempty"`
	Email       NotifyEmail    `yaml:"email,omitempty"`
	Webhook     NotifyWebhook  `yaml:"webhook,omitempty"`
	Telegram    NotifyTelegram `yaml:"telegram,omitempty"`
}

type NotifyEmail struct {
	Enabled bool     `yaml:"enabled,omitempty"`
	Server  string   `yaml:"server,omitempty"`
	Port    int      `yaml:"port,omitempty"`
	TLS     string   `yaml:"tls,omitempty"` // starttls | tls | none
	User    string   `yaml:"user,omitempty"`
	From    string   `yaml:"from,omitempty"`
	To      []string `yaml:"to,omitempty"`
}

type NotifyWebhook struct {
	Enabled bool   `yaml:"enabled,omitempty"`
	URL     string `yaml:"url,omitempty"`
}

type NotifyTelegram struct {
	Enabled bool   `yaml:"enabled,omitempty"`
	ChatID  string `yaml:"chat_id,omitempty"`
}

// NotifyKinds are the event kinds, in the order the panel lists them.
var NotifyKinds = []string{"wan", "ha", "ids", "ddos", "login", "config", "update", "system", "lists"}

// Logging forwards the system log to remote syslog servers / SIEMs.
type Logging struct {
	Remote []RemoteLog `yaml:"remote,omitempty"`
}

type RemoteLog struct {
	Host   string `yaml:"host"`
	Port   int    `yaml:"port,omitempty"`
	Proto  string `yaml:"proto,omitempty"`  // udp | tcp | tls
	Format string `yaml:"format,omitempty"` // rfc5424 | rfc3164
	Filter string `yaml:"filter,omitempty"` // all | firewall | security
}

// GeoIP filters new connections by country. "block" drops connections
// from (and with Outbound, to) Countries; "allow" drops new inbound
// connections from every other country. Only Zones (the internet side)
// are checked inbound; the firewall's own networks, management.allow,
// blocklist.allow and Allow are never dropped.
type GeoIP struct {
	Zones       []string `yaml:"zones,omitempty"` // empty = off
	Mode        string   `yaml:"mode,omitempty"`  // block | allow
	Countries   []string `yaml:"countries,omitempty"`
	Outbound    bool     `yaml:"outbound,omitempty"`
	Allow       []string `yaml:"allow,omitempty"`
	UpdateHours int      `yaml:"update_hours,omitempty"`
	// Source and Source6 are URL patterns with %s for the lower-case
	// country code (ipverse's RIR data on GitHub by default, see
	// GeoIPSources).
	Source  string `yaml:"source,omitempty"`
	Source6 string `yaml:"source6,omitempty"`
}

func (g GeoIP) Active() bool { return len(g.Zones) > 0 && len(g.Countries) > 0 }

// DHCP serves addresses on interfaces (Servers) or relays requests to
// another DHCP server (Relays). Run by dnsmasq (fwos-dns.service).
type DHCP struct {
	Servers []DHCPServer `yaml:"servers,omitempty"`
	Relays  []DHCPRelay  `yaml:"relays,omitempty"`
}

type DHCPServer struct {
	Interface  string       `yaml:"interface"` // interface name
	Start      string       `yaml:"start"`
	End        string       `yaml:"end"`
	LeaseHours int          `yaml:"lease_hours,omitempty"`
	Gateway    string       `yaml:"gateway,omitempty"` // default: the interface address
	DNS        []string     `yaml:"dns,omitempty"`     // default: the firewall if it serves DNS there, else system.dns
	Domain     string       `yaml:"domain,omitempty"`
	Static     []DHCPStatic `yaml:"static,omitempty"`
	Disabled   bool         `yaml:"disabled,omitempty"`
}

type DHCPStatic struct {
	MAC  string `yaml:"mac"`
	IP   string `yaml:"ip"`
	Name string `yaml:"name,omitempty"`
}

type DHCPRelay struct {
	Interface string `yaml:"interface"`
	Server    string `yaml:"server"` // DHCP server address
}

// DNS makes the firewall a caching resolver for the clients in Zones,
// forwarding to Upstream (default system.dns), with local records and
// domain filtering. Force redirects every client DNS query to it.
type DNS struct {
	Zones     []string    `yaml:"zones,omitempty"` // empty = off
	Upstream  []string    `yaml:"upstream,omitempty"`
	CacheSize int         `yaml:"cache_size,omitempty"`
	Records   []DNSRecord `yaml:"records,omitempty"`
	Force     bool        `yaml:"force,omitempty"`
	QueryLog  bool        `yaml:"query_log,omitempty"`
	Filter    DNSFilter   `yaml:"filter,omitempty"`
}

type DNSRecord struct {
	Name string `yaml:"name"`
	IP   string `yaml:"ip"`
}

// DNSFilter answers blocked domains (and every subdomain) with the
// firewall's block page address, or NXDOMAIN with BlockPage off.
type DNSFilter struct {
	Enabled     bool      `yaml:"enabled,omitempty"`
	Lists       []DNSList `yaml:"lists,omitempty"`
	Block       []string  `yaml:"block,omitempty"`
	Allow       []string  `yaml:"allow,omitempty"`
	BlockPage   bool      `yaml:"block_page,omitempty"`
	UpdateHours int       `yaml:"update_hours,omitempty"`
}

type DNSList struct {
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Disabled bool   `yaml:"disabled,omitempty"`
}

// NTP serves time to the clients in Zones (chrony); Servers are extra
// upstream sources next to Debian's pool.
type NTP struct {
	Zones   []string `yaml:"zones,omitempty"`
	Servers []string `yaml:"servers,omitempty"`
}

func (d DNS) Active() bool { return len(d.Zones) > 0 }
func (n NTP) Active() bool { return len(n.Zones) > 0 }

// DHCPActive reports whether dnsmasq has DHCP work to do.
func (d DHCP) Active() bool {
	for _, s := range d.Servers {
		if !s.Disabled {
			return true
		}
	}
	return len(d.Relays) > 0
}

// Addr4 returns the first IPv4 address of the interface.
func (i Interface) Addr4() (netip.Prefix, bool) {
	for _, a := range i.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// DNSBlockAddr is the address blocked domains resolve to with the block
// page on: the firewall's address on the first DNS zone.
func (c *Config) DNSBlockAddr() (netip.Addr, bool) {
	for _, z := range c.DNS.Zones {
		for _, i := range c.Interfaces {
			if i.Zone == z {
				if p, ok := i.Addr4(); ok {
					return p.Addr(), true
				}
			}
		}
	}
	return netip.Addr{}, false
}

// NAT translates addresses: Source rules hide internal networks behind the
// outgoing interface (masquerade) or a fixed address, Forwards publish an
// internal server on a port of the firewall. A forward also opens the
// forward chain for exactly that traffic.
type NAT struct {
	Source   []SourceNAT   `yaml:"source,omitempty"`
	Forwards []PortForward `yaml:"forwards,omitempty"`
}

type SourceNAT struct {
	ID       string   `yaml:"id"`
	Out      string   `yaml:"out"`           // zone traffic leaves through
	Src      []string `yaml:"src,omitempty"` // empty = any
	To       string   `yaml:"to,omitempty"`  // empty = masquerade (address of the outgoing interface)
	Disabled bool     `yaml:"disabled,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
}

type PortForward struct {
	ID       string   `yaml:"id"`
	In       string   `yaml:"in"`                // zone the requests arrive from
	Proto    string   `yaml:"proto"`             // tcp | udp | tcp_udp
	Port     string   `yaml:"port"`              // external port or range
	Dst      string   `yaml:"dst,omitempty"`     // external address it applies to, empty = any
	Src      []string `yaml:"src,omitempty"`     // allowed sources, empty = any
	To       string   `yaml:"to"`                // internal server
	ToPort   string   `yaml:"to_port,omitempty"` // empty = same as Port
	Disabled bool     `yaml:"disabled,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
}

// WAN makes the default route follow the health of several internet
// gateways: "failover" uses the healthy gateway with the lowest priority,
// "balance" spreads connections over all healthy ones by weight. Each
// gateway is probed by pinging Monitor through it.
type WAN struct {
	Mode string `yaml:"mode,omitempty"`
	// Sticky picks what "balance" spreads: "connection" (each new
	// connection on its own) or "host" (all connections of one internal
	// address go out of the same gateway while it is up).
	Sticky    string    `yaml:"sticky,omitempty"`
	Interval  int       `yaml:"interval,omitempty"`   // seconds between probes
	DownAfter int       `yaml:"down_after,omitempty"` // failed probes in a row before a gateway is down
	Gateways  []Gateway `yaml:"gateways,omitempty"`
	// Policies send matching connections out of a chosen gateway instead
	// of the default route (policy-based routing); the first match wins.
	Policies []WANPolicy `yaml:"policies,omitempty"`
}

// WANPolicy routes new connections from From/Src (to Dst, Proto/Ports)
// through Gateway. While Gateway is down they follow the default route,
// unless Strict keeps them on it.
type WANPolicy struct {
	Name     string   `yaml:"name"`
	From     string   `yaml:"from,omitempty"` // zone
	Src      []string `yaml:"src,omitempty"`
	Dst      []string `yaml:"dst,omitempty"`
	Proto    string   `yaml:"proto,omitempty"`
	Ports    []string `yaml:"ports,omitempty"`
	Gateway  string   `yaml:"gateway"`
	Strict   bool     `yaml:"strict,omitempty"`
	Disabled bool     `yaml:"disabled,omitempty"`
}

// GatewayIndex returns the position of the named gateway, or -1.
func (w WAN) GatewayIndex(name string) int {
	return slices.IndexFunc(w.Gateways, func(g Gateway) bool { return g.Name == name })
}

type Gateway struct {
	Name      string `yaml:"name"`
	Interface string `yaml:"interface"` // interface name
	Via       string `yaml:"via"`
	Monitor   string `yaml:"monitor"` // address pinged through this gateway
	Priority  int    `yaml:"priority,omitempty"`
	Weight    int    `yaml:"weight,omitempty"`
	// Backup gateways carry traffic in balance mode only while no other
	// gateway is up; they are then balanced among themselves by weight.
	Backup   bool `yaml:"backup,omitempty"`
	Disabled bool `yaml:"disabled,omitempty"`
}

func (w WAN) Active() bool { return len(w.Gateways) > 0 }

// Interface returns the interface with the given name.
func (c *Config) Iface(name string) *Interface {
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == name {
			return &c.Interfaces[i]
		}
	}
	return nil
}

// DDoS limits floods arriving on Zones (the internet-facing side). Rates
// are per source IP; the firewall's own networks, management.allow,
// blocklist.allow and Allow are exempt from the limits. Nothing here helps
// once the uplink itself is saturated: that needs filtering upstream.
type DDoS struct {
	Zones     []string `yaml:"zones,omitempty"`      // empty = off
	SynRate   int      `yaml:"syn_rate,omitempty"`   // new TCP connections per second
	ConnLimit int      `yaml:"conn_limit,omitempty"` // concurrent connections
	UDPRate   int      `yaml:"udp_rate,omitempty"`   // packets per second of unanswered UDP flows
	ICMPRate  int      `yaml:"icmp_rate,omitempty"`  // new ICMP packets per second
	// Services override SynRate for single ports and can cap a port's
	// total rate.
	Services []DDoSService `yaml:"services,omitempty"`
	// BadTCP drops impossible TCP flag combinations (null, xmas, SYN+FIN,
	// SYN+RST), Bogons drops reserved source addresses and AntiSpoof drops
	// sources the firewall would not route back out the same interface.
	BadTCP    bool `yaml:"bad_tcp,omitempty"`
	Bogons    bool `yaml:"bogons,omitempty"`
	AntiSpoof bool `yaml:"anti_spoof,omitempty"`
	// Ban puts sources that keep exceeding the limits (BanAfter dropped
	// packets per minute) on the auto-ban list for blocklist.auto.ban_minutes.
	Ban      bool     `yaml:"ban,omitempty"`
	BanAfter int      `yaml:"ban_after,omitempty"`
	Allow    []string `yaml:"allow,omitempty"`
	// ConntrackMax raises the kernel connection table size (0 = kernel default).
	ConntrackMax int `yaml:"conntrack_max,omitempty"`
}

type DDoSService struct {
	Proto   string `yaml:"proto"`           // tcp | udp
	Port    string `yaml:"port"`            // 443 or 8000-8100
	Rate    int    `yaml:"rate"`            // per source: new connections (tcp) or packets (udp) per second
	Total   int    `yaml:"total,omitempty"` // all sources together, 0 = no cap
	Comment string `yaml:"comment,omitempty"`
}

func (d DDoS) Active() bool { return len(d.Zones) > 0 }

// IDS runs Suricata. In "ids" mode it listens passively (af-packet) on the
// interfaces of Zones; in "ips" mode forwarded traffic entering or leaving
// Zones is queued to it inline (NFQUEUE, fail-open).
type IDS struct {
	Enabled bool     `yaml:"enabled"`
	Mode    string   `yaml:"mode,omitempty"` // ids | ips
	Zones   []string `yaml:"zones,omitempty"`
	// HomeNet overrides the computed $HOME_NET (interfaces, routes, VPN).
	HomeNet     []string `yaml:"home_net,omitempty"`
	Threads     int      `yaml:"threads,omitempty"` // NFQUEUE queues in ips mode
	UpdateHours int      `yaml:"update_hours,omitempty"`
	// Drop lists suricata-update matchers (sid, group:file.rules, re:text)
	// whose rules block instead of only alerting in ips mode.
	Drop []string `yaml:"drop,omitempty"`
}

// WGDevice is the kernel name of the WireGuard interface.
const WGDevice = "wg0"

// WireGuard is a road-warrior / site-to-site VPN server. Its interface
// forms its own zone so access is controlled with ordinary rules.
type WireGuard struct {
	Enabled bool `yaml:"enabled"`
	// Zone of the wg0 interface, usable in rules (from: vpn).
	Zone       string   `yaml:"zone,omitempty"`
	ListenPort int      `yaml:"listen_port,omitempty"`
	Addresses  []string `yaml:"addresses,omitempty"` // server tunnel address(es), e.g. 10.99.0.1/24
	// Zones the UDP listen port is opened on (the side VyOS forwards from).
	ListenZones []string `yaml:"listen_zones,omitempty"`
	// Endpoint clients dial: the public address of VyOS plus the forwarded port.
	Endpoint string `yaml:"endpoint,omitempty"`
	// ClientDNS and ClientAllowedIPs go into generated client configs.
	ClientDNS        []string `yaml:"client_dns,omitempty"`
	ClientAllowedIPs []string `yaml:"client_allowed_ips,omitempty"`
	// AllowManagement opens SSH / the web UI to the tunnel.
	AllowManagement bool     `yaml:"allow_management,omitempty"`
	MTU             int      `yaml:"mtu,omitempty"`
	Peers           []WGPeer `yaml:"peers,omitempty"`
}

type WGPeer struct {
	Name      string `yaml:"name"`
	PublicKey string `yaml:"public_key"`
	// Address is the peer's tunnel IP (/32 or /128).
	Address string `yaml:"address"`
	// Networks behind the peer (site-to-site); routed into the tunnel.
	Networks  []string `yaml:"networks,omitempty"`
	Keepalive int      `yaml:"keepalive,omitempty"`
	Disabled  bool     `yaml:"disabled,omitempty"`
	Comment   string   `yaml:"comment,omitempty"`
}

// AllowedIPs returns what the server routes to this peer.
func (p WGPeer) AllowedIPs() []string { return append([]string{p.Address}, p.Networks...) }

// WGPrefixes returns the server tunnel prefixes (masked).
func (w WireGuard) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range w.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// NextPeerAddress returns the first free host address in the first tunnel
// prefix of the given family.
func (w WireGuard) NextPeerAddress(v6 bool) (netip.Prefix, error) {
	used := map[netip.Addr]bool{}
	for _, a := range w.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			used[p.Addr()] = true
		}
	}
	for _, peer := range w.Peers {
		if p, err := ParsePrefix(peer.Address); err == nil {
			used[p.Addr()] = true
		}
	}
	for _, a := range w.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Addr().Is6() != v6 {
			continue
		}
		p = p.Masked()
		for ip := p.Addr().Next(); p.Contains(ip); ip = ip.Next() {
			if !used[ip] && !(ip.Is4() && !p.Contains(ip.Next())) { // skip v4 broadcast
				return netip.PrefixFrom(ip, ip.BitLen()), nil
			}
		}
		return netip.Prefix{}, fmt.Errorf("subnet %s penuh", p)
	}
	return netip.Prefix{}, errors.New("tidak ada subnet tunnel untuk keluarga alamat ini")
}

// Blocklist drops traffic from known-bad networks before conntrack.
// Feeds and the scan auto-ban only watch Zones (the internet-facing side);
// manual blocks apply everywhere.
type Blocklist struct {
	Zones    []string `yaml:"zones,omitempty"`
	Outbound bool     `yaml:"outbound,omitempty"`
	// BlockPage sends web requests to blocked destinations to the
	// firewall's "site blocked" page (HTTP) or resets them at once (HTTPS)
	// instead of letting them time out.
	BlockPage   bool     `yaml:"block_page,omitempty"`
	Feeds       []Feed   `yaml:"feeds,omitempty"`
	UpdateHours int      `yaml:"update_hours,omitempty"`
	Allow       []string `yaml:"allow,omitempty"`
	Auto        AutoBan  `yaml:"auto,omitempty"`
}

type Feed struct {
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Disabled bool   `yaml:"disabled,omitempty"`
}

// AutoBan bans sources that keep hitting the default drop policy.
type AutoBan struct {
	Enabled    bool `yaml:"enabled"`
	Threshold  int  `yaml:"threshold,omitempty"`   // blocked new connections per minute
	BanMinutes int  `yaml:"ban_minutes,omitempty"` // how long a ban lasts
}

func (b Blocklist) Active() bool { return len(b.Zones) > 0 }

type System struct {
	Hostname string   `yaml:"hostname"`
	DNS      []string `yaml:"dns,omitempty"`
	// AutoSecurityUpdates installs Debian security updates daily
	// (unattended-upgrades); the firewall never reboots by itself.
	AutoSecurityUpdates bool `yaml:"auto_security_updates,omitempty"`
}

// Management controls access to the firewall itself (SSH and web UI).
// These accept rules are always rendered first so a bad user rule
// cannot lock the administrator out.
type Management struct {
	Allow   []string `yaml:"allow"`
	SSH     bool     `yaml:"ssh"`
	WebPort int      `yaml:"web_port"`
	// Require2FA makes every panel account set up a second factor.
	Require2FA bool `yaml:"require_2fa,omitempty"`
	LDAP       LDAP `yaml:"ldap,omitempty"`
}

// LDAP lets directory accounts (Active Directory, OpenLDAP) sign in to the
// panel; the role comes from group membership. Local accounts are checked
// first and keep working when the directory is unreachable. The bind
// password is kept outside config.yaml.
type LDAP struct {
	Enabled       bool   `yaml:"enabled,omitempty"`
	URL           string `yaml:"url,omitempty"` // ldaps://dc1.kantor.local or ldap://…
	StartTLS      bool   `yaml:"starttls,omitempty"`
	SkipVerify    bool   `yaml:"skip_verify,omitempty"`
	BindDN        string `yaml:"bind_dn,omitempty"`
	BaseDN        string `yaml:"base_dn,omitempty"`
	UserFilter    string `yaml:"user_filter,omitempty"` // %s = user name
	AdminGroup    string `yaml:"admin_group,omitempty"` // group DN or name
	OperatorGroup string `yaml:"operator_group,omitempty"`
	ViewerGroup   string `yaml:"viewer_group,omitempty"`
}

type Interface struct {
	Name      string   `yaml:"name"`
	Dev       string   `yaml:"dev"`
	VLAN      int      `yaml:"vlan,omitempty"`
	Zone      string   `yaml:"zone"`
	Addresses []string `yaml:"addresses"`
	MTU       int      `yaml:"mtu,omitempty"`
}

// Device returns the kernel interface name, including the VLAN suffix.
func (i Interface) Device() string {
	if i.VLAN > 0 {
		return fmt.Sprintf("%s.%d", i.Dev, i.VLAN)
	}
	return i.Dev
}

// Bond aggregates NICs into one link (LACP by default); interfaces use
// its name as their dev.
type Bond struct {
	Name    string   `yaml:"name"`
	Members []string `yaml:"members"`
	Mode    string   `yaml:"mode,omitempty"` // "" = 802.3ad (LACP)
}

// BondModes are the bonding modes offered, LACP first.
var BondModes = []string{"802.3ad", "active-backup"}

// BondMode returns the mode with the default filled in.
func (b Bond) BondMode() string {
	if b.Mode == "" {
		return "802.3ad"
	}
	return b.Mode
}

// Bridge joins NICs (or bonds) into one layer-2 segment; interfaces use
// its name as their dev.
type Bridge struct {
	Name    string   `yaml:"name"`
	Members []string `yaml:"members"`
	STP     bool     `yaml:"stp,omitempty"`
}

// Master returns the bond or bridge dev is a member of, with its kind.
func (c *Config) Master(dev string) (name, kind string) {
	for _, b := range c.Bonds {
		if slices.Contains(b.Members, dev) {
			return b.Name, "bond"
		}
	}
	for _, b := range c.Bridges {
		if slices.Contains(b.Members, dev) {
			return b.Name, "bridge"
		}
	}
	return "", ""
}

type Route struct {
	To  string `yaml:"to"`
	Via string `yaml:"via"`
}

// Object is a named group of addresses/prefixes that rules can reference.
type Object struct {
	Name      string   `yaml:"name"`
	Addresses []string `yaml:"addresses"`
	Comment   string   `yaml:"comment,omitempty"`
}

const (
	ChainInput   = "input"
	ChainForward = "forward"
)

type Rule struct {
	ID       string   `yaml:"id"`
	Chain    string   `yaml:"chain"`
	From     string   `yaml:"from,omitempty"`
	To       string   `yaml:"to,omitempty"`
	Src      []string `yaml:"src,omitempty"`
	Dst      []string `yaml:"dst,omitempty"`
	Proto    string   `yaml:"proto,omitempty"`
	Ports    []string `yaml:"ports,omitempty"`
	Action   string   `yaml:"action"`
	Log      bool     `yaml:"log,omitempty"`
	Disabled bool     `yaml:"disabled,omitempty"`
	Comment  string   `yaml:"comment,omitempty"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,30}$`)
	devRe  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	idRe   = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	// Comments end up inside nft string literals; keep them plain.
	commentRe = regexp.MustCompile(`^[^"\\\n\r]{0,120}$`)

	Protos  = []string{"any", "tcp", "udp", "tcp_udp", "icmp"}
	Actions = []string{"accept", "drop", "reject"}
)

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.ApplyDefaults()
	return &c, nil
}

// Save writes the config atomically (temp file + rename).
func (c *Config) Save(path string) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ApplyDefaults fills unset fields with their defaults; Load does it, and
// code that builds a Config itself must too.
func (c *Config) ApplyDefaults() {
	if c.Blocklist.UpdateHours == 0 {
		c.Blocklist.UpdateHours = 6
	}
	if c.Blocklist.Auto.Threshold == 0 {
		c.Blocklist.Auto.Threshold = 20
	}
	if c.Blocklist.Auto.BanMinutes == 0 {
		c.Blocklist.Auto.BanMinutes = 60
	}
	d := &c.DDoS
	for _, v := range []struct {
		f   *int
		def int
	}{{&d.SynRate, 100}, {&d.ConnLimit, 1000}, {&d.UDPRate, 1000}, {&d.ICMPRate, 20}, {&d.BanAfter, 600}} {
		if *v.f == 0 {
			*v.f = v.def
		}
	}
	for i := range c.DHCP.Servers {
		if c.DHCP.Servers[i].LeaseHours == 0 {
			c.DHCP.Servers[i].LeaseHours = 12
		}
	}
	if c.DNS.CacheSize == 0 {
		c.DNS.CacheSize = 10000
	}
	if c.DNS.Filter.UpdateHours == 0 {
		c.DNS.Filter.UpdateHours = 24
	}
	g := &c.GeoIP
	if g.Mode == "" {
		g.Mode = "block"
	}
	if g.UpdateHours == 0 {
		g.UpdateHours = 168
	}
	if g.Source == "" {
		g.Source = GeoIPSources["ipverse"][0]
	}
	if g.Source6 == "" {
		g.Source6 = GeoIPSources["ipverse"][1]
	}
	for i, cc := range g.Countries {
		g.Countries[i] = strings.ToUpper(strings.TrimSpace(cc))
	}
	n := &c.Notify
	if n.MinLevel == "" {
		n.MinLevel = "warning"
	}
	if n.Cooldown == 0 {
		n.Cooldown = 15
	}
	if n.ReportHour == 0 {
		n.ReportHour = 7
	}
	if n.Email.Port == 0 {
		n.Email.Port = 587
	}
	if n.Email.TLS == "" {
		n.Email.TLS = "starttls"
	}
	for i := range c.Logging.Remote {
		l := &c.Logging.Remote[i]
		if l.Proto == "" {
			l.Proto = "udp"
		}
		if l.Port == 0 {
			l.Port = map[string]int{"udp": 514, "tcp": 514, "tls": 6514}[l.Proto]
		}
		if l.Format == "" {
			l.Format = "rfc5424"
		}
		if l.Filter == "" {
			l.Filter = "firewall"
		}
	}
	for i := range c.IPsec.Tunnels {
		t := &c.IPsec.Tunnels[i]
		if t.Zone == "" {
			t.Zone = "ipsec"
		}
		if t.Version == 0 {
			t.Version = 2
		}
		if t.Proposals == "" {
			t.Proposals = "aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048"
		}
		if t.ESPProposals == "" {
			t.ESPProposals = "aes256gcm16-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256gcm16,aes256-sha256"
		}
	}
	o := &c.OpenVPN
	if o.Port == 0 {
		o.Port = 1194
	}
	if o.Proto == "" {
		o.Proto = "udp"
	}
	if o.Network == "" {
		o.Network = "10.98.0.0/24"
	}
	if o.Zone == "" {
		o.Zone = "ovpn"
	}
	if c.Management.LDAP.UserFilter == "" {
		c.Management.LDAP.UserFilter = "(|(sAMAccountName=%s)(uid=%s))"
	}
	if c.Captive.Mode == "" {
		c.Captive.Mode = "click"
	}
	if c.Captive.Minutes == 0 {
		c.Captive.Minutes = 240
	}
	if c.Captive.Title == "" {
		c.Captive.Title = "Wi-Fi Tamu"
	}
	if c.HA.Role == "" {
		c.HA.Role = "primary"
	}
	if c.HA.VRID == 0 {
		c.HA.VRID = 51
	}
	if c.WAN.Mode == "" {
		c.WAN.Mode = "failover"
	}
	if c.WAN.Sticky == "" {
		c.WAN.Sticky = "connection"
	}
	if c.WAN.Interval == 0 {
		c.WAN.Interval = 5
	}
	if c.WAN.DownAfter == 0 {
		c.WAN.DownAfter = 3
	}
	for i := range c.WAN.Gateways {
		if c.WAN.Gateways[i].Priority == 0 {
			c.WAN.Gateways[i].Priority = i + 1
		}
		if c.WAN.Gateways[i].Weight == 0 {
			c.WAN.Gateways[i].Weight = 1
		}
	}
	for i := range c.NAT.Source {
		if c.NAT.Source[i].ID == "" {
			c.NAT.Source[i].ID = NewID()
		}
	}
	for i := range c.NAT.Forwards {
		if c.NAT.Forwards[i].ID == "" {
			c.NAT.Forwards[i].ID = NewID()
		}
	}
	if c.IDS.Mode == "" {
		c.IDS.Mode = "ids"
	}
	if c.IDS.Threads == 0 {
		c.IDS.Threads = 1
	}
	if c.IDS.UpdateHours == 0 {
		c.IDS.UpdateHours = 24
	}
	if c.WireGuard.Zone == "" {
		c.WireGuard.Zone = "vpn"
	}
	if c.WireGuard.ListenPort == 0 {
		c.WireGuard.ListenPort = 51820
	}
	if c.Management.WebPort == 0 {
		c.Management.WebPort = 8443
	}
	for i := range c.WAN.Policies {
		if c.WAN.Policies[i].Proto == "" {
			c.WAN.Policies[i].Proto = "any"
		}
	}
	for i := range c.Rules {
		if c.Rules[i].Proto == "" {
			c.Rules[i].Proto = "any"
		}
		if c.Rules[i].ID == "" {
			c.Rules[i].ID = NewID()
		}
	}
}

func NewID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Config) Zones() []string {
	var zones []string
	seen := map[string]bool{}
	for _, i := range c.Interfaces {
		if !seen[i.Zone] {
			seen[i.Zone] = true
			zones = append(zones, i.Zone)
		}
	}
	if c.WireGuard.Enabled && !seen[c.WireGuard.Zone] {
		seen[c.WireGuard.Zone] = true
		zones = append(zones, c.WireGuard.Zone)
	}
	if c.OpenVPN.Enabled && !seen[c.OpenVPN.Zone] {
		seen[c.OpenVPN.Zone] = true
		zones = append(zones, c.OpenVPN.Zone)
	}
	for _, t := range c.IPsec.Tunnels {
		if !t.Disabled && !seen[t.Zone] {
			seen[t.Zone] = true
			zones = append(zones, t.Zone)
		}
	}
	return zones
}

// ZoneDevices returns the kernel devices that belong to a zone.
func (c *Config) ZoneDevices(zone string) []string {
	var devs []string
	for _, i := range c.Interfaces {
		if i.Zone == zone {
			devs = append(devs, i.Device())
		}
	}
	if c.WireGuard.Enabled && c.WireGuard.Zone == zone {
		devs = append(devs, WGDevice)
	}
	for i, t := range c.IPsec.Tunnels {
		if !t.Disabled && t.Zone == zone {
			devs = append(devs, IPsecDevice(i))
		}
	}
	if c.OpenVPN.Enabled && c.OpenVPN.Zone == zone {
		devs = append(devs, OVPNDevice)
	}
	return devs
}

func (c *Config) Object(name string) *Object {
	for i := range c.Objects {
		if c.Objects[i].Name == name {
			return &c.Objects[i]
		}
	}
	return nil
}

func (c *Config) RuleIndex(id string) int {
	for i, r := range c.Rules {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// ResolveAddrs expands object names into prefixes. Each entry is either an
// IP, a CIDR prefix, or the name of an object.
func (c *Config) ResolveAddrs(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, e := range entries {
		if o := c.Object(e); o != nil {
			for _, a := range o.Addresses {
				p, err := ParsePrefix(a)
				if err != nil {
					return nil, fmt.Errorf("object %s: %w", o.Name, err)
				}
				out = append(out, p)
			}
			continue
		}
		p, err := ParsePrefix(e)
		if err != nil {
			return nil, fmt.Errorf("%q is neither an address nor a known object", e)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix accepts "10.0.0.1" or "10.0.0.0/8" and returns a masked prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Validate checks the whole config and returns every problem found.
func (c *Config) Validate() error {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	if !devRe.MatchString(c.System.Hostname) {
		add("system.hostname %q is invalid", c.System.Hostname)
	}
	for _, d := range c.System.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			add("system.dns %q is not an IP address", d)
		}
	}
	if c.Management.WebPort < 1 || c.Management.WebPort > 65535 {
		add("management.web_port %d out of range", c.Management.WebPort)
	}
	if len(c.Management.Allow) == 0 {
		add("management.allow is empty: you would lock yourself out")
	}
	if _, err := c.ResolveAddrs(c.Management.Allow); err != nil {
		add("management.allow: %v", err)
	}

	if len(c.Interfaces) == 0 {
		add("no interfaces defined")
	}
	names, devs := map[string]bool{}, map[string]bool{}
	for _, i := range c.Interfaces {
		if !nameRe.MatchString(i.Name) {
			add("interface name %q is invalid", i.Name)
		}
		if names[i.Name] {
			add("interface %q defined twice", i.Name)
		}
		names[i.Name] = true
		if !devRe.MatchString(i.Device()) {
			add("interface %s: device %q is invalid", i.Name, i.Device())
		}
		if devs[i.Device()] {
			add("device %q used twice", i.Device())
		}
		devs[i.Device()] = true
		if i.VLAN < 0 || i.VLAN > 4094 {
			add("interface %s: vlan %d out of range", i.Name, i.VLAN)
		}
		if !nameRe.MatchString(i.Zone) {
			add("interface %s: zone %q is invalid", i.Name, i.Zone)
		}
		if i.MTU != 0 && (i.MTU < 576 || i.MTU > 9216) {
			add("interface %s: mtu %d out of range", i.Name, i.MTU)
		}
		for _, a := range i.Addresses {
			if _, err := netip.ParsePrefix(a); err != nil {
				add("interface %s: address %q must be CIDR (e.g. 10.0.0.1/30)", i.Name, a)
			}
		}
	}

	c.validateLinks(add)

	dests := map[netip.Prefix]bool{}
	for _, r := range c.Routes {
		to, err := ParsePrefix(r.To)
		if err != nil {
			add("route to %q: %v", r.To, err)
		} else if dests[to] {
			add("route to %s defined twice", to)
		}
		dests[to] = true
		if _, err := netip.ParseAddr(r.Via); err != nil {
			add("route %s via %q: not an IP address", r.To, r.Via)
		}
	}

	objs := map[string]bool{}
	for _, o := range c.Objects {
		if !nameRe.MatchString(o.Name) {
			add("object name %q is invalid", o.Name)
		}
		if objs[o.Name] {
			add("object %q defined twice", o.Name)
		}
		objs[o.Name] = true
		if len(o.Addresses) == 0 {
			add("object %s has no addresses", o.Name)
		}
		for _, a := range o.Addresses {
			if _, err := ParsePrefix(a); err != nil {
				add("object %s: %q: %v", o.Name, a, err)
			}
		}
		if !commentRe.MatchString(o.Comment) {
			add("object %s: comment contains forbidden characters", o.Name)
		}
	}

	zones := map[string]bool{}
	for _, z := range c.Zones() {
		zones[z] = true
	}
	ids := map[string]bool{}
	for n, r := range c.Rules {
		where := fmt.Sprintf("rule #%d (%s)", n+1, r.ID)
		if !idRe.MatchString(r.ID) || ids[r.ID] {
			add("%s: id missing, invalid or duplicated", where)
		}
		ids[r.ID] = true
		switch r.Chain {
		case ChainInput:
			if r.To != "" {
				add("%s: input rules cannot have a destination zone", where)
			}
		case ChainForward:
		default:
			add("%s: chain must be input or forward", where)
		}
		if r.From != "" && !zones[r.From] {
			add("%s: unknown zone %q", where, r.From)
		}
		if r.To != "" && !zones[r.To] {
			add("%s: unknown zone %q", where, r.To)
		}
		if _, err := c.ResolveAddrs(r.Src); err != nil {
			add("%s: src: %v", where, err)
		}
		if _, err := c.ResolveAddrs(r.Dst); err != nil {
			add("%s: dst: %v", where, err)
		}
		if !contains(Protos, r.Proto) {
			add("%s: proto must be one of %v", where, Protos)
		}
		if len(r.Ports) > 0 && !(r.Proto == "tcp" || r.Proto == "udp" || r.Proto == "tcp_udp") {
			add("%s: ports need proto tcp, udp or tcp_udp", where)
		}
		for _, p := range r.Ports {
			if err := validPort(p); err != nil {
				add("%s: port %q: %v", where, p, err)
			}
		}
		if !contains(Actions, r.Action) {
			add("%s: action must be one of %v", where, Actions)
		}
		if !commentRe.MatchString(r.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}

	bl := c.Blocklist
	for _, z := range bl.Zones {
		if !zones[z] {
			add("blocklist.zones: unknown zone %q", z)
		}
	}
	feeds := map[string]bool{}
	for _, f := range bl.Feeds {
		if !nameRe.MatchString(f.Name) || feeds[f.Name] {
			add("blocklist feed name %q invalid or duplicated", f.Name)
		}
		feeds[f.Name] = true
		if u, err := url.Parse(f.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("blocklist feed %s: url must be https://", f.Name)
		}
	}
	if bl.UpdateHours < 1 || bl.UpdateHours > 168 {
		add("blocklist.update_hours must be 1..168")
	}
	if _, err := c.ResolveAddrs(bl.Allow); err != nil {
		add("blocklist.allow: %v", err)
	}
	if bl.Auto.Threshold < 5 || bl.Auto.Threshold > 10000 {
		add("blocklist.auto.threshold must be 5..10000")
	}
	if bl.Auto.BanMinutes < 1 || bl.Auto.BanMinutes > 7*24*60 {
		add("blocklist.auto.ban_minutes must be 1..10080")
	}
	if !bl.Active() && (len(bl.Feeds) > 0 || bl.Auto.Enabled) {
		add("blocklist: feeds/auto need at least one zone in blocklist.zones")
	}
	if c.Management.WebPort == BlockPagePort || c.Management.WebPort == BlockPageTLSPort || c.Management.WebPort == 80 {
		add("management.web_port %d is reserved", c.Management.WebPort)
	}
	c.validateWireGuard(add, zones)
	c.validateIDS(add, zones)
	c.validateDDoS(add, zones)
	c.validateNAT(add, zones, ids)
	c.validateWAN(add)
	c.validateServices(add, zones)
	c.validateGeoIP(add, zones)
	c.validateNotify(add)
	c.validateQoS(add)
	c.validateHA(add)
	c.validateIPsec(add)
	c.validateOpenVPN(add, zones)
	c.validateCaptive(add, zones)
	c.validateLDAP(add)
	c.validateInspect(add, zones)
	c.validateSNMP(add, zones)
	c.validateRADIUS(add)
	c.validateRouting(add)
	c.validateApps(add, zones)

	if len(errs) > 0 {
		return fmt.Errorf("invalid config:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

func validPort(s string) error {
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.Atoi(lo)
	if err != nil || a < 1 || a > 65535 {
		return fmt.Errorf("not a port number")
	}
	if isRange {
		b, err := strconv.Atoi(hi)
		if err != nil || b < 1 || b > 65535 || b <= a {
			return fmt.Errorf("bad range")
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// SafeAddrs are networks the blocklist must never drop: the firewall's own
// subnets, internal routes, management sources and blocklist.allow.
func (c *Config) SafeAddrs() []netip.Prefix {
	var out []netip.Prefix
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	for _, r := range c.Routes {
		if p, err := ParsePrefix(r.To); err == nil && p.Bits() > 0 {
			out = append(out, p)
		}
	}
	if c.WireGuard.Enabled {
		out = append(out, c.WireGuard.Prefixes()...)
		for _, p := range c.WireGuard.Peers {
			for _, a := range p.Networks {
				if q, err := ParsePrefix(a); err == nil {
					out = append(out, q)
				}
			}
		}
	}
	if c.OpenVPN.Enabled {
		if p, err := netip.ParsePrefix(c.OpenVPN.Network); err == nil {
			out = append(out, p.Masked())
		}
	}
	m, _ := c.ResolveAddrs(c.Management.Allow)
	a, _ := c.ResolveAddrs(c.Blocklist.Allow)
	return append(append(out, m...), a...)
}

// ValidKey reports whether s is a base64 WireGuard key (32 bytes).
func ValidKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func (c *Config) validateWireGuard(add func(string, ...any), zones map[string]bool) {
	w := c.WireGuard
	if !w.Enabled {
		return
	}
	for _, i := range c.Interfaces {
		if i.Zone == w.Zone {
			add("wireguard.zone %q is already used by interface %s; give the VPN its own zone", w.Zone, i.Name)
		}
		if i.Device() == WGDevice {
			add("interface %s uses device name %s, reserved for WireGuard", i.Name, WGDevice)
		}
	}
	if !nameRe.MatchString(w.Zone) {
		add("wireguard.zone %q is invalid", w.Zone)
	}
	if w.ListenPort < 1 || w.ListenPort > 65535 {
		add("wireguard.listen_port out of range")
	}
	if len(w.Addresses) == 0 {
		add("wireguard.addresses is empty (e.g. 10.99.0.1/24)")
	}
	tunnels := w.Prefixes()
	for _, a := range w.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Bits() == p.Addr().BitLen() {
			add("wireguard.addresses %q must be CIDR with room for peers (e.g. 10.99.0.1/24)", a)
		}
	}
	if len(w.ListenZones) == 0 {
		add("wireguard.listen_zones is empty: no zone would accept the VPN port")
	}
	for _, z := range w.ListenZones {
		if !zones[z] || z == w.Zone {
			add("wireguard.listen_zones: unknown zone %q", z)
		}
	}
	if w.Endpoint != "" {
		host, port, err := net.SplitHostPort(w.Endpoint)
		if err != nil || host == "" || validPort(port) != nil || strings.ContainsAny(host, " \"\\\n/") {
			add("wireguard.endpoint must be host:port (e.g. vpn.example.com:51820)")
		}
	}
	for _, d := range w.ClientDNS {
		if _, err := netip.ParseAddr(d); err != nil {
			add("wireguard.client_dns %q is not an IP address", d)
		}
	}
	for _, a := range w.ClientAllowedIPs {
		if _, err := ParsePrefix(a); err != nil {
			add("wireguard.client_allowed_ips %q: %v", a, err)
		}
	}
	if w.MTU != 0 && (w.MTU < 1280 || w.MTU > 1500) {
		add("wireguard.mtu must be 1280..1500")
	}

	names, keys, addrs := map[string]bool{}, map[string]bool{}, map[netip.Addr]bool{}
	for _, t := range w.Addresses {
		if p, err := netip.ParsePrefix(t); err == nil {
			addrs[p.Addr()] = true
		}
	}
	for _, p := range w.Peers {
		where := "wireguard peer " + p.Name
		if !nameRe.MatchString(p.Name) || names[p.Name] {
			add("%s: name invalid or duplicated", where)
		}
		names[p.Name] = true
		if !ValidKey(p.PublicKey) || keys[p.PublicKey] {
			add("%s: public_key must be a unique 32-byte base64 key", where)
		}
		keys[p.PublicKey] = true
		a, err := ParsePrefix(p.Address)
		inside := false
		for _, t := range tunnels {
			inside = inside || (err == nil && t.Contains(a.Addr()))
		}
		switch {
		case err != nil || a.Bits() != a.Addr().BitLen():
			add("%s: address must be a single IP (e.g. 10.99.0.2/32)", where)
		case !inside:
			add("%s: address %s is outside the tunnel subnet", where, a)
		case addrs[a.Addr()]:
			add("%s: address %s already in use", where, a.Addr())
		}
		if err == nil {
			addrs[a.Addr()] = true
		}
		for _, n := range p.Networks {
			q, err := ParsePrefix(n)
			if err != nil || q.Bits() == 0 {
				add("%s: network %q invalid (default routes are not allowed)", where, n)
			}
		}
		if p.Keepalive < 0 || p.Keepalive > 3600 {
			add("%s: keepalive must be 0..3600", where)
		}
		if !commentRe.MatchString(p.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}
}

// ZoneRefs lists what refers to a zone besides interfaces, for messages.
func (c *Config) ZoneRefs(zone string) []string {
	var refs []string
	for _, r := range c.Rules {
		if r.From == zone || r.To == zone {
			refs = append(refs, "rule "+r.ID)
		}
	}
	if slices.Contains(c.Blocklist.Zones, zone) {
		refs = append(refs, "blocklist.zones")
	}
	if slices.Contains(c.WireGuard.ListenZones, zone) {
		refs = append(refs, "wireguard.listen_zones")
	}
	if slices.Contains(c.DDoS.Zones, zone) {
		refs = append(refs, "ddos.zones")
	}
	if slices.Contains(c.DNS.Zones, zone) {
		refs = append(refs, "dns.zones")
	}
	if slices.Contains(c.NTP.Zones, zone) {
		refs = append(refs, "ntp.zones")
	}
	if slices.Contains(c.SNMP.Zones, zone) {
		refs = append(refs, "snmp.zones")
	}
	for _, p := range c.WAN.Policies {
		if p.From == zone {
			refs = append(refs, "wan policy "+p.Name)
		}
	}
	if slices.Contains(c.GeoIP.Zones, zone) {
		refs = append(refs, "geoip.zones")
	}
	for _, n := range c.NAT.Source {
		if n.Out == zone {
			refs = append(refs, "nat source "+n.ID)
		}
	}
	for _, f := range c.NAT.Forwards {
		if f.In == zone {
			refs = append(refs, "port forward "+f.ID)
		}
	}
	return refs
}

// RenameZone replaces every reference to a zone (interfaces, rules,
// blocklist and WireGuard listen zones).
func (c *Config) RenameZone(old, new string) {
	for i := range c.Interfaces {
		if c.Interfaces[i].Zone == old {
			c.Interfaces[i].Zone = new
		}
	}
	for i := range c.Rules {
		if c.Rules[i].From == old {
			c.Rules[i].From = new
		}
		if c.Rules[i].To == old {
			c.Rules[i].To = new
		}
	}
	for i, z := range c.Blocklist.Zones {
		if z == old {
			c.Blocklist.Zones[i] = new
		}
	}
	for i, z := range c.WireGuard.ListenZones {
		if z == old {
			c.WireGuard.ListenZones[i] = new
		}
	}
	for i, z := range c.DDoS.Zones {
		if z == old {
			c.DDoS.Zones[i] = new
		}
	}
	for _, list := range [][]string{c.DNS.Zones, c.NTP.Zones, c.GeoIP.Zones, c.SNMP.Zones} {
		for i, z := range list {
			if z == old {
				list[i] = new
			}
		}
	}
	for i := range c.NAT.Source {
		if c.NAT.Source[i].Out == old {
			c.NAT.Source[i].Out = new
		}
	}
	for i := range c.WAN.Policies {
		if c.WAN.Policies[i].From == old {
			c.WAN.Policies[i].From = new
		}
	}
	for i := range c.NAT.Forwards {
		if c.NAT.Forwards[i].In == old {
			c.NAT.Forwards[i].In = new
		}
	}
}

// InterfaceFor returns the interface whose subnet contains addr.
func (c *Config) InterfaceFor(addr netip.Addr) *Interface {
	for i := range c.Interfaces {
		for _, a := range c.Interfaces[i].Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Masked().Contains(addr) {
				return &c.Interfaces[i]
			}
		}
	}
	return nil
}

var dropRe = regexp.MustCompile(`^([0-9]{1,10}|group:[A-Za-z0-9_.-]+|re:[^\n\r#]{1,100})$`)

func (c *Config) validateIDS(add func(string, ...any), zones map[string]bool) {
	d := c.IDS
	if !d.Enabled {
		return
	}
	if d.Mode != "ids" && d.Mode != "ips" {
		add("ids.mode must be ids or ips")
	}
	if len(d.Zones) == 0 {
		add("ids.zones is empty: nothing would be inspected")
	}
	for _, z := range d.Zones {
		if !zones[z] {
			add("ids.zones: unknown zone %q", z)
		}
		if d.Mode == "ids" && c.WireGuard.Enabled && z == c.WireGuard.Zone {
			add("ids.zones: zone %q is WireGuard; passive ids mode can only listen on ethernet interfaces", z)
		}
	}
	if _, err := c.ResolveAddrs(d.HomeNet); err != nil {
		add("ids.home_net: %v", err)
	}
	if d.Threads < 1 || d.Threads > 16 {
		add("ids.threads must be 1..16")
	}
	if d.UpdateHours < 1 || d.UpdateHours > 168 {
		add("ids.update_hours must be 1..168")
	}
	for _, m := range d.Drop {
		if !dropRe.MatchString(strings.TrimSpace(m)) {
			add("ids.drop %q: use a SID, group:<file>.rules or re:<text>", m)
		}
	}
	if d.Mode == "ids" && len(d.Drop) > 0 {
		add("ids.drop only works in ips mode")
	}
}

// IDSHomeNet is $HOME_NET: ids.home_net, or every network the firewall
// itself serves (interface subnets, internal routes, the VPN).
func (c *Config) IDSHomeNet() []netip.Prefix {
	if len(c.IDS.HomeNet) > 0 {
		h, _ := c.ResolveAddrs(c.IDS.HomeNet)
		return h
	}
	var out []netip.Prefix
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	for _, r := range c.Routes {
		if p, err := ParsePrefix(r.To); err == nil && p.Bits() > 0 {
			out = append(out, p)
		}
	}
	if c.WireGuard.Enabled {
		out = append(out, c.WireGuard.Prefixes()...)
		for _, p := range c.WireGuard.Peers {
			for _, n := range p.Networks {
				if q, err := ParsePrefix(n); err == nil {
					out = append(out, q)
				}
			}
		}
	}
	return out
}

// BlockPagePort is where the firewall serves the "site blocked" page; web
// requests to blocked destinations are redirected to it.
const BlockPagePort = 8081

// BlockPageTLSPort serves the same page over HTTPS for the DNS filter's
// block address, with a certificate for the requested name signed by the
// firewall CA: a warning on clients without that CA, the page after it.
const BlockPageTLSPort = 8084

func (c *Config) validateDDoS(add func(string, ...any), zones map[string]bool) {
	d := c.DDoS
	if !d.Active() {
		// Off: nothing renders; configs built in code (setup) lack defaults.
		return
	}
	for _, z := range d.Zones {
		if !zones[z] {
			add("ddos.zones: unknown zone %q", z)
		}
	}
	for _, v := range []struct {
		name   string
		n, max int
	}{{"syn_rate", d.SynRate, 1000000}, {"conn_limit", d.ConnLimit, 1000000}, {"udp_rate", d.UDPRate, 10000000},
		{"icmp_rate", d.ICMPRate, 100000}, {"ban_after", d.BanAfter, 10000000}} {
		if v.n < 1 || v.n > v.max {
			add("ddos.%s must be 1..%d", v.name, v.max)
		}
	}
	if d.ConntrackMax != 0 && (d.ConntrackMax < 16384 || d.ConntrackMax > 16777216) {
		add("ddos.conntrack_max must be 0 (kernel default) or 16384..16777216")
	}
	if _, err := c.ResolveAddrs(d.Allow); err != nil {
		add("ddos.allow: %v", err)
	}
	seen := map[string]bool{}
	for _, s := range d.Services {
		where := fmt.Sprintf("ddos service %s/%s", s.Proto, s.Port)
		if s.Proto != "tcp" && s.Proto != "udp" {
			add("%s: proto must be tcp or udp", where)
		}
		if err := validPort(s.Port); err != nil {
			add("%s: port: %v", where, err)
		}
		if seen[s.Proto+"/"+s.Port] {
			add("%s defined twice", where)
		}
		seen[s.Proto+"/"+s.Port] = true
		if s.Rate < 1 || s.Rate > 10000000 {
			add("%s: rate must be 1..10000000", where)
		}
		if s.Total < 0 || s.Total > 10000000 {
			add("%s: total must be 0..10000000", where)
		}
		if !commentRe.MatchString(s.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}
}

// DDoSAllow is what the DDoS limits never apply to.
func (c *Config) DDoSAllow() []netip.Prefix { return c.Exempt(c.DDoS.Zones, c.DDoS.Allow) }

// Exempt is what a filter on the internet-facing zones must never drop:
// like SafeAddrs plus extra, but the subnets of those zones' own
// interfaces only through their gateways, since anything else on such a
// link, e.g. neighbours on an ISP's shared subnet, is as untrusted as the
// rest of the internet. /0 entries (management.allow 0.0.0.0/0) are left
// out, or they would exempt everyone.
func (c *Config) Exempt(zones, extra []string) []netip.Prefix {
	outside := map[netip.Prefix]bool{}
	for _, i := range c.Interfaces {
		if !slices.Contains(zones, i.Zone) {
			continue
		}
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				outside[p.Masked()] = true
			}
		}
	}
	var out []netip.Prefix
	for _, p := range c.SafeAddrs() {
		if !outside[p] && p.Bits() > 0 {
			out = append(out, p)
		}
	}
	vias := []string{}
	for _, r := range c.Routes {
		vias = append(vias, r.Via)
	}
	for _, g := range c.WAN.Gateways {
		vias = append(vias, g.Via)
	}
	for _, v := range vias {
		if via, err := netip.ParseAddr(v); err == nil {
			for p := range outside {
				if p.Contains(via) {
					out = append(out, netip.PrefixFrom(via, via.BitLen()))
				}
			}
		}
	}
	a, _ := c.ResolveAddrs(extra)
	for _, p := range a {
		if p.Bits() > 0 {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) validateNAT(add func(string, ...any), zones, ruleIDs map[string]bool) {
	seen := map[string]bool{}
	id := func(where, v string) {
		if !idRe.MatchString(v) || seen[v] || ruleIDs[v] {
			add("%s: id missing, invalid or duplicated", where)
		}
		seen[v] = true
	}
	for n, s := range c.NAT.Source {
		where := fmt.Sprintf("nat source #%d (%s)", n+1, s.ID)
		id(where, s.ID)
		if !zones[s.Out] {
			add("%s: unknown zone %q", where, s.Out)
		}
		src, err := c.ResolveAddrs(s.Src)
		if err != nil {
			add("%s: src: %v", where, err)
		}
		if s.To != "" {
			to, err := netip.ParseAddr(s.To)
			if err != nil {
				add("%s: to %q is not an IP address", where, s.To)
			} else {
				for _, p := range src {
					if p.Addr().Is4() != to.Is4() {
						add("%s: source %s and address %s are different IP families", where, p, to)
					}
				}
			}
		}
		if !commentRe.MatchString(s.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}
	ext := map[string]bool{}
	for n, f := range c.NAT.Forwards {
		where := fmt.Sprintf("port forward #%d (%s)", n+1, f.ID)
		id(where, f.ID)
		if !zones[f.In] {
			add("%s: unknown zone %q", where, f.In)
		}
		if f.Proto != "tcp" && f.Proto != "udp" && f.Proto != "tcp_udp" {
			add("%s: proto must be tcp, udp or tcp_udp", where)
		}
		if err := validPort(f.Port); err != nil {
			add("%s: port %q: %v", where, f.Port, err)
		}
		if f.ToPort != "" {
			if err := validPort(f.ToPort); err != nil || strings.Contains(f.ToPort, "-") {
				add("%s: to_port %q must be a single port", where, f.ToPort)
			}
		}
		to, err := netip.ParseAddr(f.To)
		if err != nil {
			add("%s: to %q is not an IP address", where, f.To)
		}
		if f.Dst != "" {
			if d, err := netip.ParseAddr(f.Dst); err != nil || (to.IsValid() && d.Is4() != to.Is4()) {
				add("%s: dst %q must be an IP address of the same family as to", where, f.Dst)
			}
		}
		src, err := c.ResolveAddrs(f.Src)
		if err != nil {
			add("%s: src: %v", where, err)
		}
		for _, p := range src {
			if to.IsValid() && p.Addr().Is4() != to.Is4() {
				add("%s: source %s and server %s are different IP families", where, p, to)
			}
		}
		if !commentRe.MatchString(f.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
		if !f.Disabled {
			for _, p := range strings.Split(strings.ReplaceAll(f.Proto, "tcp_udp", "tcp,udp"), ",") {
				k := f.In + "/" + p + "/" + f.Dst + "/" + f.Port
				if ext[k] {
					add("%s: %s port %s from zone %s is already forwarded", where, p, f.Port, f.In)
				}
				ext[k] = true
			}
		}
	}
}

func (c *Config) validateWAN(add func(string, ...any)) {
	w := c.WAN
	if !w.Active() {
		return
	}
	if w.Mode != "failover" && w.Mode != "balance" {
		add("wan.mode must be failover or balance")
	}
	if w.Sticky != "" && w.Sticky != "connection" && w.Sticky != "host" {
		add("wan.sticky must be connection or host")
	}
	if w.Interval < 1 || w.Interval > 300 {
		add("wan.interval must be 1..300 seconds")
	}
	if w.DownAfter < 1 || w.DownAfter > 100 {
		add("wan.down_after must be 1..100")
	}
	for _, r := range c.Routes {
		if p, err := ParsePrefix(r.To); err == nil && p.Bits() == 0 && p.Addr().Is4() {
			add("routes: remove the IPv4 default route %s via %s; with wan.gateways the gateways provide it", r.To, r.Via)
		}
	}
	names, mons := map[string]bool{}, map[netip.Addr]bool{}
	for _, g := range w.Gateways {
		where := "wan gateway " + g.Name
		if !nameRe.MatchString(g.Name) || names[g.Name] {
			add("%s: name invalid or duplicated", where)
		}
		names[g.Name] = true
		i := c.Iface(g.Interface)
		if i == nil {
			add("%s: unknown interface %q", where, g.Interface)
		}
		via, err := netip.ParseAddr(g.Via)
		if err != nil || !via.Is4() {
			add("%s: via %q must be an IPv4 address", where, g.Via)
		} else if i != nil {
			inside := false
			for _, a := range i.Addresses {
				if p, err := netip.ParsePrefix(a); err == nil && p.Masked().Contains(via) && p.Addr() != via {
					inside = true
				}
			}
			if !inside {
				add("%s: via %s is not inside a subnet of interface %s", where, via, g.Interface)
			}
		}
		mon, err := netip.ParseAddr(g.Monitor)
		switch {
		case err != nil || !mon.Is4():
			add("%s: monitor %q must be an IPv4 address (e.g. 1.1.1.1)", where, g.Monitor)
		case mons[mon]:
			add("%s: monitor %s is used by another gateway; each needs its own", where, mon)
		}
		mons[mon] = true
		if g.Priority < 1 || g.Priority > 100 {
			add("%s: priority must be 1..100", where)
		}
		if g.Weight < 1 || g.Weight > 100 {
			add("%s: weight must be 1..100", where)
		}
	}
	if len(w.Gateways) > 60 {
		add("wan.gateways: at most 60")
	}
	zones := map[string]bool{}
	for _, z := range c.Zones() {
		zones[z] = true
	}
	pnames := map[string]bool{}
	for _, p := range w.Policies {
		where := "wan policy " + p.Name
		if !nameRe.MatchString(p.Name) || pnames[p.Name] {
			add("%s: name invalid or duplicated", where)
		}
		pnames[p.Name] = true
		if w.GatewayIndex(p.Gateway) < 0 {
			add("%s: unknown gateway %q", where, p.Gateway)
		}
		if p.From == "" && len(p.Src) == 0 {
			add("%s: set a source zone or addresses", where)
		}
		if p.From != "" && !zones[p.From] {
			add("%s: unknown zone %q", where, p.From)
		}
		if g := w.GatewayIndex(p.Gateway); g >= 0 && p.From != "" {
			if i := c.Iface(w.Gateways[g].Interface); i != nil && i.Zone == p.From {
				add("%s: from is the gateway's own zone", where)
			}
		}
		if _, err := c.ResolveAddrs(p.Src); err != nil {
			add("%s: src: %v", where, err)
		}
		if _, err := c.ResolveAddrs(p.Dst); err != nil {
			add("%s: dst: %v", where, err)
		}
		if !contains(Protos, p.Proto) {
			add("%s: proto must be one of %v", where, Protos)
		}
		if len(p.Ports) > 0 && !(p.Proto == "tcp" || p.Proto == "udp" || p.Proto == "tcp_udp") {
			add("%s: ports need proto tcp, udp or tcp_udp", where)
		}
		for _, port := range p.Ports {
			if err := validPort(port); err != nil {
				add("%s: port %q: %v", where, port, err)
			}
		}
	}
}

// Routing tables and marks of policy-based routing: gateway i has table
// PBRTable+i (dropped by the WAN monitor while the gateway is down) and
// PBRStrictTable+i (always through it); connection marks use bits
// 0x0000ff00, QoS keeps the top byte.
const (
	PBRTable       = 200
	PBRStrictTable = 264
	PBRMask        = 0x0000ff00
)

// PBRMark is the mark selecting gateway i's table (strict or not).
func PBRMark(i int, strict bool) uint32 {
	if strict {
		return uint32(i+65) << 8
	}
	return uint32(i+1) << 8
}

var (
	macRe    = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	domainRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidDomain reports whether s is a lower-case DNS name.
func ValidDomain(s string) bool { return len(s) <= 253 && domainRe.MatchString(s) }

func (c *Config) validateServices(add func(string, ...any), zones map[string]bool) {
	served := map[string]bool{}
	for _, s := range c.DHCP.Servers {
		where := "dhcp server " + s.Interface
		i := c.Iface(s.Interface)
		if i == nil {
			add("%s: unknown interface", where)
			continue
		}
		if served[s.Interface] {
			add("%s: defined twice", where)
		}
		served[s.Interface] = true
		p, ok := i.Addr4()
		if !ok {
			add("%s: the interface has no IPv4 address", where)
			continue
		}
		net := p.Masked()
		start, err1 := netip.ParseAddr(s.Start)
		end, err2 := netip.ParseAddr(s.End)
		switch {
		case err1 != nil || err2 != nil || !start.Is4() || !end.Is4():
			add("%s: start and end must be IPv4 addresses", where)
		case !net.Contains(start) || !net.Contains(end):
			add("%s: range %s-%s is outside %s", where, start, end, net)
		case end.Less(start):
			add("%s: end %s is before start %s", where, end, start)
		case !p.Addr().Less(start) && !end.Less(p.Addr()):
			add("%s: range %s-%s contains the firewall address %s", where, start, end, p.Addr())
		}
		if s.LeaseHours < 1 || s.LeaseHours > 24*30 {
			add("%s: lease_hours must be 1..720", where)
		}
		if s.Gateway != "" {
			if g, err := netip.ParseAddr(s.Gateway); err != nil || !net.Contains(g) {
				add("%s: gateway %q must be an address in %s", where, s.Gateway, net)
			}
		}
		for _, d := range s.DNS {
			if _, err := netip.ParseAddr(d); err != nil {
				add("%s: dns %q is not an IP address", where, d)
			}
		}
		if s.Domain != "" && !ValidDomain(s.Domain) {
			add("%s: domain %q is invalid", where, s.Domain)
		}
		macs, ips := map[string]bool{}, map[netip.Addr]bool{}
		for _, h := range s.Static {
			m := strings.ToLower(h.MAC)
			ip, err := netip.ParseAddr(h.IP)
			switch {
			case !macRe.MatchString(m):
				add("%s: static %q: MAC must look like aa:bb:cc:dd:ee:ff", where, h.MAC)
			case macs[m]:
				add("%s: MAC %s listed twice", where, m)
			case err != nil || !net.Contains(ip) || ip == p.Addr():
				add("%s: static %s: %q must be a free address in %s", where, m, h.IP, net)
			case ips[ip]:
				add("%s: address %s given to two devices", where, ip)
			}
			macs[m], ips[ip] = true, true
			if h.Name != "" && !nameRe.MatchString(strings.ToLower(h.Name)) {
				add("%s: static name %q: use letters, digits and - only", where, h.Name)
			}
		}
	}
	for _, r := range c.DHCP.Relays {
		where := "dhcp relay " + r.Interface
		if i := c.Iface(r.Interface); i == nil {
			add("%s: unknown interface", where)
		} else if _, ok := i.Addr4(); !ok {
			add("%s: the interface has no IPv4 address", where)
		}
		if served[r.Interface] {
			add("%s: the interface already has a DHCP server", where)
		}
		if a, err := netip.ParseAddr(r.Server); err != nil || !a.Is4() {
			add("%s: server %q must be an IPv4 address", where, r.Server)
		}
	}

	d := c.DNS
	for _, z := range d.Zones {
		if !zones[z] {
			add("dns.zones: unknown zone %q", z)
		}
	}
	for _, u := range d.Upstream {
		if _, err := netip.ParseAddr(u); err != nil {
			add("dns.upstream %q is not an IP address", u)
		}
	}
	if d.Active() && len(d.Upstream) == 0 && len(c.System.DNS) == 0 {
		add("dns: no upstream server (set dns.upstream or system.dns)")
	}
	if d.CacheSize < 0 || d.CacheSize > 1000000 {
		add("dns.cache_size must be 0..1000000")
	}
	for _, r := range d.Records {
		if !ValidDomain(r.Name) {
			add("dns record %q: invalid name", r.Name)
		}
		if _, err := netip.ParseAddr(r.IP); err != nil {
			add("dns record %s: %q is not an IP address", r.Name, r.IP)
		}
	}
	f := d.Filter
	lists := map[string]bool{}
	for _, l := range f.Lists {
		if !nameRe.MatchString(l.Name) || lists[l.Name] {
			add("dns filter list name %q invalid or duplicated", l.Name)
		}
		lists[l.Name] = true
		if u, err := url.Parse(l.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("dns filter list %s: url must be https://", l.Name)
		}
	}
	for _, list := range [][]string{f.Block, f.Allow} {
		for _, n := range list {
			if !ValidDomain(n) {
				add("dns filter: %q is not a domain name", n)
			}
		}
	}
	if f.Enabled && (f.UpdateHours < 1 || f.UpdateHours > 168) {
		add("dns.filter.update_hours must be 1..168")
	}
	if f.Enabled && !d.Active() {
		add("dns.filter needs the DNS resolver on (dns.zones)")
	}
	if f.Enabled && f.BlockPage {
		if _, ok := c.DNSBlockAddr(); !ok {
			add("dns.filter.block_page: the first DNS zone has no IPv4 address")
		}
	}

	for _, z := range c.NTP.Zones {
		if !zones[z] {
			add("ntp.zones: unknown zone %q", z)
		}
	}
	for _, s := range c.NTP.Servers {
		if !ValidDomain(strings.ToLower(s)) {
			if _, err := netip.ParseAddr(s); err != nil {
				add("ntp.servers %q is neither a host name nor an IP address", s)
			}
		}
	}
}

func (c *Config) validateGeoIP(add func(string, ...any), zones map[string]bool) {
	g := c.GeoIP
	if len(g.Zones) == 0 && len(g.Countries) == 0 {
		return
	}
	for _, z := range g.Zones {
		if !zones[z] {
			add("geoip.zones: unknown zone %q", z)
		}
	}
	if g.Mode != "block" && g.Mode != "allow" {
		add("geoip.mode must be block or allow")
	}
	seen := map[string]bool{}
	for _, cc := range g.Countries {
		if _, ok := Countries[cc]; !ok {
			add("geoip.countries: %q is not an ISO 3166 country code", cc)
		}
		if seen[cc] {
			add("geoip.countries: %s listed twice", cc)
		}
		seen[cc] = true
	}
	if g.Mode == "allow" && g.Outbound {
		add("geoip.outbound only works in block mode")
	}
	if _, err := c.ResolveAddrs(g.Allow); err != nil {
		add("geoip.allow: %v", err)
	}
	if g.UpdateHours < 1 || g.UpdateHours > 24*30 {
		add("geoip.update_hours must be 1..720")
	}
	for _, u := range []string{g.Source, g.Source6} {
		if pu, err := url.Parse(strings.ReplaceAll(u, "%s", "id")); err != nil || pu.Scheme != "https" || strings.Count(u, "%s") != 1 {
			add("geoip.source %q must be an https:// URL with one %%s for the country code", u)
		}
	}
}

var emailRe = regexp.MustCompile(`^[^@\s"<>]+@[^@\s"<>]+\.[^@\s"<>]+$`)

func (c *Config) validateNotify(add func(string, ...any)) {
	n := c.Notify
	if !slices.Contains([]string{"info", "warning", "critical"}, n.MinLevel) {
		add("notify.min_level must be info, warning or critical")
	}
	if n.Cooldown < 1 || n.Cooldown > 24*60 {
		add("notify.cooldown_minutes must be 1..1440")
	}
	if n.ReportHour < 0 || n.ReportHour > 23 {
		add("notify.report_hour must be 0..23")
	}
	for _, k := range n.Events {
		if !slices.Contains(NotifyKinds, k) {
			add("notify.events: %q is not one of %v", k, NotifyKinds)
		}
	}
	if e := n.Email; e.Enabled {
		if e.Server == "" || strings.ContainsAny(e.Server, " /:") {
			add("notify.email.server must be a host name")
		}
		if e.Port < 1 || e.Port > 65535 {
			add("notify.email.port out of range")
		}
		if !slices.Contains([]string{"starttls", "tls", "none"}, e.TLS) {
			add("notify.email.tls must be starttls, tls or none")
		}
		if !emailRe.MatchString(e.From) {
			add("notify.email.from %q is not an email address", e.From)
		}
		if len(e.To) == 0 {
			add("notify.email.to is empty")
		}
		for _, t := range e.To {
			if !emailRe.MatchString(t) {
				add("notify.email.to %q is not an email address", t)
			}
		}
	}
	if w := n.Webhook; w.Enabled {
		if u, err := url.Parse(w.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			add("notify.webhook.url must be an http(s):// URL")
		}
	}
	if t := n.Telegram; t.Enabled {
		if _, err := strconv.ParseInt(t.ChatID, 10, 64); err != nil && !strings.HasPrefix(t.ChatID, "@") {
			add("notify.telegram.chat_id must be a number (or @channel)")
		}
	}
	for _, l := range c.Logging.Remote {
		where := "logging.remote " + l.Host
		if l.Host == "" || strings.ContainsAny(l.Host, " /") {
			add("%s: host must be a name or address", where)
		}
		if l.Port < 1 || l.Port > 65535 {
			add("%s: port out of range", where)
		}
		if !slices.Contains([]string{"udp", "tcp", "tls"}, l.Proto) {
			add("%s: proto must be udp, tcp or tls", where)
		}
		if !slices.Contains([]string{"rfc5424", "rfc3164"}, l.Format) {
			add("%s: format must be rfc5424 or rfc3164", where)
		}
		if !slices.Contains([]string{"all", "firewall", "security"}, l.Filter) {
			add("%s: filter must be all, firewall or security", where)
		}
	}
}

func (c *Config) validateQoS(add func(string, ...any)) {
	q := c.QoS
	seen := map[string]bool{}
	for _, l := range q.Links {
		where := "qos link " + l.Interface
		if c.Iface(l.Interface) == nil {
			add("%s: unknown interface", where)
		}
		if seen[l.Interface] {
			add("%s: listed twice", where)
		}
		seen[l.Interface] = true
		if l.UploadMbit < 1 || l.UploadMbit > 100000 || l.DownloadMbit < 0 || l.DownloadMbit > 100000 {
			add("%s: speeds must be 1..100000 Mbit (download 0 = not shaped)", where)
		}
	}
	names := map[string]bool{}
	for _, k := range q.Classes {
		where := "qos class " + k.Name
		if !nameRe.MatchString(k.Name) || names[k.Name] {
			add("%s: name invalid or duplicated", where)
		}
		names[k.Name] = true
		if _, ok := QoSPriorities[k.Priority]; !ok {
			add("%s: priority must be voice, video, normal or bulk", where)
		}
		switch k.Proto {
		case "", "any", "tcp", "udp", "tcp_udp":
		default:
			add("%s: proto must be tcp, udp, tcp_udp or any", where)
		}
		if len(k.Ports) > 0 && (k.Proto == "" || k.Proto == "any") {
			add("%s: ports need proto tcp, udp or tcp_udp", where)
		}
		for _, p := range k.Ports {
			if err := validPort(p); err != nil {
				add("%s: port %q: %v", where, p, err)
			}
		}
		if _, err := c.ResolveAddrs(k.Src); err != nil {
			add("%s: src: %v", where, err)
		}
		if _, err := c.ResolveAddrs(k.Dst); err != nil {
			add("%s: dst: %v", where, err)
		}
		if len(k.Ports) == 0 && len(k.Src) == 0 && len(k.Dst) == 0 {
			add("%s: give ports or addresses to match", where)
		}
		if !commentRe.MatchString(k.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}
	lnames := map[string]bool{}
	for _, l := range q.Limits {
		where := "qos limit " + l.Name
		if !nameRe.MatchString(l.Name) || lnames[l.Name] {
			add("%s: name invalid or duplicated", where)
		}
		lnames[l.Name] = true
		if len(l.Addresses) == 0 {
			add("%s: no addresses", where)
		}
		if _, err := c.ResolveAddrs(l.Addresses); err != nil {
			add("%s: %v", where, err)
		}
		if l.DownloadMbit < 0 || l.UploadMbit < 0 || (l.DownloadMbit == 0 && l.UploadMbit == 0) || l.DownloadMbit > 100000 || l.UploadMbit > 100000 {
			add("%s: set download and/or upload (Mbit, up to 100000)", where)
		}
	}
}

func (c *Config) validateHA(add func(string, ...any)) {
	h := c.HA
	if !h.Enabled {
		return
	}
	if h.Role != "primary" && h.Role != "secondary" {
		add("ha.role must be primary or secondary")
	}
	if h.VRID < 1 || h.VRID > 255 {
		add("ha.vrid must be 1..255")
	}
	si := c.Iface(h.SyncInterface)
	peer, err := netip.ParseAddr(h.Peer)
	switch {
	case si == nil:
		add("ha.sync_interface %q is not an interface", h.SyncInterface)
	case err != nil || !peer.Is4():
		add("ha.peer %q must be the other node's IPv4 address", h.Peer)
	default:
		p, ok := si.Addr4()
		if !ok || !p.Masked().Contains(peer) || p.Addr() == peer {
			add("ha.peer %s must be in the subnet of %s and not this node's address", peer, h.SyncInterface)
		}
	}
	if len(h.Virtual) == 0 {
		add("ha.virtual is empty: no address would move on failover")
	}
	seen := map[string]bool{}
	for _, v := range h.Virtual {
		where := "ha virtual " + v.Address
		i := c.Iface(v.Interface)
		vp, err := netip.ParsePrefix(v.Address)
		switch {
		case i == nil:
			add("%s: unknown interface %q", where, v.Interface)
		case err != nil || !vp.Addr().Is4():
			add("%s: must be IPv4 CIDR (e.g. 10.10.1.1/24)", where)
		default:
			own, ok := i.Addr4()
			if !ok || !own.Masked().Contains(vp.Addr()) || own.Addr() == vp.Addr() {
				add("%s: must be a free address in the subnet of %s (each node keeps its own address there)", where, v.Interface)
			}
		}
		if seen[v.Interface] {
			add("%s: one virtual address per interface", where)
		}
		seen[v.Interface] = true
	}
}

var proposalRe = regexp.MustCompile(`^[a-z0-9_]+(-[a-z0-9_]+)*(,[a-z0-9_]+(-[a-z0-9_]+)*)*$`)

func (c *Config) validateIPsec(add func(string, ...any)) {
	names := map[string]bool{}
	for _, t := range c.IPsec.Tunnels {
		where := "ipsec tunnel " + t.Name
		if !nameRe.MatchString(t.Name) || names[t.Name] {
			add("%s: name invalid or duplicated", where)
		}
		names[t.Name] = true
		if t.Remote == "" || strings.ContainsAny(t.Remote, " ,\"{}") {
			add("%s: remote must be an address or host name", where)
		}
		if t.Local != "" {
			if _, err := netip.ParseAddr(t.Local); err != nil {
				add("%s: local %q is not an IP address", where, t.Local)
			}
		}
		for _, id := range []string{t.LocalID, t.RemoteID} {
			if strings.ContainsAny(id, " \"{}") {
				add("%s: id %q contains forbidden characters", where, id)
			}
		}
		if len(t.LocalSubnets) == 0 || len(t.RemoteSubnets) == 0 {
			add("%s: local_subnets and remote_subnets are required", where)
		}
		for _, n := range append(append([]string{}, t.LocalSubnets...), t.RemoteSubnets...) {
			if _, err := netip.ParsePrefix(n); err != nil {
				add("%s: %q must be CIDR", where, n)
			}
		}
		if !nameRe.MatchString(t.Zone) {
			add("%s: zone %q is invalid", where, t.Zone)
		}
		for _, i := range c.Interfaces {
			if i.Zone == t.Zone {
				add("%s: zone %q is already used by interface %s; give the tunnels their own zone", where, t.Zone, i.Name)
			}
		}
		if t.Version != 1 && t.Version != 2 {
			add("%s: version must be 1 or 2", where)
		}
		if !proposalRe.MatchString(t.Proposals) || !proposalRe.MatchString(t.ESPProposals) {
			add("%s: proposals must look like aes256-sha256-modp2048[,…]", where)
		}
		if !commentRe.MatchString(t.Comment) {
			add("%s: comment contains forbidden characters", where)
		}
	}
}

func (c *Config) validateOpenVPN(add func(string, ...any), zones map[string]bool) {
	o := c.OpenVPN
	if !o.Enabled {
		return
	}
	if o.Port < 1 || o.Port > 65535 || o.Port == c.Management.WebPort {
		add("openvpn.port must be 1..65535 and not the panel port")
	}
	if o.Proto != "udp" && o.Proto != "tcp" {
		add("openvpn.proto must be udp or tcp")
	}
	n, err := netip.ParsePrefix(o.Network)
	if err != nil || !n.Addr().Is4() || n.Bits() > 29 || n.Masked() != n {
		add("openvpn.network must be an IPv4 network like 10.98.0.0/24")
	}
	if !nameRe.MatchString(o.Zone) {
		add("openvpn.zone %q is invalid", o.Zone)
	}
	for _, i := range c.Interfaces {
		if i.Zone == o.Zone {
			add("openvpn.zone %q is already used by interface %s", o.Zone, i.Name)
		}
	}
	if len(o.ListenZones) == 0 {
		add("openvpn.listen_zones is empty: no zone would accept the VPN port")
	}
	for _, z := range o.ListenZones {
		if !zones[z] || z == o.Zone {
			add("openvpn.listen_zones: unknown zone %q", z)
		}
	}
	if o.Endpoint == "" || strings.ContainsAny(o.Endpoint, " /:\"") {
		add("openvpn.endpoint must be the host name or address clients connect to")
	}
	for _, r := range o.Routes {
		if p, err := netip.ParsePrefix(r); err != nil || !p.Addr().Is4() {
			add("openvpn.routes %q must be IPv4 CIDR", r)
		}
	}
	for _, d := range o.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			add("openvpn.dns %q is not an IP address", d)
		}
	}
	names := map[string]bool{}
	for _, cl := range o.Clients {
		if !nameRe.MatchString(cl.Name) || names[cl.Name] {
			add("openvpn client %q: name invalid or duplicated", cl.Name)
		}
		names[cl.Name] = true
		if !commentRe.MatchString(cl.Comment) {
			add("openvpn client %s: comment contains forbidden characters", cl.Name)
		}
	}
}

func (c *Config) validateCaptive(add func(string, ...any), zones map[string]bool) {
	p := c.Captive
	if !p.Active() {
		return
	}
	for _, z := range p.Zones {
		if !zones[z] {
			add("captive.zones: unknown zone %q", z)
		}
		if slices.Contains(c.DDoS.Zones, z) || slices.Contains(c.Blocklist.Zones, z) {
			add("captive.zones: %q is an internet-facing zone; the portal is for client networks", z)
		}
	}
	if p.Mode == "radius" && len(c.RADIUS.Servers) == 0 {
		add("captive.mode radius: set radius.servers")
	}
	if !slices.Contains([]string{"click", "password", "voucher", "radius"}, p.Mode) {
		add("captive.mode must be click, password or voucher")
	}
	if p.Minutes < 5 || p.Minutes > 60*24*30 {
		add("captive.minutes must be 5..43200")
	}
	if len(p.Title) > 80 || len(p.Message) > 2000 {
		add("captive: title up to 80 and message up to 2000 characters")
	}
	if _, err := c.ResolveAddrs(p.Allow); err != nil {
		add("captive.allow: %v", err)
	}
	if p.Redirect != "" {
		if u, err := url.Parse(p.Redirect); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			add("captive.redirect must be an http(s):// URL")
		}
	}
}

func (c *Config) validateLDAP(add func(string, ...any)) {
	l := c.Management.LDAP
	if !l.Enabled {
		return
	}
	u, err := url.Parse(l.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		add("management.ldap.url must be ldap://host or ldaps://host")
	} else if u.Scheme == "ldap" && !l.StartTLS {
		add("management.ldap: plain ldap:// sends passwords in clear; use ldaps:// or starttls")
	}
	if l.BaseDN == "" {
		add("management.ldap.base_dn is required (e.g. dc=kantor,dc=local)")
	}
	if !strings.Contains(l.UserFilter, "%s") || !strings.HasPrefix(l.UserFilter, "(") {
		add("management.ldap.user_filter must be an LDAP filter with %%s for the user name")
	}
	if l.AdminGroup == "" && l.OperatorGroup == "" && l.ViewerGroup == "" {
		add("management.ldap: set at least one of admin_group, operator_group, viewer_group")
	}
}

func (c *Config) validateInspect(add func(string, ...any), zones map[string]bool) {
	in := c.Inspect
	if !in.Active() {
		return
	}
	for _, z := range in.Zones {
		if !zones[z] {
			add("tls_inspect.zones: unknown zone %q", z)
		}
		if slices.Contains(c.DDoS.Zones, z) || slices.Contains(c.Blocklist.Zones, z) {
			add("tls_inspect.zones: %q is internet-facing; inspect client zones only", z)
		}
	}
	for _, d := range in.Bypass {
		if !ValidDomain(strings.TrimPrefix(d, "*.")) {
			add("tls_inspect.bypass: %q is not a domain", d)
		}
	}
	for _, u := range in.BlockURLs {
		host, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "/")
		if !ValidDomain(strings.ToLower(host)) {
			add("tls_inspect.block_urls: %q must be host or host/path", u)
		}
	}
}

func (c *Config) validateSNMP(add func(string, ...any), zones map[string]bool) {
	sn := c.SNMP
	if !sn.Active() {
		return
	}
	for _, z := range sn.Zones {
		if !zones[z] {
			add("snmp.zones: unknown zone %q", z)
		}
	}
	if len(sn.Allow) == 0 {
		add("snmp.allow: list the monitoring servers allowed to poll (CIDR)")
	}
	for _, a := range sn.Allow {
		p, err := ParsePrefix(a)
		if err != nil {
			add("snmp.allow %q: %v", a, err)
		} else if p.Bits() == 0 {
			add("snmp.allow %q: SNMP must not be open to everyone", a)
		}
	}
	if !commentRe.MatchString(sn.Location) || !commentRe.MatchString(sn.Contact) {
		add("snmp.location/contact: at most 120 characters, no quotes or backslashes")
	}
	if sn.V3User != "" && !nameRe.MatchString(sn.V3User) {
		add("snmp.v3_user %q: lowercase letters, digits, - and _ only", sn.V3User)
	}
	if t := sn.TrapHost; t != "" {
		host := t
		if h, port, err := net.SplitHostPort(t); err == nil {
			host = h
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				add("snmp.trap_host %q: bad port", t)
			}
		}
		if _, err := netip.ParseAddr(host); err != nil && !ValidDomain(strings.ToLower(host)) {
			add("snmp.trap_host %q: not a host name or IP address", t)
		}
	}
}

func (c *Config) validateRADIUS(add func(string, ...any)) {
	rd := c.RADIUS
	if rd.Panel && len(rd.Servers) == 0 {
		add("radius.panel: set radius.servers")
	}
	for _, sv := range rd.Servers {
		host := sv
		if h, port, err := net.SplitHostPort(sv); err == nil {
			host = h
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				add("radius.servers %q: bad port", sv)
			}
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !ValidDomain(strings.ToLower(host)) {
			add("radius.servers %q: not a host name or IP address", sv)
		}
	}
	if !commentRe.MatchString(rd.NASID) {
		add("radius.nas_id: at most 120 plain characters")
	}
	if rd.DefaultRole != "" && !slices.Contains([]string{"admin", "operator", "viewer"}, rd.DefaultRole) {
		add("radius.default_role must be admin, operator, viewer or empty")
	}
}

// RoutingRouterID returns routing.router_id or the first IPv4 interface
// address.
func (c *Config) RoutingRouterID() string {
	if c.Routing.RouterID != "" {
		return c.Routing.RouterID
	}
	for _, i := range c.Interfaces {
		if p, ok := i.Addr4(); ok {
			return p.Addr().String()
		}
	}
	return ""
}

// OSPFArea normalises an area to dotted form.
func OSPFArea(a string) (string, error) {
	if a == "" {
		return "0.0.0.0", nil
	}
	if n, err := strconv.ParseUint(a, 10, 32); err == nil {
		return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}).String(), nil
	}
	if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
		return ip.String(), nil
	}
	return "", fmt.Errorf("area %q must be a number or dotted (0.0.0.0)", a)
}

func (c *Config) validateRouting(add func(string, ...any)) {
	rt := c.Routing
	if !rt.Active() {
		return
	}
	if id, err := netip.ParseAddr(c.RoutingRouterID()); err != nil || !id.Is4() {
		add("routing.router_id: set an IPv4 address (no interface has one)")
	}
	if o := rt.OSPF; o.Enabled {
		if len(o.Interfaces) == 0 {
			add("routing.ospf: list the interfaces")
		}
		seen := map[string]bool{}
		for _, oi := range o.Interfaces {
			where := "routing.ospf interface " + oi.Interface
			if c.Iface(oi.Interface) == nil {
				add("%s: unknown interface", where)
			}
			if seen[oi.Interface] {
				add("%s: listed twice", where)
			}
			seen[oi.Interface] = true
			if _, err := OSPFArea(oi.Area); err != nil {
				add("%s: %v", where, err)
			}
			if oi.Cost < 0 || oi.Cost > 65535 {
				add("%s: cost must be 1..65535", where)
			}
		}
		for _, r := range o.Redistribute {
			if r != "connected" && r != "static" {
				add("routing.ospf.redistribute: %q (connected, static)", r)
			}
		}
	}
	b := rt.BGP
	if b.ASN == 0 {
		if len(b.Neighbors) > 0 || len(b.Networks) > 0 {
			add("routing.bgp: set asn")
		}
		return
	}
	for _, n := range b.Networks {
		if p, err := netip.ParsePrefix(n); err != nil || p != p.Masked() {
			add("routing.bgp.networks %q: not a network prefix (e.g. 203.0.113.0/24)", n)
		}
	}
	seen := map[netip.Addr]bool{}
	for _, n := range b.Neighbors {
		where := "routing.bgp neighbor " + n.Address
		a, err := netip.ParseAddr(n.Address)
		if err != nil {
			add("%s: not an IP address", where)
		} else if seen[a] {
			add("%s: listed twice", where)
		}
		seen[a] = true
		if n.RemoteAS == 0 {
			add("%s: set remote_as", where)
		}
		if !commentRe.MatchString(n.Description) {
			add("%s: description: plain text only", where)
		}
		if n.Multihop < 0 || n.Multihop > 255 {
			add("%s: multihop must be 1..255", where)
		}
		if n.MaxPrefixes < 0 {
			add("%s: max_prefixes must be positive", where)
		}
	}
}

var clockRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func (c *Config) validateApps(add func(string, ...any), zones map[string]bool) {
	ids := map[string]bool{}
	for _, a := range c.Apps.Custom {
		where := "apps.custom " + a.ID
		if !nameRe.MatchString(a.ID) || ids[a.ID] {
			add("%s: id invalid or duplicated", where)
		}
		if _, builtin := apps.Catalog[a.ID]; builtin {
			add("%s: id taken by the built-in catalog", where)
		}
		ids[a.ID] = true
		if !commentRe.MatchString(a.Name) || a.Name == "" {
			add("%s: name required, plain text", where)
		}
		if len(a.Domains) == 0 && len(a.Networks) == 0 {
			add("%s: list domains or networks", where)
		}
		for _, d := range a.Domains {
			if !ValidDomain(d) || !strings.Contains(d, ".") {
				add("%s: %q is not a domain", where, d)
			}
		}
		for _, n := range a.Networks {
			if _, err := ParsePrefix(n); err != nil {
				add("%s: %q: %v", where, n, err)
			}
		}
	}
	names := map[string]bool{}
	for _, r := range c.Apps.Rules {
		where := "apps rule " + r.Name
		if !nameRe.MatchString(r.Name) || names[r.Name] {
			add("%s: name invalid or duplicated", where)
		}
		names[r.Name] = true
		if len(r.Zones) == 0 || len(r.Apps) == 0 {
			add("%s: choose zones and applications", where)
		}
		needDNS, needIPS := false, false
		for _, id := range r.Apps {
			a, ok := c.App(id)
			if !ok {
				add("%s: unknown application %q", where, id)
				continue
			}
			needDNS = needDNS || len(a.Domains) > 0
			needIPS = needIPS || len(a.Suricata) > 0
		}
		for _, z := range r.Zones {
			if !zones[z] {
				add("%s: unknown zone %q", where, z)
				continue
			}
			if needDNS && !slices.Contains(c.DNS.Zones, z) {
				add("%s: zone %q must use the firewall's DNS (dns.zones) so application domains can be recognised", where, z)
			}
			if needIPS && !r.Disabled && (!c.IDS.Enabled || c.IDS.Mode != "ips" || !slices.Contains(c.IDS.Zones, z)) {
				add("%s: protocol detection (BitTorrent) needs IDS in ips mode on zone %q", where, z)
			}
		}
		for _, d := range r.Days {
			if !slices.Contains(Weekdays, d) {
				add("%s: day %q (mon..sun)", where, d)
			}
		}
		if (r.From == "") != (r.To == "") || (r.From != "" && (!clockRe.MatchString(r.From) || !clockRe.MatchString(r.To) || r.From == r.To)) {
			add("%s: from/to must both be HH:MM and differ", where)
		}
	}
}

// GeoIPSources are known country lists (IPv4, IPv6 URL patterns). ipverse
// is on GitHub, which the firewall reaches anyway for its updates.
var GeoIPSources = map[string][2]string{
	"ipverse": {"https://raw.githubusercontent.com/ipverse/rir-ip/master/country/%s/ipv4-aggregated.txt",
		"https://raw.githubusercontent.com/ipverse/rir-ip/master/country/%s/ipv6-aggregated.txt"},
	"ipdeny": {"https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone",
		"https://www.ipdeny.com/ipv6/ipaddresses/aggregated/%s-aggregated.zone"},
}

// SourceName is the GeoIPSources key of the configured URLs, or "custom".
func (g GeoIP) SourceName() string {
	for name, s := range GeoIPSources {
		if s[0] == g.Source && s[1] == g.Source6 {
			return name
		}
	}
	return "custom"
}

// validateLinks checks bonds and bridges: unique names, members that are
// not used anywhere else, and no interface on a member.
func (c *Config) validateLinks(add func(string, ...any)) {
	names, member := map[string]bool{}, map[string]string{}
	bonds := map[string]bool{}
	check := func(kind, name string, members []string) {
		if !devRe.MatchString(name) || strings.Contains(name, ".") {
			add("%s name %q is invalid", kind, name)
		}
		if names[name] {
			add("%s %s: name already used by another bond or bridge", kind, name)
		}
		names[name] = true
		if len(members) == 0 {
			add("%s %s has no members", kind, name)
		}
		for _, m := range members {
			switch {
			case !devRe.MatchString(m) || strings.Contains(m, "."):
				add("%s %s: member %q is invalid", kind, name, m)
			case m == name:
				add("%s %s cannot be its own member", kind, name)
			case member[m] != "":
				add("%s %s: %s is already a member of %s", kind, name, m, member[m])
			}
			member[m] = name
		}
	}
	for _, b := range c.Bonds {
		check("bond", b.Name, b.Members)
		bonds[b.Name] = true
		if b.Mode != "" && !slices.Contains(BondModes, b.Mode) {
			add("bond %s: mode %q is not one of %s", b.Name, b.Mode, strings.Join(BondModes, ", "))
		}
	}
	for _, b := range c.Bridges {
		check("bridge", b.Name, b.Members)
		for _, m := range b.Members {
			if names[m] && !bonds[m] {
				add("bridge %s: member %s is a bridge", b.Name, m)
			}
		}
	}
	for _, b := range c.Bonds {
		for _, m := range b.Members {
			if names[m] {
				add("bond %s: member %s must be a NIC", b.Name, m)
			}
		}
	}
	for _, i := range c.Interfaces {
		if m := member[i.Dev]; m != "" {
			add("interface %s: %s is a member of %s; use %s as the device", i.Name, i.Dev, m, m)
		}
	}
}
