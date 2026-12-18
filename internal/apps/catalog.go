// Package apps is the catalog of applications Bentara OS can block: the
// domains they use (learned through the firewall's DNS) and fixed address
// ranges; some are recognised by protocol through Suricata (IPS).
package apps

import "sort"

type App struct {
	ID       string
	Name     string
	Category string
	Domains  []string
	Networks []string // CIDRs the app connects to without DNS
	// Suricata rules (IPS) for apps recognised by protocol; %d is the sid.
	Suricata []string
}

// Catalog of built-in applications by ID.
var Catalog = map[string]App{}

func add(a App) { Catalog[a.ID] = a }

func init() {
	add(App{ID: "facebook", Name: "Facebook & Messenger", Category: "Media sosial",
		Domains: []string{"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "facebook.net", "messenger.com", "fb.me", "m.me"}})
	add(App{ID: "instagram", Name: "Instagram", Category: "Media sosial",
		Domains: []string{"instagram.com", "cdninstagram.com", "ig.me", "instagr.am"}})
	add(App{ID: "tiktok", Name: "TikTok", Category: "Media sosial",
		Domains: []string{"tiktok.com", "tiktokv.com", "tiktokv.us", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "ttwstatic.com",
			"byteoversea.com", "ibytedtos.com", "ibyteimg.com", "muscdn.com", "musical.ly", "tiktokw.us", "ttdns2.com"}})
	add(App{ID: "twitter", Name: "X (Twitter)", Category: "Media sosial",
		Domains: []string{"twitter.com", "x.com", "twimg.com", "t.co", "twttr.com"}})
	add(App{ID: "snapchat", Name: "Snapchat", Category: "Media sosial",
		Domains: []string{"snapchat.com", "snap.com", "sc-cdn.net", "snapkit.com", "feelinsonice-hrd.appspot.com"}})
	add(App{ID: "whatsapp", Name: "WhatsApp", Category: "Pesan",
		Domains: []string{"whatsapp.com", "whatsapp.net", "wa.me"}})
	add(App{ID: "telegram", Name: "Telegram", Category: "Pesan",
		Domains: []string{"telegram.org", "t.me", "telegram.me", "telesco.pe", "tdesktop.com", "telegra.ph"},
		// Telegram's apps connect to these ranges directly.
		Networks: []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
			"95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24",
			"2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2a0a:f280::/32"}})
	add(App{ID: "discord", Name: "Discord", Category: "Pesan",
		Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"}})
	add(App{ID: "youtube", Name: "YouTube", Category: "Video & musik",
		Domains: []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "ggpht.com", "youtubekids.com"}})
	add(App{ID: "netflix", Name: "Netflix", Category: "Video & musik",
		Domains: []string{"netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net"}})
	add(App{ID: "vidio", Name: "Vidio", Category: "Video & musik",
		Domains: []string{"vidio.com", "vidio.static6.com"}})
	add(App{ID: "twitch", Name: "Twitch", Category: "Video & musik",
		Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"}})
	add(App{ID: "spotify", Name: "Spotify", Category: "Video & musik",
		Domains: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "spoti.fi", "pscdn.co"}})
	add(App{ID: "mobilelegends", Name: "Mobile Legends", Category: "Game",
		Domains: []string{"mobilelegends.com", "moonton.com", "mlbb.com", "youngjoygame.com"}})
	add(App{ID: "freefire", Name: "Free Fire", Category: "Game",
		Domains: []string{"freefiremobile.com", "garena.com", "garenanow.com", "ff.garena.com"}})
	add(App{ID: "pubg", Name: "PUBG Mobile", Category: "Game",
		Domains: []string{"pubgmobile.com", "igamecj.com", "proximabeta.com", "gcloudsdk.com", "tencentgames.com"}})
	add(App{ID: "roblox", Name: "Roblox", Category: "Game",
		Domains: []string{"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"}})
	add(App{ID: "steam", Name: "Steam", Category: "Game",
		Domains: []string{"steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net", "steamgames.com", "steamusercontent.com"}})
	add(App{ID: "epicgames", Name: "Epic Games / Fortnite", Category: "Game",
		Domains: []string{"epicgames.com", "epicgames.dev", "fortnite.com", "unrealengine.com"}})
	add(App{ID: "hoyoverse", Name: "Genshin Impact / HoYoverse", Category: "Game",
		Domains: []string{"hoyoverse.com", "mihoyo.com", "hoyolab.com", "yuanshen.com"}})
	add(App{ID: "doh", Name: "DNS terenkripsi (DoH/DoT ke resolver publik)", Category: "Penghindar filter",
		Domains: []string{"dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com", "dns.adguard-dns.com",
			"doh.cleanbrowsing.org", "dns.nextdns.io", "doh.mullvad.net", "dns.controld.com"},
		// Resolvers browsers and phones reach by address; plain DNS to
		// them is redirected to the firewall when dns.force is on.
		Networks: []string{"8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32", "1.0.0.1/32", "9.9.9.9/32", "149.112.112.112/32",
			"208.67.222.222/32", "208.67.220.220/32", "94.140.14.14/32", "94.140.15.15/32",
			"2001:4860:4860::8888/128", "2001:4860:4860::8844/128", "2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2620:fe::fe/128"}})
	add(App{ID: "bittorrent", Name: "BitTorrent", Category: "Berbagi file",
		Domains: []string{"thepiratebay.org", "1337x.to", "rarbg.to"},
		Suricata: []string{
			`drop tcp any any -> any any (msg:"fwos app bittorrent handshake"; flow:established; content:"|13|BitTorrent protocol"; depth:20; sid:%d; rev:1;)`,
			`drop bittorrent-dht any any -> any any (msg:"fwos app bittorrent DHT"; sid:%d; rev:1;)`,
			`drop udp any any -> any any (msg:"fwos app bittorrent uTP"; content:"|13|BitTorrent protocol"; offset:20; depth:40; sid:%d; rev:1;)`}})
}

// IDs returns the catalog IDs sorted by category, then name.
func IDs() []string {
	var ids []string
	for id := range Catalog {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := Catalog[ids[i]], Catalog[ids[j]]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Name < b.Name
	})
	return ids
}
