// Package model holds the settings of the backend as its UCI file of the format 2 states them
// (podkop-exp 0.8.8; podkop migrate converts the older ones): one "settings" section, the
// sources of servers ("source": a subscription, links, an outbound JSON or a network
// interface), the rules ("section": lists and where their traffic goes) and the rows of the
// rules ("member": a source with a filter of server names and protocols, as a server or a
// fallback). Values are kept the way the shell backend read the options it had, defaults included.
package model

import (
	"slices"
	"strings"
	"unicode"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"

	"github.com/podkop-net/podkop-experimental/src/backend/migrate"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// Config is the whole file.
type Config struct {
	Settings Settings
	// Sections are the rules in the order of the file: the order decides the order of the
	// route rules, so the first rule a connection matches takes it.
	Sections []Section
	// Sources in the order of the file.
	Sources []Source
	// Cures are the per-server treatments ("cure" sections), keyed by the stable server
	// identity and the source it connects through.
	Cures []Cure
	// UnreadCures counts the "cure" sections left out: half-written, or of a kind this build
	// does not know (oob of the hand-over builds)
	UnreadCures int
}

// Source is a "config source" block: where servers come from.
type Source struct {
	Name string
	// Type is subscription, links, json or interface; "" is a source not filled yet.
	Type string
	// Label is what the page shows; "" lets it name the source itself.
	Label string

	// URL is the address a provider lists its servers at; a secret: the token in it is the
	// account.
	URL string
	// UpdateInterval is how often the list is downloaded again: auto (as the provider
	// says, otherwise a day) or a duration (20m, 1h, …).
	UpdateInterval string
	// UserAgentPreset is the app a subscription is asked as (podkop, happ, incy, sing-box,
	// custom; "" is podkop, or custom with a UserAgent), UserAgent the User-Agent of custom,
	// Headers its extra headers as the settings write them (Name: value), checked when they are
	// sent (subscription.ParseRequest). A value of a header may be a secret.
	UserAgentPreset string
	UserAgent       string
	Headers         []string

	Links      []string
	UDPOverTCP bool

	OutboundJSON string

	// Interface is the network interface the traffic leaves through; "" is the main route.
	Interface               string
	RoutingMark             string
	DomainResolverEnabled   bool
	DomainResolverDNSType   string
	DomainResolverDNSServer string

	// SkipDownloads keeps the lists and the subscriptions off the servers of the source (a
	// subscription of little traffic, a test one kept as the last reserve of a rule, a tunnel to
	// a closed network, a local helper): plan.NoDownloads.
	SkipDownloads bool
	// HelloCut puts the hello cut (CureHelloCut, HelloCutMask) on every server of the source with
	// TLS over TCP that has no treatment and no finalmask of its own: for a subscription whose
	// links cannot be edited, behind an ISP that drops their ClientHello whole.
	HelloCut bool
}

// Filled tells whether the source names servers: a source the page added and the user has
// not filled yet names none.
// SourceTypes are the types of a source; a source without one is not filled yet.
var SourceTypes = []string{"subscription", "links", "json", "interface"}

func (s *Source) Filled() bool {
	switch s.Type {
	case "subscription":
		return s.URL != ""
	case "links":
		return len(s.Links) > 0
	case "json":
		return strings.TrimSpace(s.OutboundJSON) != ""
	case "interface":
		return true
	}
	return false
}

// The sources a member may name besides the "config source" blocks.
const (
	SourceDirect = "direct"
	SourceBlock  = "block"
)

// Member is a "config member" block: a row of the servers or of the fallbacks of a rule.
type Member struct {
	// Source is the name of a source, SourceDirect or SourceBlock.
	Source string
	// Include are words one of which a name of a server has to start a word of (none: every
	// server), Exclude words none of which it may; letters of any case.
	Include []string
	Exclude []string
	// Protocols are the protocols of the servers the row takes (ProtocolName; none: of every
	// protocol). A name that is no protocol stays: no server is of it, and the plan warns.
	Protocols []string
	// Via is the source the connections to the servers of the row go through ("": none).
	Via string
}

// Takes tells whether the row takes a server of the name, whatever its protocol (TakesProtocol).
func (m *Member) Takes(name string) bool {
	for _, word := range m.Exclude {
		if NameHas(name, word) {
			return false
		}
	}
	if len(m.Include) == 0 {
		return true
	}
	for _, word := range m.Include {
		if NameHas(name, word) {
			return true
		}
	}
	return false
}

// NameHas tells whether a word of the name starts with the word: "AI" finds "USA AI-1" and
// not "Spain". A word with other characters than letters and digits (a flag, a dash, a
// space) is looked for in the name as it is.
func NameHas(name string, word string) bool {
	name, word = strings.ToLower(name), strings.ToLower(strings.TrimSpace(word))
	if word == "" {
		return false
	}
	if strings.IndexFunc(word, notWordRune) >= 0 {
		return strings.Contains(name, word)
	}
	for _, part := range strings.FieldsFunc(name, notWordRune) {
		if strings.HasPrefix(part, word) {
			return true
		}
	}
	return false
}

func notWordRune(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// Check is how the servers are tested: one check for every rule.
type Check struct {
	Interval  string
	Tolerance string
	// TestingURLs are tested with one a round in turn; the delay of a server is the median of
	// a cycle (podkop-engine, urltest.urls)
	TestingURLs   []string
	DownloadCheck string // default, off, custom
	DownloadURL   string
	// LossURL is what the loss probes of the rules that choose by loss or balance download
	// (podkop-engine urltest loss_url): a megabyte, of which a probe reads 256 KB or all.
	LossURL string
}

// DefaultLossURL is the loss URL without the option urltest_loss_url.
const DefaultLossURL = "https://speed.cloudflare.com/__down?bytes=1048576"

// MinLossInterval is the least loss check interval of a rule, in minutes: four servers probed
// with 256 KB every 5 minutes are some 300 MB a day.
const MinLossInterval = 5

// The server choices of a rule (podkop-engine urltest mode).
const (
	ChoiceFastest = "fastest"
	ChoiceLoss    = "loss"
	ChoiceBalance = "balance"
	// ChoiceOrder is of the fallbacks only (Section.FallbackChoice): each row in its turn
	ChoiceOrder = "order"
)

// DefaultTestingURLs are the URLs of the server check of a new installation, and of an
// upgrade from a release whose single URL was the default: one of each operator (Google,
// Cloudflare, the network of Apple, Fastly, Akamai). A server's way to one operator may be
// hundreds of milliseconds longer than to another; the median over them is the delay to all
// of them (research_notes/urltest/02).
var DefaultTestingURLs = []string{
	"https://www.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
	"https://captive.apple.com/hotspot-detect.html",
	"https://detectportal.firefox.com/success.txt",
	"https://www.apple.com/library/test/success.html",
}

// DefaultCheckInterval is the interval of the server check: with five URLs, a cycle of them
// takes five minutes.
const DefaultCheckInterval = "1m"

// DNS modes: the servers of the list asked in their order, or the fastest of them first
const (
	DNSModeOrder   = "order"
	DNSModeFastest = "fastest"
	// DefaultDNSServer is the server of the old options (dns_type, dns_server) of settings without
	// them, over HTTPS
	DefaultDNSServer = "1.1.1.1"
	// DefaultBootstrapDNSServer is the last server asked for the name of a DNS server when the
	// settings name none (bootstrap_dns_server), or name what is no address
	DefaultBootstrapDNSServer = "77.88.8.8"
	// DNSTypeProvider is a row of the list that takes the DNS servers of the internet provider
	DNSTypeProvider = "provider"
)

// DNSUpstream is a "config dns_server" block: a DNS server of the list, in the order of the
// file.
type DNSUpstream struct {
	Type   string // udp, dot, doh, provider
	Server string // host[:port][/path]; "" for provider
}

// Settings is the section "settings".
type Settings struct {
	// DNSType and DNSServer are the options of the one server before the list; a file without
	// "dns_server" blocks has its list made of them
	DNSType   string // udp, dot, doh
	DNSServer string // host[:port][/path]
	// DNSUpstreams are the DNS servers in their order, DNSMode how they are asked
	DNSUpstreams []DNSUpstream
	// EmptyDNSRows counts the rows of the list with neither a type nor an address, left out of
	// DNSUpstreams: the Add of LuCI stages a new row before its fields are filled, and pending
	// changes applied later (from another page) write it as it is
	EmptyDNSRows       int
	DNSMode            string
	BootstrapDNSServer string
	DNSRewriteTTL      string // a number is expected; kept as written
	// DNSAddresses is which addresses the DNS gives the LAN and the router's own lookups
	// ("dns_addresses"): DNSAddressesPreferIPv4 (IPv4, and the IPv6 addresses of a name only
	// when it has no IPv4 one: the way of 0.8.4 on), DNSAddressesIPv4Only, DNSAddressesBoth
	// (both, the client chooses). The names of the lists get a FakeIP IPv4 address in every
	// mode, and never an IPv6 one.
	DNSAddresses string
	// DNSOtherTypes is what a question of another type than an address (MX, TXT, SRV, NS,
	// CNAME, ...) for a name of the lists is answered with ("dns_other_types"):
	// DNSOtherTypesEmpty (an answer with no record), DNSOtherTypesServers (what the DNS
	// servers of the settings answer, as for a name of no list: the question leaves the
	// router the way theirs do), DNSOtherTypesRule (what the DNS server RuleDNSServer
	// answers, asked through the servers of the rule the name belongs to: the way its
	// traffic goes). HTTPS and SVCB are refused for every name in all of them.
	DNSOtherTypes string
	// RuleDNSType and RuleDNSServer are the one DNS server of DNSOtherTypesRule
	// ("rule_dns_type": udp, dot, doh; "rule_dns_server": host[:port][/path]). It is reached
	// through the servers of a rule, so it is a server of the internet, not the provider's
	// or one of the LAN; a name of it is resolved at the far end.
	RuleDNSType   string
	RuleDNSServer string
	// IPv6Routing is what becomes of the IPv6 traffic of the LAN and of the router
	// ("ipv6_routing"): IPv6Bypass leaves it all alone (past podkop, as before 0.8.20);
	// IPv6Podkop sends what goes to the IPv6 subnets of the lists to their rules as IPv4 is.
	IPv6Routing string

	SourceNetworkInterfaces []string
	OutputNetworkInterface  string
	ExcludeNTP              bool
	RoutingExcludedIPs      []string

	EnableYACD bool
	// YACDInterfaces are the devices YACD is opened from; none: those of
	// SourceNetworkInterfaces
	YACDInterfaces []string
	YACDSecretKey  string
	// UTLSFallbackDisabled is what is left of the setting "utls_fallback": the settings of an
	// earlier version turned the search of the engine for a hello the server answers off. The
	// search is always on since 0.8.29, the value stays in the file and is said once in the log
	// (plan, builder.buildExperimental)
	UTLSFallbackDisabled bool
	// TLSCipherOrder is what the connections to the servers are encrypted with on a router whose
	// CPU has no AES instructions: TLSCipherOrderAuto, the default, is ChaCha20 (the engine puts
	// it first there for the uTLS fingerprints of the browsers that have an order for such a CPU,
	// and for SSH), TLSCipherOrderAES the order of a desktop. TLSCipherOrderChaCha is the third
	// value of 0.8.25 to 0.8.28; it means the default ("tls_cipher_order"; the page writes
	// nothing for the default)
	TLSCipherOrder string
	// TorUnrestricted permits the Tor outbound of an outbound JSON to start other programs than tor
	// and to give tor arguments, as the user podkop runs as, root ("tor_unrestricted" '1'); off by
	// default, and then such a source has no server (podkop-engine r35, experimental.
	// tor_unrestricted). It does nothing for a subscription: a list brings no Tor server.
	TorUnrestricted bool
	// Hysteria2OldMode has sing-box move the data of the Hysteria2 servers as before 0.8.30, each step
	// in a goroutine of its own ("hysteria2_old_mode" '1'); off by default, and then one goroutine does
	// it (podkop-engine r36, io_mode; plan, builder.hysteria2ByOne). It is there for a line or a server
	// the new way does not work with. 0.8.29 and earlier do not know the option and leave it in the file.
	Hysteria2OldMode bool
	DisableQUIC      bool
	// BitTorrent is what becomes of the traffic of BitTorrent clients that the backend takes
	// (devices routed whole, the addresses of the lists), told by the firewall: BitTorrentOff,
	// BitTorrentBypass (past podkop: forwarded, and the router may offload it),
	// BitTorrentBlock, or BitTorrentSection (to the servers of the rule BitTorrentSection).
	// BitTorrentBlockLAN blocks it for every device of the LAN ("bittorrent_block_scope" 'lan'),
	// BitTorrentSectionLAN sends that of every device of the LAN to the rule
	// ("bittorrent_section_scope" 'lan').
	BitTorrent           string
	BitTorrentBlockLAN   bool
	BitTorrentSection    string
	BitTorrentSectionLAN bool
	// BitTorrentConfirmed is what the module does with a connection it confirms outside block
	// ("bittorrent_confirmed", not on the page, for the measurements of the tentative route):
	// "" or "learn_reset" learns its far end and closes it (the owner's choice of 2026-11-17),
	// "learn" only learns it (the owner's choice (ii) of 2026-11-16 alone).
	BitTorrentConfirmed string
	// BitTorrentSuspect ("bittorrent_lan_suspect", for the block and the section of the whole LAN):
	// a device with no sign of a client that opens connections to many far addresses on uncommon
	// ports at once is a suspect, and its connections are checked for BitTorrent's encrypted
	// handshake (dataplane.Fan): the way to a client set to hide. BitTorrentAllowance
	// ("bittorrent_lan_allowance", not on the page, for measurements) is another allowance than
	// dataplane.DefaultFan, as dataplane.ParseFan reads it.
	BitTorrentSuspect   bool
	BitTorrentAllowance string
	// BitTorrentRouterUsers ("bittorrent_router_users") are the users the torrent clients of the
	// router itself run as (OpenWrt's packages: "transmission", "aria2"): all the traffic of such
	// a user is taken as BitTorrent's by the mode. The detector does not see what the router's own
	// programs send.
	BitTorrentRouterUsers []string
	// MaskLists are the public lists of names "Find a mask" tries beside the built-in ones
	// (maskLists); none when the settings turn them off
	MaskLists []string

	UpdateInterval string
	DontTouchDHCP  bool

	CachePath            string
	LogLevel             string
	ServiceListenAddress string

	Check Check
}

// The values of "dns_addresses" (Settings.DNSAddresses).
const (
	DNSAddressesPreferIPv4 = "prefer_ipv4"
	DNSAddressesIPv4Only   = "ipv4_only"
	DNSAddressesBoth       = "both"
)

// The values of "tls_cipher_order" (Settings.TLSCipherOrder).
const (
	TLSCipherOrderAuto   = "auto"
	TLSCipherOrderAES    = "aes_first"
	TLSCipherOrderChaCha = "chacha20_first"
)

// Hysteria2IOMode is the io_mode of the Hysteria2 servers (podkop-engine r36): one goroutine receives and
// sends the packets of a connection and moves its data to and from the device. Each hand-over between
// goroutines can wake another thread, which costs a router more than the work itself. A server without
// the option has a goroutine for each step (Settings.Hysteria2OldMode).
const Hysteria2IOMode = "one"

// The values of "dns_other_types" (Settings.DNSOtherTypes).
const (
	DNSOtherTypesEmpty   = "empty"
	DNSOtherTypesServers = "servers"
	DNSOtherTypesRule    = "rule"
)

// The values of "ipv6_routing" (Settings.IPv6Routing).
const (
	IPv6Bypass = "bypass"
	IPv6Podkop = "podkop"
)

// The values of "bittorrent" (Settings.BitTorrent).
const (
	BitTorrentOff     = "off"
	BitTorrentBypass  = "bypass"
	BitTorrentBlock   = "block"
	BitTorrentSection = "section"
)

// Section is one "config section" block: a rule, which lists name a part of the traffic
// and where that part goes.
type Section struct {
	Name string
	// Label is what the page shows; "" is the name.
	Label   string
	Enabled bool
	// Servers are the rows the servers of the rule come from, Fallbacks the rows used in
	// their order while none of the servers answers.
	Servers   []Member
	Fallbacks []Member

	CommunityLists     []string
	UserDomainListType string // disabled, dynamic, text
	UserDomains        string // the items, a line each: a comment in one of them ends with it
	UserDomainsText    string
	UserSubnetListType string
	UserSubnets        string
	UserSubnetsText    string
	LocalDomainLists   []string
	LocalSubnetLists   []string
	RemoteDomainLists  []string
	RemoteSubnetLists  []string

	FullyRoutedIPs []string
	// OnlyDevices ("only_devices") limits the rule to the devices of these addresses and
	// subnets: it takes their traffic to its lists alone, and the others go on to the rules
	// below (Devices). None: every device.
	OnlyDevices       []string
	MixedProxyEnabled bool
	MixedProxyPort    string
	// MixedProxyUsername and MixedProxyPassword are the login of the mixed proxy, as the
	// settings have them (never trimmed: a secret is not changed); both empty for none
	// (MixedProxyLogin).
	MixedProxyUsername      string
	MixedProxyPassword      string
	ResolveRealIPForRouting bool

	// Choice is how the rule chooses among its servers: fastest, loss (the fastest, weighed
	// by the loss probes count) or balance (the devices spread over the best servers);
	// LossInterval is how often, in minutes, the servers it may use are probed, and
	// LossThreshold the loss, in percent, above which balance leaves a server out.
	Choice        string
	LossInterval  string
	LossThreshold string
	// FallbackChoice is how the rule chooses among its fallbacks while none of its servers
	// answers: order (each row in its turn), or fastest, loss or balance, as Choice, over the
	// servers of all the rows; direct and block are then the last. LossInterval and
	// LossThreshold are of both.
	FallbackChoice string
	// CheckURLs are the URLs the servers of the rule are checked with, in place of those of
	// the settings (Check.TestingURLs): for a rule whose sites a server may fail to reach
	// while it answers the common check. The servers of such a rule are outbounds of their
	// own, checked apart from the same servers in other rules ("check_url").
	CheckURLs []string
}

// Load takes the settings out of a parsed file.
func Load(parsed *uci.Package) (*Config, error) {
	// settings of an older format are read as podkop migrate converts them; the file on the
	// disk is converted by the install and by the daemon
	migrate.Convert(parsed)
	settings := parsed.Section("settings")
	if settings == nil || settings.Type != "settings" {
		// the page writes "config settings 'settings'"; a section of another type that
		// takes the name is no settings
		return nil, E.New("the file has no section \"settings\"")
	}
	get := func(section *uci.Section, name string, defaultValue string) string {
		// as the shell's config_get: an option set to nothing takes the default too
		if value := section.Get(name); value != "" {
			return value
		}
		return defaultValue
	}
	config := &Config{Settings: Settings{
		DNSType:                 get(settings, "dns_type", "doh"),
		DNSServer:               get(settings, "dns_server", DefaultDNSServer),
		DNSMode:                 get(settings, "dns_mode", DNSModeOrder),
		BootstrapDNSServer:      get(settings, "bootstrap_dns_server", DefaultBootstrapDNSServer),
		DNSRewriteTTL:           get(settings, "dns_rewrite_ttl", "60"),
		DNSAddresses:            get(settings, "dns_addresses", DNSAddressesPreferIPv4),
		DNSOtherTypes:           get(settings, "dns_other_types", DNSOtherTypesEmpty),
		RuleDNSType:             get(settings, "rule_dns_type", "doh"),
		RuleDNSServer:           strings.TrimSpace(settings.Get("rule_dns_server")),
		IPv6Routing:             get(settings, "ipv6_routing", IPv6Bypass),
		SourceNetworkInterfaces: list(settings, "source_network_interfaces"),
		OutputNetworkInterface:  settings.Get("output_network_interface"),
		ExcludeNTP:              settings.Bool("exclude_ntp", false),
		RoutingExcludedIPs:      list(settings, "routing_excluded_ips"),
		EnableYACD:              settings.Bool("enable_yacd", false),
		YACDInterfaces:          list(settings, "yacd_interfaces"),
		YACDSecretKey:           settings.Get("yacd_secret_key"),
		UTLSFallbackDisabled:    !settings.Bool("utls_fallback", true),
		TLSCipherOrder:          get(settings, "tls_cipher_order", TLSCipherOrderAuto),
		TorUnrestricted:         settings.Bool("tor_unrestricted", false),
		Hysteria2OldMode:        settings.Bool("hysteria2_old_mode", false),
		DisableQUIC:             settings.Bool("disable_quic", false),
		BitTorrent:              get(settings, "bittorrent", BitTorrentOff),
		BitTorrentBlockLAN:      settings.Get("bittorrent_block_scope") == "lan",
		BitTorrentSection:       settings.Get("bittorrent_section"),
		BitTorrentSectionLAN:    settings.Get("bittorrent_section_scope") == "lan",
		BitTorrentConfirmed:     settings.Get("bittorrent_confirmed"),
		BitTorrentSuspect:       settings.Bool("bittorrent_lan_suspect", false),
		BitTorrentAllowance:     strings.TrimSpace(settings.Get("bittorrent_lan_allowance")),
		BitTorrentRouterUsers:   list(settings, "bittorrent_router_users"),
		MaskLists:               maskLists(settings),
		UpdateInterval:          get(settings, "update_interval", "1d"),
		DontTouchDHCP:           settings.Bool("dont_touch_dhcp", false),
		CachePath:               CachePath(get(settings, "cache_path", DefaultCachePath)),
		LogLevel:                get(settings, "log_level", "warn"),
		ServiceListenAddress:    settings.Get("service_listen_address"),
		Check: Check{
			Interval:      get(settings, "urltest_check_interval", DefaultCheckInterval),
			Tolerance:     get(settings, "urltest_tolerance", "50"),
			TestingURLs:   testingURLs(settings),
			DownloadCheck: get(settings, "urltest_download_check", "default"),
			DownloadURL:   settings.Get("urltest_download_url"),
			LossURL:       get(settings, "urltest_loss_url", DefaultLossURL),
		},
	}}

	for _, section := range parsed.SectionsOfType("section") {
		config.Sections = append(config.Sections, Section{
			Name:                    section.Name,
			Label:                   section.Get("label"),
			Enabled:                 section.Bool("enabled", true),
			CommunityLists:          list(section, "community_lists"),
			UserDomainListType:      get(section, "user_domain_list_type", "disabled"),
			UserDomains:             strings.Join(section.List("user_domains"), "\n"),
			UserDomainsText:         section.Get("user_domains_text"),
			UserSubnetListType:      get(section, "user_subnet_list_type", "disabled"),
			UserSubnets:             strings.Join(section.List("user_subnets"), "\n"),
			UserSubnetsText:         section.Get("user_subnets_text"),
			LocalDomainLists:        list(section, "local_domain_lists"),
			LocalSubnetLists:        list(section, "local_subnet_lists"),
			RemoteDomainLists:       list(section, "remote_domain_lists"),
			RemoteSubnetLists:       list(section, "remote_subnet_lists"),
			FullyRoutedIPs:          list(section, "fully_routed_ips"),
			OnlyDevices:             list(section, "only_devices"),
			MixedProxyEnabled:       section.Bool("mixed_proxy_enabled", false),
			MixedProxyPort:          section.Get("mixed_proxy_port"),
			MixedProxyUsername:      section.Get("mixed_proxy_username"),
			MixedProxyPassword:      section.Get("mixed_proxy_password"),
			ResolveRealIPForRouting: section.Bool("resolve_real_ip_for_routing", false),
			Choice:                  get(section, "server_choice", ChoiceFastest),
			FallbackChoice:          get(section, "fallback_choice", ChoiceOrder),
			LossInterval:            section.Get("loss_check_interval"),
			LossThreshold:           section.Get("loss_threshold"),
			CheckURLs:               checkURLs(section),
		})
	}
	for _, section := range parsed.SectionsOfType("source") {
		if section.Name == SourceDirect || section.Name == SourceBlock {
			return nil, E.New("a source cannot be named ", section.Name, ": the word names where a row goes without a server")
		}
		config.Sources = append(config.Sources, Source{
			Name:                    section.Name,
			Type:                    section.Get("type"),
			Label:                   section.Get("label"),
			URL:                     strings.TrimSpace(section.Get("url")),
			UpdateInterval:          get(section, "update_interval", "auto"),
			UserAgentPreset:         strings.TrimSpace(section.Get("user_agent_preset")),
			UserAgent:               strings.TrimSpace(section.Get("user_agent")),
			Headers:                 nonEmpty(list(section, "header")),
			Links:                   nonEmpty(links(section, "link")),
			UDPOverTCP:              section.Get("udp_over_tcp") == "1",
			OutboundJSON:            section.Get("outbound_json"),
			Interface:               section.Get("interface"),
			RoutingMark:             section.Get("routing_mark"),
			DomainResolverEnabled:   uci.IsOne(section.Get("domain_resolver_enabled")),
			DomainResolverDNSType:   get(section, "domain_resolver_dns_type", "udp"),
			DomainResolverDNSServer: section.Get("domain_resolver_dns_server"),
			SkipDownloads:           section.Bool("skip_downloads", false),
			HelloCut:                section.Bool("hello_cut", false),
		})
	}
	for _, row := range parsed.SectionsOfType("dns_server") {
		server := strings.TrimSpace(row.Get("server"))
		if row.Get("type") == "" && server == "" {
			config.Settings.EmptyDNSRows++
			continue
		}
		config.Settings.DNSUpstreams = append(config.Settings.DNSUpstreams, DNSUpstream{
			Type: get(row, "type", "doh"), Server: server,
		})
	}
	if len(config.Settings.DNSUpstreams) == 0 {
		config.Settings.DNSUpstreams = []DNSUpstream{{Type: config.Settings.DNSType, Server: config.Settings.DNSServer}}
	}
	for _, member := range parsed.SectionsOfType("member") {
		rule := config.Section(member.Get("section"))
		if rule == nil {
			// a row of a rule deleted on the page: nothing to go to
			continue
		}
		row := Member{Source: member.Get("source"), Include: words(member, "include"), Exclude: words(member, "exclude"),
			Protocols: ProtocolNames(member.List("protocols")), Via: member.Get("via")}
		if member.Get("role") == "fallback" {
			rule.Fallbacks = append(rule.Fallbacks, row)
		} else {
			rule.Servers = append(rule.Servers, row)
		}
	}
	for _, section := range parsed.SectionsOfType("cure") {
		hash := section.Get("hash")
		kind := section.Get("kind")
		if hash == "" || !ValidCureKind(kind) {
			// a row left half-written, or a kind this build does not know: skip it
			config.UnreadCures++
			continue
		}
		cure := Cure{Hash: hash, Via: section.Get("via"), Kind: kind}
		switch kind {
		case CureSpoof:
			cure.SNI = section.Get("sni")
		case CureDetour:
			cure.Through = section.Get("through")
			cure.Relay = section.Get("relay")
			if cure.Through == "" {
				config.UnreadCures++
				continue
			}
		}
		config.Cures = append(config.Cures, cure)
	}
	return config, nil
}

// words returns the items of a list option without the empty ones and the spaces around
// them; an item may have spaces inside.
func words(section *uci.Section, name string) []string {
	var result []string
	for _, item := range section.List(name) {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

// Source returns the source of the name, or nil.
func (c *Config) Source(name string) *Source {
	for index := range c.Sources {
		if c.Sources[index].Name == name {
			return &c.Sources[index]
		}
	}
	return nil
}

// Section returns the section of the name, or nil.
func (c *Config) Section(name string) *Section {
	for index := range c.Sections {
		if c.Sections[index].Name == name {
			return &c.Sections[index]
		}
	}
	return nil
}

// list returns the items of a list option; none when all there is to it is empty items,
// which the shell backend takes for an option that is not set.
// checkURLs are the check URLs of a rule's own: the list "check_url" without empty and
// repeated items; none when the rule has none.
func checkURLs(section *uci.Section) []string {
	var urls []string
	for _, url := range list(section, "check_url") {
		url = strings.TrimSpace(url)
		if url != "" && !slices.Contains(urls, url) {
			urls = append(urls, url)
		}
	}
	return urls
}

// testingURLs are the URLs of the server check: the list of the settings (an option of one
// URL, as releases before 0.8.10 wrote it, is a list of one), without empty and repeated
// ones; the default when there is none.
func testingURLs(settings *uci.Section) []string {
	var urls []string
	for _, url := range list(settings, "urltest_testing_url") {
		url = strings.TrimSpace(url)
		if url != "" && !slices.Contains(urls, url) {
			urls = append(urls, url)
		}
	}
	if len(urls) == 0 {
		return slices.Clone(DefaultTestingURLs)
	}
	return urls
}

func list(section *uci.Section, name string) []string {
	if section.Get(name) == "" {
		return nil
	}
	return section.List(name)
}

// links splits a list of proxy links the way the shell backend walks it: by white space,
// so a link written with a space in it is two words there as well.
func links(section *uci.Section, name string) []string {
	return strings.Fields(section.Get(name))
}

// nonEmpty is nil for no items, as a list that is not set reads.
func nonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	return items
}

// HasEnabledLists tells whether the section names any traffic: without a list it has no
// route rule of its own.
func (s *Section) HasEnabledLists() bool {
	return len(s.CommunityLists) > 0 ||
		s.UserDomainListType != "disabled" ||
		s.UserSubnetListType != "disabled" ||
		len(s.LocalDomainLists) > 0 ||
		len(s.LocalSubnetLists) > 0 ||
		len(s.RemoteDomainLists) > 0 ||
		len(s.RemoteSubnetLists) > 0
}

// Where the traffic of a rule goes (Config.Exit).
const (
	// ExitNone: no row names a filled source; the rule does nothing yet
	ExitNone = ""
	// ExitDirect and ExitBlock: the one row of the servers is direct or block, a route
	// rule as a section of the type exclusion or block was
	ExitDirect = "direct"
	ExitBlock  = "block"
	// ExitServers: through the outbound of the rule, a selector over its servers
	ExitServers = "servers"
)

// Exit tells where the traffic of the rule goes.
func (c *Config) Exit(s *Section) string {
	// rows of the servers that are all direct, or all block, are one row of it
	if len(s.Servers) > 0 && len(s.Fallbacks) == 0 {
		first := s.Servers[0].Source
		same := first == SourceDirect || first == SourceBlock
		for _, row := range s.Servers[1:] {
			same = same && row.Source == first
		}
		switch {
		case same && first == SourceDirect:
			return ExitDirect
		case same && first == SourceBlock:
			return ExitBlock
		}
	}
	for _, row := range append(append([]Member{}, s.Servers...), s.Fallbacks...) {
		if row.Source == SourceDirect || row.Source == SourceBlock {
			return ExitServers
		}
		if source := c.Source(row.Source); source != nil && source.Filled() {
			return ExitServers
		}
	}
	return ExitNone
}

// Routes tells whether a rule that is on goes somewhere. Without one sing-box has nothing to
// do (a fresh install, every source emptied) and the router is left alone.
func (c *Config) Routes() bool {
	for index := range c.Sections {
		if c.Sections[index].Enabled && c.Exit(&c.Sections[index]) != ExitNone {
			return true
		}
	}
	return false
}

// HasOutbound tells whether traffic of the rule leaves through an outbound of its own.
func (c *Config) HasOutbound(s *Section) bool {
	return s.Enabled && c.Exit(s) == ExitServers
}

// FormatVersion is the format of the settings this backend reads (settings.config_version).
const FormatVersion = migrate.Version

// DefaultCachePath is the cache file of sing-box (FakeIP, rule sets) when the settings name
// none: on flash, as in the package's settings, so that a reboot leaves the lists in place.
const DefaultCachePath = dataplane.DataDir + "/cache.db"

// CachePath is the cache file the settings name, a path in a directory of the sing-box
// package taken to the same name in the backend's own: settings kept from podkop 0.7 name
// those. The package moves the file there once (podkop migrate), so the FakeIP addresses
// handed out before stay.
func CachePath(path string) string {
	return migrate.CachePath(path)
}
