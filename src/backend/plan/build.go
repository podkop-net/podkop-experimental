// Package plan turns the settings of the backend into a sing-box configuration and the
// rule-set files it names. It is a function of its input: nothing is read but the local
// list files the settings name, and nothing is written; the caller stores the result.
//
// The configuration is the one the shell backend of podkop 0.7 writes for the same
// settings, rule by rule and in the same order: route rules are matched in order, and
// the dashboard finds outbounds by their tags.
package plan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	tagDirectOutbound     = "direct-out"
	tagBlockOutbound      = "block" // no "-out": the outbound of a section is "<name>-out", and a section may be named block
	tagListsHTTPClient    = "lists"
	tagTProxyInbound      = "tproxy-in"
	tagOthersInbound      = "tproxy-others"
	tagTProxyInbound6     = "tproxy-in6"
	tagDNSInbound         = "dns-in"
	tagDNSServer          = "dns-server"
	tagBootstrapDNSServer = "bootstrap-dns-server"
	tagBootstrapProvider  = "bootstrap-provider"
	tagBootstrapLast      = "bootstrap-last"
	tagFakeIPServer       = "fakeip-server"

	urlCommunityLists = "https://github.com/itdoginfo/allow-domains/releases/latest/download"
	// urlCommunityRelease/<tag>/<name>.srs is the file of a list in the release of the tag
	urlCommunityRelease = "https://github.com/itdoginfo/allow-domains/releases/download"
	// DefaultRuleSetDir is where the backend keeps the rule-set files it makes (the
	// shell backend: /tmp/sing-box/rulesets).
	DefaultRuleSetDir    = dataplane.RunDir + "/rulesets"
	versionSourceRuleSet = 3
	versionUDPOverTCP    = 2
)

// ListsHTTPClient is the tag of the HTTP client the lists download with, whose downloader the
// backend downloads the subscriptions and the mask lists through too; DirectOutbound the tag of
// the outbound that goes directly.
const (
	ListsHTTPClient = tagListsHTTPClient
	DirectOutbound  = tagDirectOutbound
)

// communityLists are the names of the community lists built into the backend: those the shell
// backend of podkop 0.7.24 knows (COMMUNITY_SERVICES of its constants.sh), and google_meet of
// the release of 2026-11-23. A rule takes these until the backend has asked for the latest release
// of allow-domains, then the names of that release (Options.CommunityLists) and the lists gone
// from it (Options.GoneCommunityLists); it leaves any other name out (communityListURLs).
var communityLists = []string{
	"russia_inside", "russia_outside", "ukraine_inside", "geoblock", "block", "porn", "news", "anime", "youtube",
	"hdrezka", "tiktok", "google_ai", "google_play", "hodca", "discord", "meta", "twitter", "cloudflare",
	"cloudfront", "digitalocean", "hetzner", "ovh", "telegram", "roblox", "google_meet",
}

// CommunityLists are the names of the community lists built into the backend, in their order.
func CommunityLists() []string {
	return slices.Clone(communityLists)
}

// GoneCommunityList is a community list the latest release of allow-domains lacks and an earlier
// one had (lists.Gone): a rule takes the file of Release, the last release the backend saw with
// it; Dropped is the first it saw without it.
type GoneCommunityList struct {
	Name    string
	Release string
	Dropped string
}

// What a caller that runs the configuration has to know of it besides the values of
// dataplane.
const (
	// TProxyInboundTag is the inbound the traffic the firewall marks comes in through.
	TProxyInboundTag = tagTProxyInbound
	// DirectOutboundTag is the outbound of what goes without a proxy.
	DirectOutboundTag = tagDirectOutbound
	// BlockOutboundTag is the outbound a section of the type group whose group has no server
	// refuses its connections with.
	BlockOutboundTag = tagBlockOutbound
)

// Facts is what the builder needs to know of the router besides the settings.
type Facts struct {
	// LANAddress is the IPv4 address of the interface "lan" as netifd reports it, or
	// empty when there is none: the address the Clash API and the mixed proxies listen on.
	LANAddress string
	// Devices are the devices the interface names of the settings stand for now
	// (netcfg.Devices): the device of layer 3 of a logical interface of netifd for its
	// name ("wan": "pppoe-wan"), the same for a device of layer 2 under it. A name that is
	// not in it is used as it is.
	Devices map[string]string
	// NTPServerNames are the names of the NTP servers of the router's NTP service
	// (clock.ServerNames): sing-box answers them with their own addresses, never from FakeIP
	// (ledger item 16).
	NTPServerNames []string
	// UserIDs are the numbers of the users of the router the settings name
	// ("bittorrent_router_users": the supervisor reads the router's user database); a name that
	// is not in it is no user there.
	UserIDs map[string]uint32
	// IPv6 tells that the router has IPv6: the address ::1 on its loopback, where the
	// transparent proxy inbound of IPv6 listens (netcfg.IPv6Loopback).
	IPv6 bool
	// Forwarding are the devices of the networks whose zone of fw4 forwards to the zone of an
	// uplink (netcfg.ForwardingDevices): the FakeIP traffic of those that are no source goes
	// out directly (dataplane.Intent.Others, F26).
	Forwarding []string
	// DNSAtRouter are the addresses the dnsmasq of the router answers at, port 53: a DNS server of
	// the list that is one of them asks podkop again (OwnDNSRows). None when that port is not
	// dnsmasq's.
	DNSAtRouter []netip.Prefix
	// NoAES tells that the CPU has no AES instructions (engine.AESHardware): the servers whose
	// fingerprint asks for AES first there too connect with that of Chrome (builder.standIn).
	NoAES bool
}

// Options are the builder's ways to the outside.
type Options struct {
	// RuleSetDir is where the rule-set files the builder makes will be stored.
	RuleSetDir string
	// ReadFile reads a local list. os.ReadFile when nil.
	ReadFile func(path string) ([]byte, error)
	// CheckList tells whether sing-box takes the content of a local list in a format
	// (engine.CheckRuleSet), and how many lines of a list written as text it leaves out; when
	// nil, a local list that can be read is taken.
	CheckList func(format string, content []byte) (skipped int, first string, err error)
	// LocalPath is the path a local list has in the configuration; the path the settings
	// give when nil. A check of the configuration under a root of a test sets it.
	LocalPath func(path string) string
	// DecodeLink turns a proxy link into an outbound (a JSON object) and the warnings
	// about what the link asks for and the outbound cannot do. Whether sing-box builds the
	// outbound is for the check of the whole configuration (Result.Links).
	DecodeLink func(link string) (outbound []byte, warnings []string, err error)
	// CheckNames, with a suffix, adds what checks with made-up names need. The shell
	// backend has nothing of the kind: without a suffix the configuration is the one it
	// makes.
	CheckNames CheckNames
	// DownloadURL, when set, is the download test URL of the urltest groups whose section
	// leaves the test at its default. The shell backend leaves that to an environment
	// variable of the sing-box service: without it the configuration is the one it makes.
	DownloadURL string
	// ExternalUI is the directory the Clash API serves the dashboard YACD from (yacd.
	// ServedDir); none: "ui" of the working directory, as the shell backend has it.
	// NoExternalUI leaves the dashboard out: there is none to serve, and sing-box would
	// download one within its start (supervisor, yacd).
	ExternalUI   string
	NoExternalUI bool
	// Servers are the servers of the subscriptions by the name of the subscription, those
	// sing-box can use, in the order of the list of the provider; a subscription whose list
	// was never taken has none.
	Servers map[string][]SubscriptionServer
	// CommunityLists are the names of the community lists of the latest release of
	// allow-domains the backend keeps (lists.Community): a rule takes them. None: the built-in
	// names (CommunityLists()), as before the release is asked.
	CommunityLists []string
	// GoneCommunityLists are the lists earlier releases had that the latest lacks (lists.Gone)
	GoneCommunityLists []GoneCommunityList
	// CheckOutbound builds an outbound alone, as sing-box would (engine.CheckOutbound): a server
	// whose treatment sing-box refuses goes without it, with a warning, instead of the whole
	// configuration being refused (treatmentRefused). None: a treatment is not checked.
	CheckOutbound func(outbound []byte) error
	// LookPath finds a program as sing-box starts it (exec.LookPath): the server of an outbound
	// JSON of Tor whose program the router does not have is left out (torMissing). None: no
	// program is looked for.
	LookPath func(file string) (string, error)
	// TorRestricted tells what of a Tor outbound sing-box does not permit while the settings do not
	// (tor_unrestricted), "" when it takes it (engine.TorRestricted): the server of an outbound JSON
	// refused for that is left out, and the user is told. None: it is not asked, and sing-box keeps
	// such an outbound closed.
	TorRestricted func(outbound []byte) string
	// PortTaken tells whether another program of the router has a TCP address a mixed proxy is to
	// listen on, and names it ("" when it is not known): that proxy is left out, with which sing-box
	// would not start at all. None: it is not looked at.
	PortTaken func(at netip.AddrPort) (program string, taken bool)
	// Refused tells why sing-box is known to refuse the server of a proxy link or of an outbound
	// JSON, by its text in the settings; nil for one it takes, or that was not asked about. Such a
	// server is left out (leftout.go) in place of the whole configuration being refused. The
	// caller asks sing-box: it checks the configuration, and has it built again without what was
	// refused (render.Refused). None: every server goes into the configuration.
	Refused func(text string) *Refusal
	// lostWays are the outbound JSONs of the sources that name an outbound the build before this
	// one did not have (builder.lostWays)
	lostWays map[string]lostWay
}

// CheckNames is a domain of names made up for checks: none of them exists, every one is
// answered from FakeIP, and a connection to one ends at a port of this host.
type CheckNames struct {
	// Suffix is the domain the names are under.
	Suffix string
	// DeadEndAddress and DeadEndPort are where the connections to the names are sent.
	DeadEndAddress string
	DeadEndPort    int
}

// Result is what a start of the backend writes.
type Result struct {
	// Config is the sing-box configuration.
	Config []byte
	// Files are the rule-set files the configuration names, by path.
	Files map[string][]byte
	// FileOrder is the paths of Files in the order they were made.
	FileOrder []string
	// Warnings are for the log: what was skipped or could not be honoured.
	Warnings []string
	// Notices are what of it a user can do something about, for the page.
	Notices []notice.Notice
	// MissingCommunityLists are the community lists rules name that no release the backend
	// knows has, left out of their rules: a release asked for later may bring them (the
	// supervisor applies the settings again then).
	MissingCommunityLists []string
	// TakenPorts are the addresses of the mixed proxies left out for a port another program has
	// (Options.PortTaken): once one is free, the settings applied again make its proxy.
	TakenPorts []netip.AddrPort
	// RuleSets are the rule sets of the configuration, in its order.
	RuleSets []RuleSet
	// Links are the proxy links the outbounds were decoded from, and the servers of the outbound
	// JSONs (Link.Text empty), in the order of the outbounds: a check of the configuration that
	// sing-box refused builds them one by one to name the one it cannot use.
	Links []Link
	// Dataplane is what the router needs around the configuration.
	Dataplane dataplane.Intent
	// Facts are those the configuration was built of: a later look tells by them whether
	// the router has changed under it (the address of the LAN, the device a name stands for).
	Facts Facts
	// Swappable are the tags of the outbounds sing-box may replace while it runs: the servers
	// of the subscriptions, the URL tests of the groups and the selectors of the sections of
	// the type group. A configuration that differs from another only by these is applied
	// without a new sing-box.
	Swappable map[string]bool
	// Tags tell what the outbounds are, by the sections of the settings.
	Tags Tags
	// Rules are what the rules that are on go through, in the order of the settings.
	Rules []RuleExit
	// UDPThrough are the servers that send their UDP as packets through another outbound, by tag,
	// with the tag of that one: it gets through only when that one carries UDP.
	UDPThrough map[string]string
	// AnyHostKey are the sources in use whose SSH server is taken with any host key (hostKeyMissing).
	AnyHostKey []string
	// Legacy maps the tags the outbounds had while tags were made of the sections (v0.8.10
	// and before: "main-out", "src3: NL 1") to their tags of now: the cache file keeps the
	// choices of the dashboard by those (Adoptions).
	Legacy map[string]string
}

// legacyTags is Result.Legacy.
func (b *builder) legacyTags() map[string]string {
	legacy := make(map[string]string)
	for section, rule := range b.tags.Rules {
		legacy[section+"-out"] = rule.Selector
		if rule.Test != "" {
			legacy[section+"-urltest-out"] = rule.Test
		}
	}
	// a server may be an outbound more than once now: once for all the rules, and once more for
	// each rule with check URLs of its own (TagOf.Check). The old tag is of the one for all the
	// rules; without that one, of the first of the others by its tag: the choice is the same
	// whatever the order a map gives them in
	copies := make(map[string]bool)
	for tag, owner := range b.tags.Outbounds {
		switch {
		case owner.Rule != "" && owner.Fallback > 0:
			legacy[owner.Rule+"-fallback-"+strconv.Itoa(owner.Fallback)+"-out"] = tag
		case owner.Source != "":
			old := owner.Source
			if b.groups[tag] {
				old += "-best"
			} else if owner.Server != "" {
				old += ": " + owner.Server
			}
			if owner.Via != "" {
				old += " via " + owner.Via
			}
			isCopy := owner.Check != ""
			if taken, has := legacy[old]; has && (copies[old] != isCopy && isCopy || copies[old] == isCopy && taken < tag) {
				continue
			}
			legacy[old], copies[old] = tag, isCopy
		}
	}
	for old, now := range legacy {
		if old == now {
			delete(legacy, old)
		}
	}
	return legacy
}

// Adoptions are the choices of the dashboard the cache file keeps under tags the outbounds
// had before next: the selectors, old tag → new (the same when it did not change; a rule
// renamed, or the tags of the sections of v0.8.10 at the first start of this release), and the
// outbounds a choice may name, old tag → new. previous is the configuration that ran before,
// nil at a start.
func Adoptions(next *Result, previous *Result) (selectors map[string]string, members map[string]string) {
	selectors = make(map[string]string)
	members = make(map[string]string)
	if previous != nil {
		for section, rule := range next.Tags.Rules {
			if old := previous.Tags.Rules[section]; old.Selector != "" {
				selectors[old.Selector] = rule.Selector
				if old.Test != "" && rule.Test != "" && old.Test != rule.Test {
					members[old.Test] = rule.Test
				}
			}
		}
		// a server of the same source, server and way under another tag; a rule's selector
		// and URL test share their owner and are taken above
		// the key leaves out StableHash: it identifies the same server, server and way across a
		// rebuild as before the field was added, so a pin carries over even when a cure (which
		// changes the outbound but not the identity) was added or removed meanwhile
		owned := make(map[TagOf]string)
		shared := make(map[TagOf]bool)
		for tag, owner := range next.Tags.Outbounds {
			if owner.Rule != "" && owner.Fallback == 0 {
				continue
			}
			key := owner
			key.StableHash, key.BeforeHash = "", ""
			if _, seen := owned[key]; seen {
				shared[key] = true
			}
			owned[key] = tag
		}
		for tag, owner := range previous.Tags.Outbounds {
			key := owner
			key.StableHash, key.BeforeHash = "", ""
			if now, found := owned[key]; found && !shared[key] && now != tag {
				members[tag] = now
			}
		}
	}
	for old, now := range next.Legacy {
		if _, taken := members[old]; !taken {
			members[old] = now
		}
	}
	// the selector of a rule under the tag of v0.8.10, which may be its tag of now (a rule
	// without a label): its choice may name a server by its old tag
	for section, rule := range next.Tags.Rules {
		if _, taken := selectors[section+"-out"]; !taken {
			selectors[section+"-out"] = rule.Selector
		}
	}
	return selectors, members
}

// Unpinned are the selectors of the rules of next that take their URL test whatever choice of the
// dashboard the cache file keeps: a rule of one server with check URLs of its own has a test that
// checks the server with them (RuleTags.Only), and a choice that names the server (kept from when
// the rule had more servers, or from 0.8.27, whose such rule had no URL test) would leave the test
// idle while it chooses nothing; a switch between the two later would close the connections of the
// rule for nothing (interrupt_exist_connections). By the selector, the test it takes. previous is
// the configuration that ran before, nil at a start: a rule that had its test of the same server
// then keeps a choice made since.
func Unpinned(next *Result, previous *Result) map[string]string {
	unpinned := make(map[string]string)
	for section, rule := range next.Tags.Rules {
		if rule.Only == "" {
			continue
		}
		if previous != nil {
			if before := previous.Tags.Rules[section]; before.Only == rule.Only && before.Selector == rule.Selector {
				continue
			}
		}
		unpinned[rule.Selector] = rule.Test
	}
	return unpinned
}

// Tags tell the user interface what the outbounds of a configuration are, by the section names
// the settings refer by: the tags are made of the names of the rules and the sources
// (model.Names), which a label changes, and are not to be taken apart.
type Tags struct {
	// Rules are the outbounds of each rule that goes through servers, by its section.
	Rules map[string]RuleTags `json:"rules"`
	// Outbounds tell what the outbound of each tag of a server or a group is.
	Outbounds map[string]TagOf `json:"outbounds"`
}

// RuleTags are the outbounds of a rule.
type RuleTags struct {
	// Name is the name of the rule in the tags.
	Name string `json:"name"`
	// Selector is the outbound its route rule goes to; Test the URL test of its servers, ""
	// for a rule of one server (one with check URLs of its own has a test).
	Selector string `json:"selector"`
	Test     string `json:"test,omitempty"`
	// Pool is the URL test of the servers of its fallbacks chosen among as one (the fallback
	// choice); "" when they go in their order, or are one server.
	Pool string `json:"pool,omitempty"`
	// Only is the one server of a rule that has a URL test only to check it with the rule's own
	// check URLs: no fallback, no subscription to bring more (Unpinned). Not for the page.
	Only string `json:"-"`
}

// TagOf is what an outbound is: a group of a rule, a server of a source, or the URL test of the
// servers of a source that rows connect through.
type TagOf struct {
	// Rule is the rule of a selector or a URL test; Fallback the fallback row (from 1) a URL
	// test is of.
	Rule     string `json:"rule,omitempty"`
	Fallback int    `json:"fallback,omitempty"`
	// Source is the source of a server, or of the URL test of its servers.
	Source string `json:"source,omitempty"`
	// Server is the name of the server in its source as the tag has it (a name the list has
	// more than once numbered); "" for a source of one server.
	Server string `json:"server,omitempty"`
	// Via is the source the server connects through.
	Via string `json:"via,omitempty"`
	// Check is the rule a server is an outbound of its own for: a rule with check URLs of
	// its own (model.Section.CheckURLs).
	Check string `json:"check,omitempty"`
	// StableHash is the tag/detour/cure-independent identity of the server (serverid.Canonical):
	// the key of a cure, read in memory by the supervisor. It is not serialized — the page learns
	// a server's identity from the detect report's servers map, not from the tags — and it is
	// stripped in Adoptions so adding it does not change which outbounds carry a pin across a
	// rebuild.
	StableHash string `json:"-"`
	// BeforeHash is the identity podkop 0.8.28 and before gave the server, when that was another one
	// (serverid.Before0829): a treatment they stored is kept by it.
	BeforeHash string `json:"-"`
}

// RenamedServers are the servers whose identity was another one before (TagOf.BeforeHash): that of
// now by that of before.
func (t Tags) RenamedServers() map[string]string {
	renamed := make(map[string]string)
	for _, of := range t.Outbounds {
		if of.BeforeHash != "" {
			renamed[of.BeforeHash] = of.StableHash
		}
	}
	return renamed
}

// defaultInterface is the interface the firewall takes traffic from when the settings
// name none: the bridge of the LAN of OpenWrt.
const defaultInterface = "br-lan"

// InterfaceNames are the names of interfaces the settings use, each once: those of the LAN,
// of YACD, of the output and of the VPN sections. Facts.Devices is asked about them.
func InterfaceNames(config *model.Config) []string {
	settings := &config.Settings
	names := slices.Clone(settings.SourceNetworkInterfaces)
	if settings.EnableYACD {
		names = append(names, settings.YACDInterfaces...)
	}
	names = append(names, settings.OutputNetworkInterface)
	for index := range config.Sources {
		if config.Sources[index].Type == "interface" {
			names = append(names, config.Sources[index].Interface)
		}
	}
	result := names[:0]
	for _, name := range names {
		if name != "" && !slices.Contains(result, name) {
			result = append(result, name)
		}
	}
	return result
}

// device is the device an interface name of the settings stands for now (Facts.Devices).
func (b *builder) device(name string) string {
	if device := b.facts.Devices[name]; device != "" {
		return device
	}
	return name
}

func (b *builder) devices(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	result := make([]string, 0, len(names))
	for _, name := range names {
		device := b.device(name)
		if !slices.Contains(result, device) {
			result = append(result, device)
		}
	}
	return result
}

func (b *builder) dataplane() dataplane.Intent {
	settings := &b.config.Settings
	result := dataplane.Intent{Interfaces: b.devices(settings.SourceNetworkInterfaces), ExcludeNTP: settings.ExcludeNTP, TakeDNS: !settings.DontTouchDHCP, ClashAPI: b.clashAPI, ClashSecret: b.clashSecret}
	result.BitTorrent = b.bitTorrentDataplane()
	result.BitTorrent.RouterUsers = b.bitTorrentRouterUsers()
	result.IPv6 = b.ipv6
	result.Others = slices.Clone(b.facts.Forwarding)
	for index := range b.config.Sources {
		source := &b.config.Sources[index]
		if source.Type != "interface" || source.RoutingMark == "" {
			continue
		}
		// one with the bits of podkop's marks leaves the source out (interfaceServers): the firewall
		// must not take what has them for the source's own
		if mark, err := strconv.ParseUint(source.RoutingMark, 0, 32); err == nil && mark != 0 && mark&(dataplane.ProxyMark|dataplane.RouterMark) == 0 && !slices.Contains(result.OwnMarks, uint32(mark)) {
			result.OwnMarks = append(result.OwnMarks, uint32(mark))
		}
	}
	if len(result.Interfaces) == 0 {
		result.Interfaces = []string{defaultInterface}
	}
	if settings.EnableYACD {
		result.ClashAPIInterfaces = b.devices(settings.YACDInterfaces)
		if len(result.ClashAPIInterfaces) == 0 {
			result.ClashAPIInterfaces = result.Interfaces
		}
	}
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		if !b.routes(section) {
			// A rule that does not route (off, or no server yet) marks nothing: its devices routed
			// whole go past podkop as if it were not there. Until 0.8.26 the firewall marked them
			// all the same, as 0.8.20 had, and their traffic went through sing-box to leave
			// directly: off a router's flow offload, every packet through its CPU (chat 1825121).
			// A rule whose servers come later is marked then: every apply rebuilds the firewall.
			continue
		}
		// a rule only for some devices has only those within them (readDevices)
		for _, device := range b.devicesOf[section.Name].Routed {
			if device.Prefix.Addr().Is4() {
				result.Sources = append(result.Sources, device.Prefix)
			}
		}
	}
	if host, port, err := net.SplitHostPort(result.ClashAPI); err == nil {
		if address, err := netip.ParseAddr(host); err == nil && address.IsUnspecified() {
			result.ClashAPI = net.JoinHostPort("127.0.0.1", port)
		}
	}
	return result
}

// Link is a proxy link of the settings and the outbound it became, or the outbound of a source of
// outbound JSON.
type Link struct {
	// Section is the section of the settings the link is in: the rule whose server it is.
	Section string
	// Source is the source it is of; Subscription tells that it came with the list of a
	// subscription, whose links were built by sing-box when the list was taken.
	Source       string
	Subscription bool
	// Name is the name of the outbound: the section's, or with the number of the link in
	// a group ("main-2", "main-fallback-1"); the tag of a server of a subscription.
	Name string
	// Tag is the tag of the outbound.
	Tag string
	// Text is the link as the settings hold it, a secret; empty for an outbound JSON, whose
	// outbound the configuration has under Tag.
	Text string
	// StandIn tells that the server connects with another fingerprint than the link names, one that
	// does without AES on this CPU (builder.standIn): it is judged with that one.
	StandIn bool
}

// RuleSet names a rule set of the configuration for the code that reads its content.
type RuleSet struct {
	Tag string
	// Path is the file of a rule set the backend writes; empty for one sing-box downloads.
	Path string
	// URL is where sing-box downloads a rule set from; empty for a file.
	URL string
	// Format is the format of a downloaded rule set: binary, source or text.
	Format string
}

type builder struct {
	config  *model.Config
	facts   Facts
	options Options
	// ipv6 tells that IPv6 goes through podkop (Dataplane.IPv6)
	ipv6 bool
	// bitTorrentMode and bitTorrentSection are what becomes of BitTorrent (bittorrent.go)
	bitTorrentMode    string
	bitTorrentSection *model.Section
	// services are the services of sing-box (the BitTorrent module)
	services []any
	// detouring: a detour cure is being applied (exits.go applyDetour), so a server it reaches
	// does not take one of its own, which could close a loop
	detouring bool
	// devicesOf are the devices of each rule and those it routes whole, by its name (devices.go)
	devicesOf map[string]model.RuleDevices

	inbounds     []any
	outbounds    []any
	dnsServers   []any
	dnsRules     []*rule
	routeRules   []*rule
	ruleSets     []any
	experimental *object
	// dnsRows are the rows of a DNS server list of several rows with their tags, for the
	// servers that resolve the names of DNS servers (bootstrapServers)
	dnsRows []dnsListRow

	files     map[string]*object
	fileOrder []string
	links     []Link
	// what the settings ask for and the configuration does not have (leftout.go): the lines of the
	// log, each once, and the notices; the sources that lost a server, and how many of each
	warnings     []string
	warned       map[string]bool
	notices      []notice.Notice
	leftServers  map[string]bool
	leftOfSource map[string]int
	// stoodIn are the fingerprints of the servers of a source that connect with that of Chrome (standIn)
	stoodIn map[string][]string
	// leftRules are the rules without a server they can use, and what becomes of them (tellRuleLeft)
	leftRules map[string]notice.Code
	// unverified are the servers whose certificate is not checked, by source; awaited the rules
	// (their servers, their fallbacks) that wait for a subscription to be downloaded
	unverified map[string]unverified
	awaited    map[string]bool
	// missingCommunity are the community lists left out of their rules (communityListURLs)
	missingCommunity []string
	// takenPorts are the addresses of the mixed proxies whose port another program has (portTaken)
	takenPorts []netip.AddrPort

	clashAPI    string
	clashSecret string

	// the DNS rule that sends the address questions of the names of the lists to FakeIP
	fakeIPRule *rule
	// What takes the questions of other types of the names of the lists
	// (model.Settings.DNSOtherTypes, otherTypes): the mode as it is used; the one DNS rule
	// that answers them with no record (DNSOtherTypesEmpty); the DNS rule of each rule, by
	// its name, that sends those of its names through its servers (DNSOtherTypesRule).
	otherTypesMode string
	otherTypesRule *rule
	otherTypesOf   map[string]*rule
	// ownChecks are the usable check URLs of the rules that have their own, by rule (ownCheck)
	ownChecks map[string][]string
	// checkCopies is, by the tag of a server (with its way), the first of its outbounds for a rule
	// with check URLs of its own (addServer: "<tag> for <rule>"): where a detour that names the
	// server goes when no rule takes it without such URLs (detoursToCheckCopies)
	checkCopies map[string]string

	// what the rules were given (exits.go): the tags of the servers of each subscription,
	// the outbounds of the servers decoded so far, the servers of each source, the servers
	// and the URL tests made, what sing-box may replace while it runs, and the rules whose
	// connections are refused for want of a server
	subscriptionTags map[string][]string
	decoded          map[string]*object
	sourceCache      map[string][]sourceServer
	anyHostKey       []string
	servers          map[string]bool
	groups           map[string]bool
	swappable        map[string]bool
	refused          map[string]bool
	// what the rules go through, and why those that take nothing do (rules.go), by section
	exits        map[string]RuleExit
	takesNothing map[string]string

	// the names of the rules and the sources the tags are made of; the owner of each tag and
	// the tag of each owner (claim); what the tags are, for the user interface
	names  model.Names
	owners map[string]string
	tagOf  map[string]string
	tags   Tags
	// the outbounds of outbound JSONs, which may name others (renameOldTags)
	jsonOutbounds []jsonOutbound
}

// rule is a route or a DNS rule while it is built: later steps find it by its name to add
// conditions to it. The name is not written.
type rule struct {
	name   string
	fields *object
	// device tells, of a route rule that takes connections by their device or the lists of a
	// rule, what it takes (DeviceRoutes). A rule with no fields is no route rule, only the place
	// one would have: that of a rule only for devices none of which is named (buildSectionLists).
	device *DeviceRoute
}

// Build makes the configuration.
func Build(config *model.Config, facts Facts, options Options) (*Result, error) {
	result, _, err := build(config, facts, options)
	return result, err
}

// build makes the configuration, and gives the builder that made it as well.
func build(config *model.Config, facts Facts, options Options) (*Result, *builder, error) {
	if options.RuleSetDir == "" {
		options.RuleSetDir = DefaultRuleSetDir
	}
	if options.ReadFile == nil {
		options.ReadFile = os.ReadFile
	}
	if options.DecodeLink == nil {
		return nil, nil, E.New("no decoder of proxy links")
	}
	b := &builder{config: config, facts: facts, options: options, experimental: new(object), files: make(map[string]*object),
		subscriptionTags: make(map[string][]string), decoded: make(map[string]*object), sourceCache: make(map[string][]sourceServer), servers: make(map[string]bool), groups: make(map[string]bool),
		swappable: make(map[string]bool), refused: make(map[string]bool), exits: make(map[string]RuleExit), takesNothing: make(map[string]string), otherTypesOf: make(map[string]*rule),
		warned: make(map[string]bool), leftServers: make(map[string]bool), leftOfSource: make(map[string]int), unverified: make(map[string]unverified), awaited: make(map[string]bool), leftRules: make(map[string]notice.Code),
		names: config.Names(), owners: make(map[string]string), tagOf: make(map[string]string),
		tags: Tags{Rules: make(map[string]RuleTags), Outbounds: make(map[string]TagOf)}}
	b.claimRuleTags()
	b.ipv6 = b.ipv6Routing()
	b.bitTorrentMode, b.bitTorrentSection = b.bitTorrent()
	b.readDevices()
	b.buildInbounds()
	err := b.buildOutbounds()
	if err != nil {
		return nil, nil, err
	}
	dns, err := b.buildDNS()
	if err != nil {
		return nil, nil, err
	}
	route, err := b.buildRoute()
	if err != nil {
		return nil, nil, err
	}
	b.buildExperimental()
	err = b.buildAdditionalInbounds()
	if err != nil {
		return nil, nil, err
	}

	// a DNS rule that sends to a server and was given no condition would take every query,
	// and so would a rule of the names of the lists that was given no list: every address
	// question to FakeIP, no record of another type for any name
	var dnsRules []any
	for _, entry := range b.dnsRules {
		action, _ := entry.fields.get("action")
		if action == "route" && onlyKeys(entry.fields, "action", "server", "rewrite_ttl") {
			continue
		}
		if _, listed := entry.fields.get("rule_set"); !listed && (entry == b.fakeIPRule || entry == b.otherTypesRule) {
			continue
		}
		dnsRules = append(dnsRules, entry.fields)
	}
	b.detoursToCheckCopies()
	if lost := b.lostWays(); len(lost) > 0 {
		// Again, without what has lost its way. Each round adds one at least, of the sources there
		// are: a source once without its server names nothing any more, and a group once without a
		// member does not name it again.
		known := maps.Clone(options.lostWays)
		if known == nil {
			known = make(map[string]lostWay)
		}
		for source, way := range lost {
			way.members = append(way.members, known[source].members...)
			known[source] = way
		}
		options.lostWays = known
		return build(config, facts, options)
	}
	// the servers at the end as well: a rule asked for one of its own with its lists (otherTypes),
	// and those that resolve the names of DNS servers are there when a server points to them
	b.dnsServers = append(b.dnsServers, b.bootstrapServers()...)
	dns.set("servers", listOrEmpty(b.dnsServers))
	dns.set("rules", listOrEmpty(dnsRules))
	var routeRules []any
	for _, entry := range b.routeRules {
		if entry.fields != nil {
			routeRules = append(routeRules, entry.fields)
		}
	}
	route.set("rules", listOrEmpty(routeRules))
	route.set("rule_set", listOrEmpty(b.ruleSets))

	document := newObject(
		"log", newObject("disabled", false, "level", config.Settings.LogLevel, "timestamp", false),
		"dns", dns,
		"ntp", new(object),
		"certificate", new(object),
	)
	// always: the backend downloads the subscriptions and the mask lists through the ways of
	// its downloader too, remote rule sets or not
	document.set("http_clients", b.listsHTTPClients())
	route.set("default_http_client", tagListsHTTPClient)
	document.append(
		"endpoints", []any{},
		"inbounds", listOrEmpty(b.inbounds),
		"outbounds", listOrEmpty(b.outbounds),
		"route", route,
		"services", listOrEmpty(b.services),
		"experimental", b.experimental,
	)
	content, err := indented(document)
	if err != nil {
		return nil, nil, E.Cause(err, "encode the configuration")
	}
	// the dataplane first: it warns of what it leaves out (the users of the router for
	// BitTorrent), and the warnings are read after it. In one composite literal the call and the
	// read of b.warnings would come in an order the language does not fix.
	intent := b.dataplane()
	result := &Result{Config: content, Files: make(map[string][]byte), FileOrder: b.fileOrder, Warnings: b.warnings, Notices: b.notices, MissingCommunityLists: b.missingCommunity, TakenPorts: b.takenPorts, Links: b.links, Dataplane: intent, Facts: b.facts,
		Swappable: b.swappable, Tags: b.tags, Rules: b.ruleExits(), UDPThrough: b.udpThrough(), AnyHostKey: b.anyHostKey, Legacy: b.legacyTags()}
	for _, entry := range b.ruleSets {
		fields := entry.(*object)
		tag, _ := fields.get("tag")
		path, _ := fields.get("path")
		format, _ := fields.get("format")
		address, _ := fields.get("url")
		info := RuleSet{Tag: tag.(string), Format: format.(string)}
		if path != nil {
			info.Path = path.(string)
		}
		if address != nil {
			info.URL = address.(string)
		}
		result.RuleSets = append(result.RuleSets, info)
	}
	for path, file := range b.files {
		result.Files[path], err = indented(file)
		if err != nil {
			return nil, nil, E.Cause(err, "encode the rule-set ", path)
		}
	}
	return result, b, nil
}

// defaultRewriteTTL is the TTL of the answers from FakeIP when dns_rewrite_ttl is no whole number:
// the default of the settings.
const defaultRewriteTTL = 60

// rewriteTTL reads dns_rewrite_ttl as sing-box takes rewrite_ttl, a whole number of seconds (in the
// forms the shell backend took: zeros in front, a plus sign) of 32 bits; false with the default for
// anything else ("60s", "1.5", a negative number), which sing-box refused, and with it the whole
// configuration, at every boot (F41).
func rewriteTTL(text string) (json.Number, bool) {
	number, whole := wholeNumber(text)
	if whole {
		if seconds, err := strconv.ParseUint(string(number), 10, 32); err == nil {
			return json.Number(strconv.FormatUint(seconds, 10)), true
		}
	}
	return json.Number(strconv.Itoa(defaultRewriteTTL)), false
}

// replaced is the notice of a common setting whose value cannot be used: used takes its place.
func replaced(field string, value string, used string) notice.Notice {
	return notice.Notice{Code: notice.SettingReplaced, Section: notice.SectionSettings, Field: field, Names: []string{value}, Args: []string{used}}
}

func (b *builder) buildInbounds() {
	b.inbounds = append(b.inbounds,
		newObject("type", "tproxy", "tag", tagTProxyInbound, "listen", dataplane.TProxyAddress, "listen_port", dataplane.TProxyPort, "tcp_fast_open", true, "udp_fragment", true),
		newObject("type", "direct", "tag", tagDNSInbound, "listen", dataplane.DNSAddress, "listen_port", dataplane.DNSPort),
		// what a device of a network that is not a source sends to a FakeIP address
		// (dataplane.OthersMark): out directly by its name, before every other rule (buildRoute)
		newObject("type", "tproxy", "tag", tagOthersInbound, "listen", dataplane.TProxyAddress, "listen_port", dataplane.OthersTProxyPort, "tcp_fast_open", true, "udp_fragment", true),
	)
	if b.ipv6 {
		b.inbounds = append(b.inbounds, newObject("type", "tproxy", "tag", tagTProxyInbound6, "listen", dataplane.TProxyAddress6, "listen_port", dataplane.TProxyPort, "tcp_fast_open", true, "udp_fragment", true))
	}
	b.buildBitTorrentInbound()
}

// ipv6Routing tells whether IPv6 goes through podkop (Dataplane.IPv6), and warns of settings
// that ask for it where it cannot.
func (b *builder) ipv6Routing() bool {
	switch b.config.Settings.IPv6Routing {
	case model.IPv6Bypass:
		return false
	case model.IPv6Podkop:
		if !b.facts.IPv6 {
			b.tell(notice.Notice{Code: notice.IPv6Missing, Section: notice.SectionSettings, Field: "ipv6_routing"}, "IPv6 is set to go through podkop, but the router has no IPv6 (no address ::1): IPv6 goes past podkop")
			return false
		}
		return true
	}
	b.tell(replaced("ipv6_routing", b.config.Settings.IPv6Routing, model.IPv6Bypass), "IPv6 traffic \"", b.config.Settings.IPv6Routing, "\" is no mode (bypass, podkop): IPv6 goes past podkop")
	return false
}

// tproxyInbounds are the transparent proxy inbounds of the traffic the firewall marks: that of
// IPv4, and that of IPv6 while it goes through podkop. A tag alone while there is one.
func (b *builder) tproxyInbounds() []any {
	if b.ipv6 {
		return []any{tagTProxyInbound, tagTProxyInbound6}
	}
	return []any{tagTProxyInbound}
}

// ruleTag is the tag of an outbound of a rule of the name: its selector (kind ""), the URL
// test of its servers ("urltest") or of a fallback row of several servers ("fallback-N").
func ruleTag(name string, kind string) string {
	if kind == "" {
		return name + "-out"
	}
	return name + "-" + kind + "-out"
}

// RuleOutbound is the tag of the selector of a rule, which its route rule goes to.
func RuleOutbound(config *model.Config, section string) string {
	return ruleTag(config.Names().Rule(section), "")
}

// ruleOutbound is the tag of the selector of a rule.
func (b *builder) ruleOutbound(section string) string {
	return b.claim(ruleTag(b.names.Rule(section), ""), "rule\x00"+section)
}

// claimRuleTags gives the outbounds of the rules their tags before any other: the tags of
// the rules are a matter of the settings alone (RuleOutbound), and a source of the same name
// yields.
func (b *builder) claimRuleTags() {
	b.claim(tagDirectOutbound, "podkop\x00direct")
	b.claim(tagBlockOutbound, "podkop\x00block")
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		name := b.names.Rule(section.Name)
		b.ruleOutbound(section.Name)
		b.claim(ruleTag(name, "urltest"), "rule\x00"+section.Name+"\x00urltest")
		for row := range section.Fallbacks {
			kind := "fallback-" + strconv.Itoa(row+1)
			b.claim(ruleTag(name, kind), "rule\x00"+section.Name+"\x00"+kind)
		}
		if poolsFallbacks(section) {
			b.claim(ruleTag(name, poolKind), "rule\x00"+section.Name+"\x00"+poolKind)
		}
	}
}

// claim gives the owner the tag, or the tag numbered when another owner has it: two outbounds
// of one tag would be taken for one (addServer puts a tag in once). An owner keeps the tag it
// got first.
func (b *builder) claim(tag string, owner string) string {
	if got, found := b.tagOf[owner]; found {
		return got
	}
	candidate := tag
	for number := 2; b.owners[candidate] != ""; number++ {
		candidate = tag + " #" + strconv.Itoa(number)
	}
	b.owners[candidate] = owner
	b.tagOf[owner] = candidate
	return candidate
}

func (b *builder) buildOutbounds() error {
	if err := b.buildExits(); err != nil {
		return err
	}
	b.tellStandIns()
	b.renameOldTags()
	return nil
}

// dnsServer makes a DNS server of the settings "type" and "host[:port][/path]".
func dnsServer(serverType string, tag string, server string, resolver string, detour string) (*object, error) {
	host, portText, path := splitServer(server)
	var transport string
	var defaultPort int
	switch serverType {
	case "udp":
		transport, defaultPort = "udp", 53
	case "dot":
		transport, defaultPort = "tls", 853
	case "doh":
		transport, defaultPort = "https", 443
	default:
		return nil, E.New("unsupported DNS server type \"", serverType, "\"")
	}
	port, err := dnsPort(portText, defaultPort)
	if err != nil {
		return nil, E.New("the port of the DNS server ", server, " ", err)
	}
	result := newObject("type", transport, "tag", tag, "server", host, "server_port", port)
	if transport == "https" && path != "" {
		result.set("path", path)
	}
	if detour != "" {
		result.set("detour", detour)
	}
	if resolver != "" {
		result.set("domain_resolver", resolver)
	}
	return result, nil
}

// SplitServer takes the setting of a DNS server apart: the host, the port and the path,
// each empty when the setting has none.
func SplitServer(server string) (host string, port string, path string) {
	return splitServer(server)
}

// splitServer takes "scheme://user@host:port/path?query" apart the way the shell backend
// does: the host ends at the first colon, the path at the first question mark. An IPv6 host
// is in brackets ("[2001:db8::1]:853") or, without a port, bare ("2001:db8::1"); it is
// returned without them.
func splitServer(server string) (host string, port string, path string) {
	rest := server
	if _, after, found := strings.Cut(rest, "://"); found {
		rest = after
	}
	authority := rest
	if _, after, found := strings.Cut(authority, "@"); found {
		authority = after
	}
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	switch {
	case strings.HasPrefix(authority, "["):
		inside, after, _ := strings.Cut(authority[1:], "]")
		host = inside
		port = strings.TrimPrefix(after, ":")
	case model.IsIPv6(authority):
		host = authority
	default:
		host, port, _ = strings.Cut(authority, ":")
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		path = rest[slash:]
		if question := strings.IndexByte(path, '?'); question >= 0 {
			path = path[:question]
		}
	}
	return
}

// dnsListRow is a row of the DNS server list and the tag of its server.
type dnsListRow struct {
	tag      string
	upstream model.DNSUpstream
}

// upstreamServer makes the DNS server of a row of the list: the servers of the internet
// provider (podkop-engine's "provider", the servers netifd knows), or a server of its own,
// whose name the bootstrap servers resolve (bootstrapServers).
func upstreamServer(upstream model.DNSUpstream, tag string) (*object, error) {
	if upstream.Type == model.DNSTypeProvider {
		return newObject("type", "provider", "tag", tag), nil
	}
	host, _, _ := splitServer(upstream.Server)
	if host == "" {
		return nil, E.New("a DNS server of the list has no address")
	}
	var resolver string
	if !model.IsIP(host) {
		resolver = tagBootstrapDNSServer
	}
	return dnsServer(upstream.Type, tag, upstream.Server, resolver, "")
}

// buildDNSServers puts in the DNS servers of the list under the tag every rule goes to: the one
// server itself, or podkop-engine's group of the servers "dns-server-N", asked in their order
// or the fastest first. A row given twice is used once, and one that is the router itself (OwnDNSRows)
// or whose port is none is left out; with none left the servers of the internet provider are asked, as they are when
// every server of the list is silent.
func (b *builder) buildDNSServers() error {
	settings := &b.config.Settings
	if settings.EmptyDNSRows > 0 {
		b.tell(notice.Notice{Code: notice.DNSRowEmpty, Section: notice.SectionSettings, Field: "dns_server", Count: settings.EmptyDNSRows}, settings.EmptyDNSRows, " row(s) of the DNS server list have neither a type nor an address (added on the page and never filled in): left out")
	}
	var upstreams []model.DNSUpstream
	own := OwnDNSRows(settings, b.facts.DNSAtRouter)
	for index, upstream := range settings.DNSUpstreams {
		if slices.Contains(own, index+1) {
			b.tell(notice.Notice{Code: notice.DNSRowOwn, Section: notice.SectionSettings, Field: "dns_server", Row: index + 1},
				"DNS server ", index+1, " of the list (", upstream.Type, " ", upstream.Server, ") is this router itself, whose dnsmasq asks podkop: left out, or a question would go round without end")
			continue
		}
		// a number that is no port refused all the settings, in the words of the reader of JSON; 0 was
		// taken, for a server that never answers
		if NoDNSPort(upstream) {
			b.tell(notice.Notice{Code: notice.DNSRowPort, Section: notice.SectionSettings, Field: "dns_server", Row: index + 1},
				"DNS server ", index+1, " of the list (", upstream.Type, " ", upstream.Server, "): the port ", errNoPort, ": left out")
			continue
		}
		if slices.Contains(upstreams, upstream) {
			b.tell(notice.Notice{Code: notice.DNSRowTwice, Section: notice.SectionSettings, Field: "dns_server"}, "the DNS server ", upstream.Type, " ", upstream.Server, " is in the list twice: it is asked once")
			continue
		}
		upstreams = append(upstreams, upstream)
	}
	if len(upstreams) == 0 {
		b.tell(notice.Notice{Code: notice.DNSNoRowLeft, Section: notice.SectionSettings, Field: "dns_server"}, "no DNS server of the list can be used: the DNS servers of the internet provider are asked")
		upstreams = []model.DNSUpstream{{Type: model.DNSTypeProvider}}
	}
	if len(upstreams) == 1 {
		server, err := upstreamServer(upstreams[0], tagDNSServer)
		if err != nil {
			return err
		}
		b.dnsServers = append(b.dnsServers, server)
		return nil
	}
	strategy := settings.DNSMode
	if strategy != model.DNSModeFastest {
		strategy = model.DNSModeOrder
	}
	var members []string
	for index, upstream := range upstreams {
		tag := tagDNSServer + "-" + strconv.Itoa(index+1)
		server, err := upstreamServer(upstream, tag)
		if err != nil {
			return E.Cause(err, "DNS server ", index+1)
		}
		b.dnsServers = append(b.dnsServers, server)
		members = append(members, tag)
		b.dnsRows = append(b.dnsRows, dnsListRow{tag: tag, upstream: upstream})
	}
	b.dnsServers = append(b.dnsServers, newObject("type", "group", "tag", tagDNSServer, "servers", stringsToAny(members), "strategy", strategy))
	return nil
}

func (b *builder) buildDNS() (*object, error) {
	settings := &b.config.Settings
	if err := b.buildDNSServers(); err != nil {
		return nil, err
	}
	b.dnsServers = append(b.dnsServers, newObject("type", "fakeip", "tag", tagFakeIPServer, "inet4_range", dataplane.FakeIPRange))

	ttl, whole := rewriteTTL(settings.DNSRewriteTTL)
	if !whole {
		b.tell(replaced("dns_rewrite_ttl", settings.DNSRewriteTTL, string(ttl)), "dns_rewrite_ttl ", strconv.Quote(settings.DNSRewriteTTL), " is not a whole number of seconds: ", ttl, " is used")
	}
	// FakeIP answers address questions only (a question of another type sent to it fails): the
	// rule of the lists takes A and AAAA, and AAAA gets an answer with no record (dnsAddresses)
	b.fakeIPRule = &rule{fields: newObject("action", "route", "server", tagFakeIPServer, "rewrite_ttl", ttl, "query_type", []any{"A", "AAAA"})}
	b.dnsRules = append(b.dnsRules,
		// HTTPS and SVCB (the same record, for the web and for any other service) bring the keys
		// of an encrypted client hello (ECH), which is blocked for most users, and other ways
		// to an address (a target name, address hints); SVCB is also how a device finds an
		// encrypted DNS server to ask in place of the router. Refused for every name.
		&rule{fields: newObject("action", "reject", "query_type", []any{"HTTPS", "SVCB"})},
		&rule{fields: newObject("action", "reject", "domain_suffix", "use-application-dns.net")},
	)
	if names := b.facts.NTPServerNames; len(names) > 0 {
		// the NTP of the router goes past the proxy (firewall): a name of a list would have
		// it sent to a FakeIP address, and through the proxy, which the clock may break
		b.dnsRules = append(b.dnsRules, &rule{fields: newObject("action", "route", "server", tagDNSServer, "domain", stringsToAny(names))})
	}
	b.dnsRules = append(b.dnsRules,
		b.fakeIPRule,
		// The name the backend checks itself with has a rule apart from the lists: since
		// sing-box 1.14 a rule set of several rules next to "domain" matches only together
		// with it. The supervisor tells by it that sing-box is up
		// (dataplane.ReadinessName), with check names or without them.
		&rule{fields: newObject("action", "route", "server", tagFakeIPServer, "rewrite_ttl", ttl, "domain", []any{dataplane.ReadinessName})},
	)
	if suffix := b.options.CheckNames.Suffix; suffix != "" {
		b.dnsRules = append(b.dnsRules, &rule{fields: newObject("action", "route", "server", tagFakeIPServer, "rewrite_ttl", ttl, "domain_suffix", suffix)})
	}
	// The other types (MX, TXT, SRV, NS, CNAME, ...) of a name of the lists, after every rule
	// an address question may match: an answer with no record, and the question stays on the
	// router; or no rule, and they go to the DNS servers as those of a name of no list; or a
	// DNS rule of each rule, made with its lists (otherTypes), through the servers of the rule.
	b.otherTypesMode = settings.DNSOtherTypes
	switch b.otherTypesMode {
	case model.DNSOtherTypesEmpty, model.DNSOtherTypesServers:
	case model.DNSOtherTypesRule:
		// the server is tried here, where its trouble is told once and not with every rule
		host, _, _ := splitServer(settings.RuleDNSServer)
		about := notice.Notice{Code: notice.RuleDNSServerUnusable, Section: notice.SectionSettings, Field: "rule_dns_server"}
		_, err := dnsServer(settings.RuleDNSType, "", settings.RuleDNSServer, "", "")
		switch {
		case host == "":
			b.tell(about, "DNS other types go through the servers of the rules, but the DNS server asked through them (rule_dns_server) is not set: ", model.DNSOtherTypesEmpty, " is used")
			b.otherTypesMode = model.DNSOtherTypesEmpty
		case err != nil:
			b.tell(about, "the DNS server asked through the servers of the rules: ", err, ": ", model.DNSOtherTypesEmpty, " is used for the DNS other types")
			b.otherTypesMode = model.DNSOtherTypesEmpty
		}
	default:
		b.tell(replaced("dns_other_types", b.otherTypesMode, model.DNSOtherTypesEmpty), "DNS other types \"", b.otherTypesMode, "\" is no mode (empty, servers, rule): ", model.DNSOtherTypesEmpty, " is used")
		b.otherTypesMode = model.DNSOtherTypesEmpty
	}
	if b.otherTypesMode == model.DNSOtherTypesEmpty {
		b.otherTypesRule = &rule{fields: newObject("action", "predefined", "rcode", "NOERROR")}
		b.dnsRules = append(b.dnsRules, b.otherTypesRule)
	}
	result := newObject("servers", nil, "rules", nil, "final", tagDNSServer)
	b.dnsAddresses(result)
	return result, nil
}

// otherTypes is the DNS rule that takes the questions of other types of the names of the
// lists of a rule; nil when none does and they go to the DNS servers
// (model.Settings.DNSOtherTypes). With DNSOtherTypesRule each rule has its own, made with the
// first of its lists of names, so in the order the route rules are in: a name of the lists
// of several rules is asked as its traffic goes, by the first of them (the DNS does not know
// the device that asks, so a rule only for some devices takes the names of its lists from
// every device here). The questions go where the traffic of the rule goes:
//
//   - through its servers: to the DNS server of the settings (RuleDNSServer), reached through
//     the outbound of the rule, so through the server it uses now, a fallback row included
//     (direct: straight from the router; block, or no server at all: no answer, SERVFAIL). A
//     name of the DNS server is resolved at the far end (no domain_resolver beside a detour);
//   - direct: to the DNS servers of the settings, as those of a name of no list;
//   - block: an answer with no record, the question stays on the router.
func (b *builder) otherTypes(section *model.Section) *rule {
	if b.otherTypesMode != model.DNSOtherTypesRule {
		return b.otherTypesRule
	}
	if entry, made := b.otherTypesOf[section.Name]; made {
		return entry
	}
	var fields *object
	switch b.config.Exit(section) {
	case model.ExitBlock:
		fields = newObject("action", "predefined", "rcode", "NOERROR")
	case model.ExitDirect:
		fields = newObject("action", "route", "server", tagDNSServer)
	default:
		outbound := b.ruleOutbound(section.Name)
		tag := ruleDNSServerTag(outbound)
		// buildDNS tried the type and the address
		server, _ := dnsServer(b.config.Settings.RuleDNSType, tag, b.config.Settings.RuleDNSServer, "", outbound)
		b.dnsServers = append(b.dnsServers, server)
		fields = newObject("action", "route", "server", tag)
	}
	entry := &rule{fields: fields}
	b.otherTypesOf[section.Name] = entry
	b.dnsRules = append(b.dnsRules, entry)
	return entry
}

// ruleDNSServerTag is the tag of the DNS server asked through the outbound of a rule: after
// the tag of the outbound, which no other rule has, and no tag of the other DNS servers
// ends so.
func ruleDNSServerTag(outbound string) string {
	return outbound + "-dns"
}

// dnsAddresses sets which addresses the DNS answers with (model.Settings.DNSAddresses). The
// names of the lists get a FakeIP IPv4 address in every mode and an empty answer to AAAA:
// FakeIP has no range of IPv6, and the strategy of the DNS is the only one (sing-box 1.14
// refuses a strategy of a rule beside the rule of query_type above).
//
//   - prefer_ipv4: IPv4 only, and a name without an IPv4 address gets its IPv6 addresses
//     (ledger item 15; the engine's ipv6_if_no_ipv4), as from 0.8.4 on;
//   - ipv4_only: IPv4 only, a name without an IPv4 address gets none (podkop 0.7);
//   - both: the addresses of both kinds, the client chooses; sing-box's own lookups (the
//     names of servers, of the connections it opens) take IPv4 first (prefer_ipv4 orders
//     them and changes no answer).
func (b *builder) dnsAddresses(dns *object) {
	switch mode := b.config.Settings.DNSAddresses; mode {
	case model.DNSAddressesIPv4Only:
		dns.set("strategy", "ipv4_only")
	case model.DNSAddressesBoth:
		dns.set("strategy", "prefer_ipv4")
	default:
		if mode != model.DNSAddressesPreferIPv4 {
			b.tell(replaced("dns_addresses", mode, model.DNSAddressesPreferIPv4), "DNS addresses \"", mode, "\" is no mode (prefer_ipv4, ipv4_only, both): ", model.DNSAddressesPreferIPv4, " is used")
		}
		dns.set("strategy", "ipv4_only")
		dns.set("ipv6_if_no_ipv4", true)
	}
}

func (b *builder) addRouteRule(name string, fields *object) *rule {
	entry := &rule{name: name, fields: fields}
	b.routeRules = append(b.routeRules, entry)
	return entry
}

func (b *builder) routeRule(name string) *rule {
	for _, entry := range b.routeRules {
		if entry.name != "" && entry.name == name {
			return entry
		}
	}
	return nil
}

func (b *builder) buildRoute() (*object, error) {
	settings := &b.config.Settings
	// What sing-box opens goes where the routing of the router sends it (mwan3, a route
	// of a host, a tunnel's included), with the mark that keeps it out of the proxy
	// (ledger item 11). The interface of the settings binds it.
	route := newObject("rules", nil, "rule_set", nil, "final", tagDirectOutbound,
		"default_mark", dataplane.OutboundMark, "default_domain_resolver", tagDNSServer)
	if settings.OutputNetworkInterface != "" {
		route.set("default_interface", b.device(settings.OutputNetworkInterface))
	}

	// The other networks first: dnsmasq answers them from FakeIP as it answers the sources, and
	// what they send to such an address goes out directly by the name the address stands for, as
	// it went without podkop (F26). Nothing is sniffed of it: the name is the address's.
	b.addRouteRule("", newObject("action", "route", "inbound", tagOthersInbound, "outbound", tagDirectOutbound))
	b.addRouteRule("", newObject("action", "sniff", "inbound", append(append(b.tproxyInbounds(), tagDNSInbound), b.bitTorrentSniffed()...)))
	b.addRouteRule("", newObject("action", "hijack-dns", "protocol", "dns"))
	if settings.DisableQUIC {
		var inbound any = tagTProxyInbound
		if b.ipv6 {
			inbound = b.tproxyInbounds()
		}
		b.addRouteRule("", newObject("action", "reject", "inbound", inbound, "protocol", "quic"))
	}
	if names := b.options.CheckNames; names.Suffix != "" {
		// Before every rule of a section and of a proxy inbound: a connection to a check
		// name ends on this host whatever the lists say and whichever way it came in. It is
		// routed, not rejected: a connection tracker sees only what is routed. The second
		// rule goes by the address the first one has put in place of the name: by then the
		// name is known only where it was sniffed.
		b.addRouteRule("", newObject("action", "route-options", "domain_suffix", names.Suffix, "override_address", names.DeadEndAddress, "override_port", names.DeadEndPort))
		b.addRouteRule("", newObject("action", "route", "ip_cidr", names.DeadEndAddress, "port", names.DeadEndPort, "outbound", tagDirectOutbound))
	}
	// BitTorrent before the devices and the lists: the firewall sent it here, or the sniffer
	// named it in a connection the proxy had taken
	b.addBitTorrentRoutes()

	// The rules of direct and block at the top go before the devices left out and the devices
	// routed whole, as the block and exclusion sections of 0.8 did (the conversion puts those
	// sections first): a bank stays direct and ads stay blocked for every device. Below them
	// the order of the rules decides for the lists only.
	lead := LeadingRules(b.config)
	for index := range lead {
		err := b.buildSectionLists(&b.config.Sections[index])
		if err != nil {
			return nil, E.Cause(err, "section ", b.config.Sections[index].Name)
		}
	}
	// what sing-box cannot read of them is left out with a warning: it would refuse the whole
	// configuration for it (F41), as it did for a fully_routed_ips item (model.ParseRouted)
	excluded, dropped := model.ParseRouted(settings.RoutingExcludedIPs)
	for _, item := range dropped {
		b.tell(notice.Notice{Code: notice.DevicesLeftOut, Section: notice.SectionSettings, Field: "routing_excluded_ips", Names: []string{item}}, "routing_excluded_ips: ", strconv.Quote(item), " is no address or subnet; it is left out")
	}
	if len(excluded) > 0 {
		entry := b.addRouteRule("", newObject("action", "route", "inbound", b.proxyInbounds(), "outbound", tagDirectOutbound))
		for _, device := range excluded {
			patch(entry.fields, "source_ip_cidr", device.Text)
		}
		entry.device = &DeviceRoute{Kind: RouteExcluded, Exit: model.ExitDirect, Limited: true, Devices: excluded}
	}
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		// what sing-box reads of them, and of a rule only for some devices those within them
		// (readDevices): a word would have it refuse the whole configuration
		routed := b.devicesOf[section.Name].Routed
		if len(routed) == 0 || !b.routes(section) {
			continue
		}
		entry := b.addRouteRule("", b.sectionRoute(section, b.proxyInbounds()))
		for _, device := range routed {
			patch(entry.fields, "source_ip_cidr", device.Text)
		}
		entry.device = &DeviceRoute{Kind: RouteFullyRouted, Section: section.Name, Exit: b.config.Exit(section), Left: b.leftRules[section.Name], Limited: true, Devices: routed}
	}
	for index := lead; index < len(b.config.Sections); index++ {
		err := b.buildSectionLists(&b.config.Sections[index])
		if err != nil {
			return nil, E.Cause(err, "section ", b.config.Sections[index].Name)
		}
	}
	return route, nil
}

// LeadingRules counts the rules at the top of the settings whose route rules go before the devices
// left out and the devices routed whole: those of direct and block, and those off between them.
func LeadingRules(config *model.Config) int {
	lead := 0
	for lead < len(config.Sections) {
		section := &config.Sections[lead]
		if exit := config.Exit(section); section.Enabled && exit != model.ExitDirect && exit != model.ExitBlock {
			break
		}
		lead++
	}
	return lead
}

// routes tells whether a rule has route rules: it is on and goes somewhere.
func (b *builder) routes(section *model.Section) bool {
	return section.Enabled && b.config.Exit(section) != model.ExitNone
}

func (b *builder) buildExperimental() {
	settings := &b.config.Settings
	b.experimental.set("cache_file", newObject("enabled", true, "path", settings.CachePath, "store_fakeip", true))
	// The Clash API is for the router itself (the update of YACD asks it on this host, and who uses
	// it by hand; the commands of the page ask the engine in process) unless YACD is on: then it
	// listens on every address, and the firewall lets in only the devices of YACD
	// (Dataplane.ClashAPIInterfaces). The address of the LAN it used to follow is not known at a
	// start before the LAN has one, nor is it that of every device.
	address := "127.0.0.1"
	if settings.EnableYACD {
		address = "0.0.0.0"
	}
	b.clashAPI = address + ":" + strconv.Itoa(dataplane.ClashAPIPort)
	clashAPI := newObject("external_controller", b.clashAPI)
	if settings.EnableYACD && !b.options.NoExternalUI {
		clashAPI.set("external_ui", cmp.Or(b.options.ExternalUI, "ui"))
	}
	// the API has the key of the settings whether YACD is on or not: a device of the LAN
	// that has no key reads no connection and switches no outbound. The backend makes a
	// key when the settings have none (supervisor); the page sends it as the token.
	// It names no origins (access_control_allow_origin): sing-box takes every one then, its check
	// of the origin of a WebSocket (1.14.12) too, and YACD is let in by the key wherever it is
	// opened from (engine.TestDashboardComesInByTheKey).
	if settings.YACDSecretKey != "" {
		clashAPI.set("secret", settings.YACDSecretKey)
		b.clashSecret = settings.YACDSecretKey
	}
	b.experimental.set("clash_api", clashAPI)
	// the search for a hello the server answers is always on, and told: the environment of the
	// engine (SING_BOX_UTLS_FALLBACK) is not read then
	b.experimental.set("utls_fallback", newObject("enabled", true))
	if settings.TorUnrestricted {
		b.experimental.set("tor_unrestricted", true)
	}
	if settings.UTLSFallbackDisabled {
		// nothing for the user to do: the page has no such setting any more
		b.logOnly("the setting utls_fallback 'disabled' is not used any more: when a server does not answer the TLS hello of its link, another one is always tried")
	}
}

// listenAddress is where the services for the LAN listen: what the settings say, or the
// address of the LAN.
func (b *builder) listenAddress() string {
	if b.config.Settings.ServiceListenAddress != "" {
		return b.config.Settings.ServiceListenAddress
	}
	return b.facts.LANAddress
}

func (b *builder) buildAdditionalInbounds() error {
	address := b.listenAddress()
	if address == "" {
		for index := range b.config.Sections {
			if b.config.Sections[index].MixedProxyEnabled {
				b.tell(notice.Notice{Code: notice.MixedProxyNoAddress, Section: b.config.Sections[index].Name, Field: "mixed_proxy_enabled"}, "the address for the mixed proxy of ", b.config.Sections[index].Name, " is not known: it is not created")
			}
		}
		return nil
	}
	ports := make(map[string]string)
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		if !section.MixedProxyEnabled || !b.routes(section) {
			continue
		}
		port := argument(section.MixedProxyPort)
		if _, isText := port.(string); isText {
			return E.New("rule ", b.names.RuleText(section.Name), ": the port of the mixed proxy is not a number")
		}
		// a login that is half there or that the protocols cannot carry leaves the proxy out,
		// not open, and the rest runs; the proxy takes no port then
		user, password, err := section.MixedProxyLogin()
		if err != nil {
			b.tell(notice.Notice{Code: notice.MixedProxyLogin, Section: section.Name, Field: "mixed_proxy_username", Args: []string{loginWord(section)}},
				"rule ", b.names.RuleText(section.Name), ": ", err, ": the mixed proxy is not created")
			continue
		}
		// sing-box would fail to start on the second socket, and so would every try again
		if other, taken := ports[fmt.Sprint(port)]; taken {
			return E.New("rules ", other, " and ", b.names.RuleText(section.Name), ": the mixed proxies have the same port ", port)
		}
		ports[fmt.Sprint(port)] = b.names.RuleText(section.Name)
		if b.portTaken(section, address, fmt.Sprint(port)) {
			continue
		}
		tag := b.names.Rule(section.Name) + "-mixed-in"
		inbound := newObject("type", "mixed", "tag", tag, "listen", address, "listen_port", port)
		// with a login, SOCKS5 asks for it (RFC 1929), HTTP for Basic authentication, and
		// SOCKS4, which has no password, is refused
		if user != "" {
			inbound.set("users", []any{newObject("username", user, "password", password)})
		}
		b.inbounds = append(b.inbounds, inbound)
		b.addRouteRule("", b.sectionRoute(section, tag))
	}
	return nil
}

// portTaken tells whether another program of the router has the port of the mixed proxy of a rule, and
// says so then: the proxy is left out, and the rest runs.
func (b *builder) portTaken(section *model.Section, address string, port string) bool {
	at, err := netip.ParseAddrPort(net.JoinHostPort(address, port))
	if err != nil || b.options.PortTaken == nil {
		return false
	}
	program, taken := b.options.PortTaken(at)
	if !taken {
		return false
	}
	b.takenPorts = append(b.takenPorts, at)
	holder, shown := "another program", port
	if program != "" {
		holder, shown = "another program ("+program+")", port+", "+program
	}
	b.tell(notice.Notice{Code: notice.MixedProxyPortTaken, Section: section.Name, Field: "mixed_proxy_port", Args: []string{shown}},
		"rule ", b.names.RuleText(section.Name), ": ", holder, " has the port ", port, " of the mixed proxy: the proxy is not created until the port is free")
	return true
}

// loginWord is what is wrong with the login of a mixed proxy that cannot be used, as a word.
func loginWord(section *model.Section) string {
	switch {
	case section.MixedProxyPassword == "":
		return notice.WhyNoPassword
	case section.MixedProxyUsername == "":
		return notice.WhyNoUser
	}
	return notice.WhyLoginText
}

func onlyKeys(fields *object, allowed ...string) bool {
	for _, key := range fields.keys() {
		found := false
		for _, name := range allowed {
			if key == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func listOrEmpty(items []any) []any {
	if items == nil {
		return []any{}
	}
	return items
}
