// Package dataplane is what the parts of the backend agree on to carry the traffic of the
// LAN through sing-box: where the DNS inbound listens, the port of the transparent proxy
// and the mark that sends traffic to it, the FakeIP range, the routing table, the firewall
// table, the port of the Clash API, the name sing-box is asked for to tell that it is up.
// The sing-box configuration (plan) is one side of each value; the firewall, the routing
// (netcfg), the resolver of the LAN (dnsmasq), the supervisor and the checks (diag, ctl)
// are the other: a value changed here changes on both sides.
//
// The values are those of the shell backend of podkop 0.7.24, and some are known outside
// this program as well: each says where.
package dataplane

import "net/netip"

const (
	// DNSAddress and DNSPort are where the DNS inbound of sing-box listens: dnsmasq of the
	// LAN forwards to it.
	DNSAddress = "127.0.0.42"
	DNSPort    = 53

	// TProxyAddress and TProxyPort are where the transparent proxy inbound listens: the
	// firewall sends the traffic it marks there.
	TProxyAddress = "127.0.0.1"
	TProxyPort    = 1602
	// TProxyAddress6 is where the transparent proxy inbound of IPv6 listens, on the same port:
	// a socket of 127.0.0.1 takes no IPv6 packet. It is there only while IPv6 goes through
	// podkop (model.IPv6Podkop) and the router has ::1 (a kernel with IPv6 turned off has none,
	// and sing-box would not start with an inbound that cannot listen).
	TProxyAddress6 = "::1"

	// ProxyMark is the mark the firewall gives the traffic of the LAN that goes to the
	// proxy; the rule of the routing table sends what has it to the table. fw4 accepts what
	// has it at the top of its input chain, before its SYN-flood limit and the rules of the
	// zones (F24; the package's /usr/share/nftables.d/chain-pre/input/30-podkop.nft): it is
	// the router's input only because the proxy takes it there.
	ProxyMark = 0x00100000

	// RouterMark is the mark the firewall gives what the router itself sends to the proxy;
	// a rule of its own sends it to the table. It is not ProxyMark: the routing of what
	// the router sends and the check of the source of a packet the router receives are
	// both lookups from the loopback, and the rule of ReverseRulePriority sends the latter
	// with ProxyMark to the main table (netcfg).
	RouterMark = 0x00400000

	// OthersMark is the bit the firewall adds to ProxyMark for what a device of another network,
	// one that is not a source, sends to a FakeIP address: dnsmasq answers every network it
	// serves, and from FakeIP for the names of the lists (F26). The firewall sends that traffic
	// to the inbound of OthersTProxyPort, which sends it out directly by its name, as it would go
	// without podkop; fw4 lets it in by its ProxyMark before the rules of its zone, which for a
	// guest network rejects what comes to the router itself. Under ProxyMark's mask the rule of the routing table
	// takes it as it takes ProxyMark. No program of refs/ writes it but ssr-plus, another
	// transparent proxy, which cannot run beside podkop.
	OthersMark = 0x00800000
	// OthersTProxyPort is where the transparent proxy inbound of the other networks listens
	// (on TProxyAddress).
	OthersTProxyPort = 1608

	// OutboundMark is the mark sing-box gives every connection it opens itself
	// (route.default_mark). mangle_output lets what has it go by: a server of sing-box
	// whose address is in the subnets of a section, or in FakeIP's, is not sent back into
	// sing-box. A tunnel of the router with it as its firewall mark (AmneziaWG,
	// WireGuard) goes by the same way. The rule compares it under its mask: mwan3 adds
	// its own bits to the mark of what the router sends.
	OutboundMark = 0x00200000

	// FakeIPRange is the range the FakeIP answers of sing-box come from; the firewall
	// sends every destination of it to the proxy.
	FakeIPRange = "198.18.0.0/15"

	// RoutingTable is the number of the routing table, RoutingTableName its name in
	// /etc/iproute2/rt_tables (the prerm script of the package removes that line by the
	// number and the name), RulePriority the priority of its rule.
	RoutingTable     = 105
	RoutingTableName = "podkop"
	RulePriority     = 105

	// ReverseRulePriority is the priority of the rule that sends the check of the source of
	// a marked packet of the LAN to the main table (netcfg).
	ReverseRulePriority = 104

	// UplinkRulePriority is the priority of the rules that route what sing-box sends from a
	// socket bound to the device of an uplink by the main table (netcfg.RouteUplinks).
	UplinkRulePriority = 106

	// FirewallTable is the nftables table of the backend, of the family inet.
	FirewallTable = "PodkopTable"

	// ClashAPIPort is the port of the Clash API; the page of podkop has it too
	// (getClashApiUrl.ts).
	ClashAPIPort = 9090
	// The transparent proxy inbounds of BitTorrent (design H; firewall/bittorrent_linux.go, the
	// module in package bittorrent). Not 1603, the port of the dead end of the check names
	// (probe.DeadEndPort).
	// BitTorrentTProxyPort: what the firewall told as BitTorrent of the traffic podkop takes
	// (and in the section for the whole LAN, of every device): the route rule of the inbound
	// does with it what the mode says.
	BitTorrentTProxyPort = 1604
	// BitTorrentLANTProxyPort: of the traffic podkop does not take, the discovery (the module
	// learns its peers) and the connections inspected for the whole LAN: out directly.
	BitTorrentLANTProxyPort = 1605
	// BitTorrentCheckTProxyPort: the connections the firewall could not decide at their SYN,
	// of the traffic podkop takes: the module inspects them, and they go where podkop's rules
	// route them.
	BitTorrentCheckTProxyPort = 1606
	// The bits of the conntrack mark the BitTorrent detector of the firewall keeps of a
	// connection: 0x0000c000 and 0x0f000000. The conntrack mark is shared: mwan3 keeps its
	// interface in 0x3F00 (its default mask), Tailscale (1.96 on, in its default nftables mode)
	// keeps 0x00ff0000 and copies that byte of an established connection's conntrack mark into
	// the packet's mark, the whole mark (ts-connmark-restore: "meta mark set ct mark &
	// 0xff0000"), which took ProxyMark off the packets the proxy takes while the detector's bits
	// were in that byte (0.8.17-0.8.19), zapret keeps 0x40000000, and the setups of act_ctinfo
	// keep a DSCP in the low byte (qosmate, which rewrites the whole mark) or, as the example of
	// tc-ctinfo(8) ("dscp 0xfc000000 0x01000000"), in the top six bits: the four bits of 0x0f000000
	// meet only that example, which a person writes by hand.
	// BitTorrentCt the detector told it as BitTorrent; BitTorrentLateCt it told so by the
	// first data, after the connection was handed to sing-box already (the route rule of the
	// protocol takes it there); BitTorrentNotCt it looked at its first packet or data and it
	// was not; BitTorrentInspectCt a device running a client opened it to a port no other
	// program uses, and the module inspects it; BitTorrentDiscoveryCt it is discovery (the DHT,
	// a UDP tracker) of a socket that has not spoken uTP, which goes through sing-box for the
	// module to learn its peers; InterceptedCt the connection was marked for the proxy.
	BitTorrentCt          = 0x01000000
	BitTorrentLateCt      = 0x02000000
	BitTorrentNotCt       = 0x04000000
	BitTorrentInspectCt   = 0x08000000
	BitTorrentDiscoveryCt = 0x00004000
	InterceptedCt         = 0x00008000
	// BitTorrentInboundCt: a connection from outside to a torrent client on the router itself
	// (the firewall's bt_router marks it in the client's answers). The two bits together, which
	// no other connection carries: BitTorrentNotCt goes only to a connection with none of the
	// detector's marks. The statistics tell a connection from outside to a device by its
	// rewritten destination (a port forward); this one has none.
	BitTorrentInboundCt = BitTorrentCt | BitTorrentNotCt

	// ReadinessName is the name the supervisor asks the DNS inbound for after a start: an
	// answer from the FakeIP range tells that the DNS inbound, the DNS rules and the FakeIP
	// store work. Every configuration has to answer it from FakeIP (plan keeps a DNS rule for
	// it, and a test of plan holds it to that); without that every start would end in
	// "does not answer" and the LAN would be given back its own DNS. It is under the
	// domain of the check names (probe.Suffix), which the backend answers from FakeIP as
	// well, and it never leaves the router.
	ReadinessName = "ready.fakeipchecker.podkop.net"

	// RunDir keeps what the backend has while it runs, in RAM (/var/run is /tmp/run on
	// OpenWrt): its state, the configuration that runs and the rule-set files. DataDir
	// keeps what stays over a reboot. Neither is a directory of a sing-box package: the
	// backend has sing-box inside and touches nothing of a sing-box installed beside it
	// (/etc/sing-box, /usr/share/sing-box, /etc/config/sing-box).
	RunDir  = "/var/run/podkop"
	DataDir = "/usr/share/podkop"
)

// BitTorrentLearnedSet is the set of the firewall's table that podkop's BitTorrent module writes:
// device . peer . port.
const BitTorrentLearnedSet = "bt_learned"

// BitTorrentLearnedSize is how many elements BitTorrentLearnedSet holds (the firewall gives each
// set of the detector a size); the module learns at most a quarter of it for one device.
const BitTorrentLearnedSize = 32768

// BitTorrentHostsSet is the set of the firewall's table of the devices running a BitTorrent client
// (the module reads it for its early check).
const BitTorrentHostsSet = "bt_hosts"

// BitTorrentCommonPorts are the ports a BitTorrent client does not listen on in practice and other
// programs use: the firewall inspects the TCP of a device running a client to any other port, and
// the module never learns a peer on them.
var BitTorrentCommonPorts = []uint16{22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228, 8080, 8443}

// DNSServer is the address and the port of the DNS inbound, as a DNS client dials it.
var DNSServer = netip.AddrPortFrom(netip.MustParseAddr(DNSAddress), DNSPort)

// FakeIPPrefix is FakeIPRange parsed.
var FakeIPPrefix = netip.MustParsePrefix(FakeIPRange)
