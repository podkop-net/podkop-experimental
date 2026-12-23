package notice

import "slices"

// Code is what happened, as a word for a program: the page has its texts by it. A word stays the
// same once a release has it; a page that does not know one shows the English text of the log.
type Code string

const (
	// Of a server, at its source. Args of ServerNotInBuild: the protocol, and FullHas or NobodyHas;
	// of ServerRefused: why, in the words of sing-box; of ServerThroughLeftOut: the outbound it names;
	// of TorRestricted: what of the Tor outbound is not permitted, in the words of sing-box.
	ServerNotInBuild     Code = "server_not_in_build"
	ServerRefused        Code = "server_refused"
	ServerThroughLeftOut Code = "server_through_left_out"
	GroupMembersLeftOut  Code = "group_members_left_out"
	WireGuardFile        Code = "wireguard_file"
	AmneziaKey           Code = "amnezia_key"
	OutboundUnreadable   Code = "outbound_unreadable"
	TorProgramMissing    Code = "tor_program_missing"
	TorRestricted        Code = "tor_restricted"
	InterfaceUnusable    Code = "interface_unusable"
	SourceTypeUnknown    Code = "source_type_unknown"
	TreatmentLeftOff     Code = "treatment_left_off"
	LinkPartIgnored      Code = "link_part_ignored"
	TLSNotVerified       Code = "tls_not_verified"
	SSHNoHostKey         Code = "ssh_no_host_key"

	// Of a rule: where it goes now.
	RuleLeftRefused  Code = "rule_left_refused"
	RuleLeftDirect   Code = "rule_left_direct"
	RuleLeftFallback Code = "rule_left_fallback"
	RuleNotFilled    Code = "rule_not_filled"
	RuleNoServers    Code = "rule_no_servers"
	RuleNoList       Code = "rule_no_list"
	RuleNoDevice     Code = "rule_no_device"

	// Of the rows of a rule.
	RowDirectLeftOut     Code = "row_direct_left_out"
	RowBlockLeftOut      Code = "row_block_left_out"
	RowSourceGone        Code = "row_source_gone"
	RowProtocolUnknown   Code = "row_protocol_unknown"
	RowThroughItself     Code = "row_through_itself"
	RowThroughUnusable   Code = "row_through_unusable"
	RowInterfaceThrough  Code = "row_interface_through"
	RowGroupThrough      Code = "row_group_through"
	ShadowTLSAlone       Code = "shadowtls_alone"
	CheckURLLeftOut      Code = "check_url_left_out"
	MixedProxyNoAddress  Code = "mixed_proxy_no_address"
	MixedProxyLogin      Code = "mixed_proxy_login"
	MixedProxyPortTaken  Code = "mixed_proxy_port_taken"
	OnlyDevicesUseless   Code = "only_devices_useless"
	RoutedOutsideDevices Code = "routed_outside_devices"

	// Of the lists and the devices.
	DomainsLeftOut        Code = "domains_left_out"
	SubnetsLeftOut        Code = "subnets_left_out"
	DevicesLeftOut        Code = "devices_left_out"
	CommunityListGone     Code = "community_list_gone"
	CommunityListOld      Code = "community_list_old"
	LocalListUnreadable   Code = "local_list_unreadable"
	LocalListItemsLeftOut Code = "local_list_items_left_out"

	// Of the common settings. SettingReplaced is of a rule's too; its argument is the value used.
	SettingReplaced       Code = "setting_replaced"
	IPv6Missing           Code = "ipv6_missing"
	IPv6Failed            Code = "ipv6_failed"
	DNSRowEmpty           Code = "dns_row_empty"
	DNSRowTwice           Code = "dns_row_twice"
	DNSRowOwn             Code = "dns_row_own"
	DNSRowPort            Code = "dns_row_port"
	DNSNoRowLeft          Code = "dns_no_row_left"
	RuleDNSServerUnusable Code = "rule_dns_server_unusable"
	BitTorrentRuleGone    Code = "bittorrent_rule_gone"
	BitTorrentUserLeftOut Code = "bittorrent_user_left_out"
	YACDMissing           Code = "yacd_missing"

	// Of the conversion of the settings of an older version (migrate.Changes). The argument of
	// ConvertedOther is what changed.
	ConvertedChoice Code = "converted_choice"
	ConvertedOther  Code = "converted_other"
)

// Words of the arguments, which the page has texts for.
const (
	// FullHas and NobodyHas: which package has the protocol of ServerNotInBuild.
	FullHas   = "full"
	NobodyHas = "nowhere"

	// UsedDefault: the default takes the place of a value (SettingReplaced), where the default is
	// nothing to print.
	UsedDefault = "default"

	// Why a treatment is left off (TreatmentLeftOff).
	WhyRefused       = "refused"
	WhyNoTLS         = "no_tls"
	WhyMaskName      = "mask_name"
	WhyMaskUnusable  = "mask_unusable"
	WhyCutUseless    = "cut_useless"
	WhyWholeHello    = "whole_hello"
	WhyLoop          = "loop"
	WhyItself        = "itself"
	WhyChain         = "chain"
	WhyRelayGone     = "relay_gone"
	WhyRelaysChained = "relays_chained"
	WhyThroughProxy  = "through_proxy"

	// Why a row cannot go through the source it names (RowThroughUnusable).
	WhyGone      = "gone"
	WhyNotFilled = "not_filled"
	WhyLeftOut   = "left_out"

	// Why a local list or a user of the router is of no use (LocalListUnreadable,
	// BitTorrentUserLeftOut).
	WhyMissing    = "missing"
	WhyUnreadable = "unreadable"
	WhyRoot       = "root"

	// Why an interface source has no server (InterfaceUnusable).
	WhyMark          = "mark"
	WhyMarkOfPodkop  = "mark_of_podkop"
	WhyResolverEmpty = "resolver_empty"
	WhyResolver      = "resolver"

	// What is wrong with the login of a mixed proxy (MixedProxyLogin).
	WhyNoPassword = "no_password"
	WhyNoUser     = "no_user"
	WhyLoginText  = "login_text"

	// What the conversion of older settings changed (ConvertedOther).
	WhyCheckMerged   = "check_merged"
	WhyTypeUnknown   = "type_unknown"
	WhyGroupGone     = "group_gone"
	WhyEmptyUnknown  = "empty_unknown"
	WhyFallbackBlock = "fallback_block"
	WhyChainCut      = "chain_cut"
	WhyDirectNow     = "direct_now"
	WhyBestOfGroup   = "best_of_group"
)

// words are the words of the arguments in English.
var words = map[string]string{
	FullHas:          "the package podkop-exp-full has it",
	NobodyHas:        "no package of podkop-exp has it for this router",
	UsedDefault:      "the default",
	WhyRefused:       "sing-box refuses it",
	WhyNoTLS:         "it needs TLS, which this server has none of",
	WhyMaskName:      "the mask is not a host name",
	WhyMaskUnusable:  "the mask cannot be used with this server",
	WhyCutUseless:    "the cut of the first message does not act on this server",
	WhyWholeHello:    "a ShadowTLS server takes the first message only in one piece",
	WhyLoop:          "the server is itself the way of another treated server",
	WhyItself:        "it leads through the server itself",
	WhyChain:         "the server it leads through is led through another one itself",
	WhyRelayGone:     "the server it leads through is not there now",
	WhyRelaysChained: "every server it could lead through is led through another one itself",
	WhyThroughProxy:  "it does not work through another server",
	WhyGone:          "it is not there",
	WhyNotFilled:     "it is not filled",
	WhyLeftOut:       "its servers were left out",
	WhyMissing:       "there is none",
	WhyUnreadable:    "it cannot be read as a list",
	WhyRoot:          "nearly every program of the router runs as root",
	WhyMark:          "the routing mark is not a number",
	WhyMarkOfPodkop:  "the routing mark is one of podkop's own",
	WhyResolverEmpty: "its domain resolver has no DNS server",
	WhyResolver:      "the DNS server of its domain resolver cannot be used",
	WhyNoPassword:    "a user name and no password",
	WhyNoUser:        "a password and no user name",
	WhyLoginText:     "a character or a length the proxy cannot take",
	WhyCheckMerged:   "rules checked their servers differently, and there is one check for all of them now",
	WhyTypeUnknown:   "the rule was of a type podkop does not know: it has no servers",
	WhyGroupGone:     "the rule used a group that was not there: it has no servers",
	WhyEmptyUnknown:  "what the rule did with an empty group is not known: it has no fallback",
	WhyFallbackBlock: "an empty group sent the rule to another one, which has no servers: its fallback is Block",
	WhyChainCut:      "the rule went through two other rules in turn: it goes through the servers of the first alone",
	WhyDirectNow:     "the rule connected through another one, which has no server: it connects without it",
	WhyBestOfGroup:   "the rule connected through the group of another one: it goes through the best server of its first subscription",
}

// kind is what is known of a code: its text in English, with {names}, {count} and the arguments
// {1} and {2}, whether it is only worth knowing (Item.Note), and which argument is one of the words,
// from 1 (0: none). The others are a text of a user, of a provider or of sing-box.
type kind struct {
	text string
	note bool
	word int
}

var kinds = map[Code]kind{
	ServerNotInBuild:     {text: "Left out: {names}. This package has no protocol {1}: {2}.", word: 2},
	ServerRefused:        {text: "Left out: {names}. sing-box does not take it: {1}."},
	ServerThroughLeftOut: {text: "Left out: {names}. It connects through {1}, which is not there."},
	GroupMembersLeftOut:  {text: "Left out of the group: {names}. There are no such servers."},
	WireGuardFile:        {text: "This is the file of a WireGuard or AmneziaWG connection, not a link. Make an interface of it in Network, Interfaces, then choose the type Interface here."},
	AmneziaKey:           {text: "This is a key of AmneziaVPN, not a link. Make an AmneziaWG interface in Network, Interfaces, then choose the type Interface here."},
	OutboundUnreadable:   {text: "The outbound is not a JSON object: the source has no server."},
	TorProgramMissing:    {text: "The Tor server needs the program {1}, which this router does not have. The source has no server until the settings are applied with it."},
	TorRestricted:        {text: "The source has no server: podkop does not permit its Tor outbound to start other programs or to open tor to others ({1}), as they would run as root. If you trust this JSON, turn on “Let a Tor server start other programs” (Settings → Advanced). A Tor server with bridges (obfs4) needs it."},
	InterfaceUnusable:    {text: "The source is left out: {1}.", word: 1},
	SourceTypeUnknown:    {text: "podkop does not know the type {names} of this source: it has no server."},
	TreatmentLeftOff:     {text: "The treatment is left off for {names}: {1}.", word: 1},
	LinkPartIgnored:      {text: "{names}: a part of the link is not used: {1}.", note: true},
	TLSNotVerified:       {text: "The certificate is not checked for {names} (in all: {count}): the link asks for that. Anyone on the way can pose as this server.", note: true},
	SSHNoHostKey:         {text: "The key of the SSH server is not checked, as the outbound names no host_key. Anyone on the way can pose as this server.", note: true},

	RuleLeftRefused:  {text: "It has no server it can use: its connections are refused."},
	RuleLeftDirect:   {text: "It has no server it can use: its traffic goes out directly, past any server, until it has one."},
	RuleLeftFallback: {text: "It has no server it can use: it goes through its fallbacks."},
	RuleNotFilled:    {text: "Its sources are not filled yet: the rule does nothing."},
	RuleNoServers:    {text: "The rule has no servers: it does nothing."},
	RuleNoList:       {text: "The rule has no list: it takes no traffic."},
	RuleNoDevice:     {text: "None of its devices is an address or a subnet: the rule takes no traffic."},

	RowDirectLeftOut:     {text: "The row Directly is left out: next to servers it would win every check. It works as the only row, or as a fallback."},
	RowBlockLeftOut:      {text: "The row Block is left out: it works as the only row of a rule without fallbacks, or as a fallback."},
	RowSourceGone:        {text: "A row names the source {names}, which is not there: it takes no server."},
	RowProtocolUnknown:   {text: "No server is of the protocol {names}: the row takes none by it."},
	RowThroughItself:     {text: "The row of {names} connects through the same source: it takes no server."},
	RowThroughUnusable:   {text: "A row connects through the source {names} and takes no server: {1}.", word: 1},
	RowInterfaceThrough:  {text: "An interface does not connect through another source: the row of {names} takes no server."},
	RowGroupThrough:      {text: "The outbound of {names} is a group, which connects through nothing: the row takes no server. Set detour in the outbounds the group chooses from."},
	ShadowTLSAlone:       {text: "{names} is a ShadowTLS server: by itself it carries no traffic, it only covers another protocol, usually Shadowsocks. Put the server of that protocol in the row and choose this source in its column Through."},
	CheckURLLeftOut:      {text: "Check URLs left out: {count}. A URL with http or https and a host is needed."},
	MixedProxyNoAddress:  {text: "The mixed proxy is not made: the address to listen on is not known."},
	MixedProxyLogin:      {text: "The mixed proxy is not made: its login has {1}.", word: 1},
	MixedProxyPortTaken:  {text: "The mixed proxy is not made: another program of the router has its port ({1}). podkop makes it by itself, within half a minute after the port is free."},
	OnlyDevicesUseless:   {text: "The devices limit the lists and the fully routed addresses of the rule, and it has neither: the field does nothing.", note: true},
	RoutedOutsideDevices: {text: "Fully routed addresses left out: {names} (in all: {count}). They are not among the devices of the rule."},

	DomainsLeftOut:        {text: "Not a domain, left out: {names} (in all: {count})."},
	SubnetsLeftOut:        {text: "Not an address or a subnet, left out: {names} (in all: {count})."},
	DevicesLeftOut:        {text: "Not an address or a subnet, left out: {names} (in all: {count})."},
	CommunityListGone:     {text: "The community list {names} is in no release: it is left out."},
	CommunityListOld:      {text: "The community list {names} is no longer made: it is taken as the release {1} had it. Choose another list.", note: true},
	LocalListUnreadable:   {text: "The list {names} is left empty: {1}. Apply the settings again when it is mended.", word: 1},
	LocalListItemsLeftOut: {text: "Lines of the list {names} that are no domain and no subnet are left out (in all: {count}), the first: {1}.", note: true},

	SettingReplaced:       {text: "The value {names} cannot be used here: {1} is used.", word: 1},
	IPv6Missing:           {text: "The router has no IPv6: IPv6 goes past podkop."},
	IPv6Failed:            {text: "IPv6 could not be set up on this router: IPv6 goes past podkop."},
	DNSRowEmpty:           {text: "Empty rows of the DNS servers left out: {count}.", note: true},
	DNSRowTwice:           {text: "A DNS server is in the list twice: it is asked once.", note: true},
	DNSRowOwn:             {text: "Left out of the DNS servers: row {names}. It is this router itself, which asks podkop: a question would go round without end."},
	DNSRowPort:            {text: "Left out of the DNS servers: row {names}. The port in its address is not a number from 1 to 65535."},
	DNSNoRowLeft:          {text: "None of the DNS servers of the list can be used: podkop asks the DNS servers of the internet provider."},
	RuleDNSServerUnusable: {text: "The DNS server asked through the servers of the rules cannot be used: questions of other types get an empty answer."},
	BitTorrentRuleGone:    {text: "The rule for BitTorrent is not there, is off or goes nowhere: BitTorrent goes as the other traffic."},
	BitTorrentUserLeftOut: {text: "The user {names} is left out: {1}.", word: 1},
	YACDMissing:           {text: "There is no YACD to show: the panel does not open."},

	ConvertedChoice: {text: "In the settings of the earlier version a server was chosen by hand. The rule takes the fastest one now. To go through one server again, press it on the dashboard and choose “Use only this server”.", note: true},
	ConvertedOther:  {text: "Changed when the settings of the earlier version were converted: {1}.", word: 1, note: true},
}

// Text is the text of a code in English, with its places; the code itself for one without.
func (c Code) Text() string {
	if known, found := kinds[c]; found {
		return known.text
	}
	return string(c)
}

// IsNote tells a code of something worth knowing that lost nothing.
func (c Code) IsNote() bool { return kinds[c].note }

// Codes are all the codes, sorted.
func Codes() []Code {
	codes := make([]Code, 0, len(kinds))
	for code := range kinds {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return codes
}

// Words are the words an argument may be that the page has a text for, with their text in English.
func Words() map[string]string {
	copied := make(map[string]string, len(words))
	for word, text := range words {
		copied[word] = text
	}
	return copied
}
