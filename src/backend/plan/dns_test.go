package plan

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dnsServersOf are the DNS servers of a built configuration by their tags.
func dnsServersOf(t *testing.T, settings string) (map[string]map[string]any, []string) {
	t.Helper()
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	byTag := make(map[string]map[string]any)
	var tags []string
	for _, server := range config.DNS.Servers {
		tag := server["tag"].(string)
		byTag[tag] = server
		tags = append(tags, tag)
	}
	return byTag, tags
}

func dnsRow(serverType string, server string) string {
	text := "\nconfig dns_server\n\toption type '" + serverType + "'\n"
	if server != "" {
		text += "\toption server '" + server + "'\n"
	}
	return text
}

func TestDNSOfOneServer(t *testing.T) {
	t.Parallel()
	// a file without the list: the server of the options before it
	// given by address: nothing resolves a name of a DNS server
	servers, tags := dnsServersOf(t, "")
	require.Equal(t, []string{"dns-server", "fakeip-server"}, tags)
	require.Equal(t, "udp", servers["dns-server"]["type"])
	require.Equal(t, "8.8.8.8", servers["dns-server"]["server"])

	// one row is the server itself, its name resolved by the bootstrap servers: the provider's
	// and the last resort (the one server of a list is not shared with them)
	servers, tags = dnsServersOf(t, dnsRow("doh", "dns.example/q"))
	require.Equal(t, []string{"dns-server", "fakeip-server", "bootstrap-provider", "bootstrap-last", "bootstrap-dns-server"}, tags)
	require.Equal(t, map[string]any{"type": "https", "tag": "dns-server", "server": "dns.example", "server_port": float64(443), "path": "/q", "domain_resolver": "bootstrap-dns-server"}, servers["dns-server"])
	require.Equal(t, map[string]any{"type": "provider", "tag": "bootstrap-provider"}, servers["bootstrap-provider"])
	require.Equal(t, map[string]any{"type": "udp", "tag": "bootstrap-last", "server": "77.88.8.8", "server_port": float64(53)}, servers["bootstrap-last"])
	require.Equal(t, map[string]any{"type": "group", "tag": "bootstrap-dns-server", "servers": []any{"bootstrap-provider", "bootstrap-last"}, "strategy": "order"}, servers["bootstrap-dns-server"])

	// the provider alone
	servers, tags = dnsServersOf(t, dnsRow("provider", ""))
	require.Equal(t, []string{"dns-server", "fakeip-server"}, tags)
	require.Equal(t, map[string]any{"type": "provider", "tag": "dns-server"}, servers["dns-server"])
}

// The router itself as a DNS server of the list, in every form its address has, is left out while
// podkop sets up dnsmasq, which asks podkop: a question would go round without end. The rest of the
// list is asked, and the servers of the provider when nothing is left. Another port, another program
// at port 53, and a dnsmasq podkop leaves alone are no loop.
func TestDNSServerIsTheRouter(t *testing.T) {
	t.Parallel()
	atRouter := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("127.0.0.42/32"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("192.168.1.1/32"), netip.MustParsePrefix("fd12:3456::1/128"), netip.MustParsePrefix("fe80::1/128")}
	build := func(settings string, atRouter []netip.Prefix) (map[string]string, *Result) {
		result := buildText(t, exitHead+settings, Facts{DNSAtRouter: atRouter})
		config, _ := outboundsOf(t, result)
		servers := make(map[string]string)
		for _, server := range config.DNS.Servers {
			address, _ := server["server"].(string)
			servers[server["tag"].(string)] = strings.TrimSpace(server["type"].(string) + " " + address)
		}
		return servers, result
	}
	left := func(rows ...int) (notices []notice.Notice) {
		for _, row := range rows {
			notices = append(notices, notice.Notice{Code: notice.DNSRowOwn, Section: "settings", Field: "dns_server", Row: row})
		}
		return notices
	}
	none := notice.Notice{Code: notice.DNSNoRowLeft, Section: "settings", Field: "dns_server"}
	for _, own := range []string{"192.168.1.1", "192.168.1.1:53", "127.0.0.1", "127.0.0.42:53", "0.0.0.0", "::1", "[::1]:53", "fd12:3456::1", "[fd12:3456::1]", "[::ffff:127.0.0.1]:53", "[fe80::1%br-lan]:53"} {
		servers, result := build(dnsRow("udp", own), atRouter)
		require.Equal(t, map[string]string{"dns-server": "provider", "fakeip-server": "fakeip"}, servers, own)
		require.Equal(t, append(left(1), none), result.Notices, own)
		require.Len(t, result.Warnings, 2, own)
		require.Contains(t, result.Warnings[0], "DNS server 1 of the list (udp "+own+") is this router itself", own)
	}

	// the rest of the list is asked: one row is the server itself, more are the group
	servers, result := build(dnsRow("udp", "192.168.1.1")+dnsRow("doh", "1.1.1.1"), atRouter)
	require.Equal(t, map[string]string{"dns-server": "https 1.1.1.1", "fakeip-server": "fakeip"}, servers)
	require.Equal(t, left(1), result.Notices)
	servers, result = build(dnsRow("udp", "9.9.9.9")+dnsRow("udp", "::1")+dnsRow("dot", "dns.example")+dnsRow("udp", "127.0.0.1"), atRouter)
	require.Equal(t, map[string]string{"dns-server-1": "udp 9.9.9.9", "dns-server-2": "tls dns.example", "dns-server": "group", "fakeip-server": "fakeip",
		"bootstrap-provider": "provider", "bootstrap-last": "udp 77.88.8.8", "bootstrap-dns-server": "group"}, servers)
	require.Equal(t, left(2, 4), result.Notices)

	// no loop
	for name, test := range map[string]struct {
		settings string
		server   string
		atRouter []netip.Prefix
	}{
		"another port of the router":                  {dnsRow("udp", "192.168.1.1:5353"), "udp 192.168.1.1", atRouter},
		"another port of the loopback, IPv6":          {dnsRow("udp", "[::1]:5353"), "udp ::1", atRouter},
		"another resolver of the loopback, port 53":   {dnsRow("udp", "127.0.0.53"), "udp 127.0.0.53", atRouter},
		"another device of the LAN":                   {dnsRow("udp", "192.168.1.10"), "udp 192.168.1.10", atRouter},
		"DoH of the router":                           {dnsRow("doh", "192.168.1.1/dns-query"), "https 192.168.1.1", atRouter},
		"dnsmasq is left alone":                       {"\toption dont_touch_dhcp '1'\n" + dnsRow("udp", "192.168.1.1"), "udp 192.168.1.1", atRouter},
		"port 53 is another program's (AdGuard Home)": {dnsRow("udp", "192.168.1.1"), "udp 192.168.1.1", nil},
	} {
		servers, result := build(test.settings, test.atRouter)
		require.Equal(t, map[string]string{"dns-server": test.server, "fakeip-server": "fakeip"}, servers, name)
		require.Empty(t, result.Notices, name)
	}
}

// The servers that resolve the names of the DNS servers given by name: podkop-engine's group
// of the rows of the list given by address (the encrypted ones first), the provider's servers
// and the last resort, asked in that order.
func TestDNSBootstrap(t *testing.T) {
	t.Parallel()
	const byName = "dns.example"
	group := func(members ...any) map[string]any {
		return map[string]any{"type": "group", "tag": "bootstrap-dns-server", "servers": members, "strategy": "order"}
	}
	last := func(address string) map[string]any {
		return map[string]any{"type": "udp", "tag": "bootstrap-last", "server": address, "server_port": float64(53)}
	}
	for name, test := range map[string]struct {
		settings string
		tags     []string
		group    map[string]any
		last     map[string]any
	}{
		"rows by address are asked first, the encrypted before the plain, in the order of the list": {
			dnsRow("udp", "9.9.9.9") + dnsRow("doh", byName) + dnsRow("dot", "1.1.1.1") + dnsRow("udp", "8.8.4.4:5353") + dnsRow("doh", "[2620:fe::fe]/dns-query"),
			[]string{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4", "dns-server-5", "dns-server", "fakeip-server", "bootstrap-provider", "bootstrap-last", "bootstrap-dns-server"},
			group("dns-server-3", "dns-server-5", "dns-server-1", "dns-server-4", "bootstrap-provider", "bootstrap-last"),
			last("77.88.8.8"),
		},
		"the row of the provider is the provider": {
			dnsRow("provider", "") + dnsRow("doh", byName) + dnsRow("udp", "9.9.9.9"),
			[]string{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server", "fakeip-server", "bootstrap-last", "bootstrap-dns-server"},
			group("dns-server-3", "dns-server-1", "bootstrap-last"),
			last("77.88.8.8"),
		},
		"the last resort is a plain row already": {
			dnsRow("doh", byName) + dnsRow("udp", "77.88.8.8"),
			[]string{"dns-server-1", "dns-server-2", "dns-server", "fakeip-server", "bootstrap-provider", "bootstrap-dns-server"},
			group("dns-server-2", "bootstrap-provider"),
			nil,
		},
		"the last resort over DoT or on another port is another server": {
			dnsRow("doh", byName) + dnsRow("dot", "77.88.8.8") + dnsRow("udp", "77.88.8.8:5353"),
			[]string{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server", "fakeip-server", "bootstrap-provider", "bootstrap-last", "bootstrap-dns-server"},
			group("dns-server-2", "dns-server-3", "bootstrap-provider", "bootstrap-last"),
			last("77.88.8.8"),
		},
		"only names: the provider and the last resort, as set": {
			"\toption bootstrap_dns_server '9.9.9.10'\n" + dnsRow("doh", byName) + dnsRow("dot", "dns.other.example"),
			[]string{"dns-server-1", "dns-server-2", "dns-server", "fakeip-server", "bootstrap-provider", "bootstrap-last", "bootstrap-dns-server"},
			group("bootstrap-provider", "bootstrap-last"),
			last("9.9.9.10"),
		},
		"every row by address: no server for names": {
			dnsRow("doh", "1.1.1.1") + dnsRow("udp", "9.9.9.9") + dnsRow("provider", ""),
			[]string{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server", "fakeip-server"},
			nil,
			nil,
		},
	} {
		servers, tags := dnsServersOf(t, test.settings)
		require.Equal(t, test.tags, tags, name)
		require.Equal(t, test.group, servers["bootstrap-dns-server"], name)
		require.Equal(t, test.last, servers["bootstrap-last"], name)
		for tag, server := range servers {
			// a name is resolved by the group, an address by nobody
			host, _ := server["server"].(string)
			if host == byName || host == "dns.other.example" {
				require.Equal(t, "bootstrap-dns-server", server["domain_resolver"], name+": "+tag)
			} else {
				require.Nil(t, server["domain_resolver"], name+": "+tag)
			}
		}
	}
}

// BootstrapSources is what the check of the DNS asks: the same servers in the same order.
func TestBootstrapSources(t *testing.T) {
	t.Parallel()
	udp := func(server string) model.DNSUpstream { return model.DNSUpstream{Type: "udp", Server: server} }
	byName := model.DNSUpstream{Type: "doh", Server: "dns.example/q"}
	provider := model.DNSUpstream{Type: model.DNSTypeProvider}
	dot := model.DNSUpstream{Type: "dot", Server: "1.1.1.1"}
	require.Equal(t, []BootstrapSource{{dot, 3}, {udp("9.9.9.9"), 0}, {provider, 2}, {udp("77.88.8.8"), -1}},
		BootstrapSources([]model.DNSUpstream{udp("9.9.9.9"), byName, provider, dot}, "77.88.8.8"))
	// a row given twice is one row, as in the configuration
	require.Equal(t, []BootstrapSource{{udp("9.9.9.9"), 1}, {provider, -1}, {udp("77.88.8.8"), -1}},
		BootstrapSources([]model.DNSUpstream{byName, udp("9.9.9.9"), byName, udp("9.9.9.9")}, "77.88.8.8"))
	// the one row of a list is no source, by address or by name
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("77.88.8.8"), -1}}, BootstrapSources([]model.DNSUpstream{udp("9.9.9.9")}, "77.88.8.8"))
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("77.88.8.8"), -1}}, BootstrapSources([]model.DNSUpstream{byName, byName}, "77.88.8.8"))
	// the last resort: left out when a plain row is that address at port 53, or when there is none
	require.Equal(t, []BootstrapSource{{udp("77.88.8.8:53"), 1}, {provider, -1}}, BootstrapSources([]model.DNSUpstream{byName, udp("77.88.8.8:53")}, "77.88.8.8"))
	require.Equal(t, []BootstrapSource{{udp("77.88.8.8:5353"), 1}, {provider, -1}, {udp("77.88.8.8"), -1}}, BootstrapSources([]model.DNSUpstream{byName, udp("77.88.8.8:5353")}, "77.88.8.8"))
	require.Equal(t, []BootstrapSource{{provider, -1}}, BootstrapSources(nil, ""))
	// an address of IPv6 in brackets is the address; a port or a path after an address is left out
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("2a02:6b8::feed:0ff"), -1}}, BootstrapSources(nil, "[2a02:6b8::feed:0ff]"))
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("8.8.4.4"), -1}}, BootstrapSources(nil, "8.8.4.4:5353"))
	require.Equal(t, []BootstrapSource{{udp("8.8.4.4"), 1}, {provider, -1}}, BootstrapSources([]model.DNSUpstream{byName, udp("8.8.4.4")}, "8.8.4.4:5353/q"))
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("8.8.4.4"), -1}}, BootstrapSources(nil, " 8.8.4.4 "))
	require.Equal(t, []BootstrapSource{{provider, -1}}, BootstrapSources(nil, " "))
	// what is no address (the page of earlier versions let a name through): the default
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("77.88.8.8"), -1}}, BootstrapSources(nil, "dns.example"))
	require.Equal(t, []BootstrapSource{{provider, -1}, {udp("77.88.8.8"), -1}}, BootstrapSources(nil, "not an address"))
}

// A last resort that is no address does not stop podkop: the default is used, with a warning,
// and only when a DNS server is given by name.
func TestDNSBootstrapLastNoAddress(t *testing.T) {
	t.Parallel()
	const setting = "\toption bootstrap_dns_server 'dns.example'\n"
	result, err := buildRules(t, setting+dnsRow("doh", "dns.other.example"), nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	var last map[string]any
	for _, server := range config.DNS.Servers {
		if server["tag"] == "bootstrap-last" {
			last = server
		}
	}
	require.Equal(t, map[string]any{"type": "udp", "tag": "bootstrap-last", "server": "77.88.8.8", "server_port": float64(53)}, last)
	require.Contains(t, strings.Join(result.Warnings, "\n"), `bootstrap_dns_server "dns.example" is no address: 77.88.8.8 is used`)

	result, err = buildRules(t, setting+dnsRow("doh", "1.1.1.1"), nil)
	require.NoError(t, err)
	require.NotContains(t, strings.Join(result.Warnings, "\n"), "bootstrap_dns_server")
}

func TestDNSOfList(t *testing.T) {
	t.Parallel()
	rows := dnsRow("doh", "1.1.1.1") + dnsRow("provider", "") + dnsRow("dot", "dns.example:8853") + dnsRow("udp", "77.88.8.8")
	servers, tags := dnsServersOf(t, rows)
	require.Equal(t, []string{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4", "dns-server", "fakeip-server", "bootstrap-dns-server"}, tags)
	// the name of the third row: the first row (encrypted), the fourth (plain, the last resort
	// itself) and the provider's row
	require.Equal(t, map[string]any{"type": "group", "tag": "bootstrap-dns-server", "servers": []any{"dns-server-1", "dns-server-4", "dns-server-2"}, "strategy": "order"}, servers["bootstrap-dns-server"])
	require.Equal(t, map[string]any{"type": "group", "tag": "dns-server", "servers": []any{"dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4"}, "strategy": "order"}, servers["dns-server"])
	require.Equal(t, "https", servers["dns-server-1"]["type"])
	require.Nil(t, servers["dns-server-1"]["domain_resolver"], "an address needs no resolver")
	require.Equal(t, map[string]any{"type": "provider", "tag": "dns-server-2"}, servers["dns-server-2"])
	require.Equal(t, float64(8853), servers["dns-server-3"]["server_port"])
	require.Equal(t, "bootstrap-dns-server", servers["dns-server-3"]["domain_resolver"])
	require.Equal(t, "udp", servers["dns-server-4"]["type"])

	servers, _ = dnsServersOf(t, "\toption dns_mode 'fastest'\n"+rows)
	require.Equal(t, "fastest", servers["dns-server"]["strategy"])
	// a mode the engine does not know is the strict order
	servers, _ = dnsServersOf(t, "\toption dns_mode 'random'\n"+rows)
	require.Equal(t, "order", servers["dns-server"]["strategy"])
}

func TestDNSOfListGivenTwice(t *testing.T) {
	t.Parallel()
	// a row given twice is asked once: one left is the server itself
	servers, tags := dnsServersOf(t, dnsRow("udp", "77.88.8.8")+dnsRow("udp", "77.88.8.8"))
	require.Equal(t, []string{"dns-server", "fakeip-server"}, tags)
	require.Equal(t, "udp", servers["dns-server"]["type"])
	servers, _ = dnsServersOf(t, dnsRow("provider", "")+dnsRow("udp", "77.88.8.8")+dnsRow("provider", ""))
	require.Equal(t, []any{"dns-server-1", "dns-server-2"}, servers["dns-server"]["servers"])
}

func TestDNSOfListRefused(t *testing.T) {
	t.Parallel()
	for _, rows := range []string{dnsRow("doh", ""), dnsRow("udp", "1.1.1.1") + dnsRow("quic", "1.1.1.1")} {
		_, err := buildRules(t, rows, nil)
		require.Error(t, err, rows)
	}
}

// A row with neither a type nor an address (staged by the Add of the page, applied later as it
// is) is left out with a warning; a row with a type and no address is still refused.
func TestDNSOfListEmptyRow(t *testing.T) {
	t.Parallel()
	empty := "\nconfig dns_server\n"
	result, err := buildRules(t, dnsRow("udp", "77.88.8.8")+empty+dnsRow("provider", ""), nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	var group map[string]any
	for _, server := range config.DNS.Servers {
		if server["tag"] == "dns-server" {
			group = server
		}
	}
	require.Equal(t, []any{"dns-server-1", "dns-server-2"}, group["servers"])
	require.Contains(t, strings.Join(result.Warnings, "\n"), "1 row(s) of the DNS server list have neither a type nor an address")

	// only empty rows: the server of the options, as without the list
	servers, tags := dnsServersOf(t, empty)
	require.Equal(t, []string{"dns-server", "fakeip-server"}, tags)
	require.Equal(t, "8.8.8.8", servers["dns-server"]["server"])

	_, err = buildRules(t, dnsRow("udp", "77.88.8.8")+dnsRow("doh", ""), nil)
	require.Error(t, err)
}

// dnsRulesOf are the DNS rules of a built configuration, in their order.
func dnsRulesOf(t *testing.T, settings string) []map[string]any {
	t.Helper()
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	var config struct {
		DNS struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	return config.DNS.Rules
}

// The names of the lists: FakeIP gets their address questions only, and a question of another
// type is answered with no record (the default) or, with dns_other_types 'servers', goes to
// the DNS servers by no rule at all. HTTPS and SVCB are refused for every name before that.
// Without a list of names there is neither rule: each would take the questions of every name.
func TestDNSOtherTypesOfListedNames(t *testing.T) {
	t.Parallel()
	const source = "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n"
	find := func(rules []map[string]any, key string, value any) int {
		for index, rule := range rules {
			if _, has := rule["rule_set"]; has && assert.ObjectsAreEqual(value, rule[key]) {
				return index
			}
		}
		return -1
	}
	lists := source + ruleText("link", row("server", "own")) + ruleText("tv", row("server", "own"))
	refused := map[string]any{"action": "reject", "query_type": []any{"HTTPS", "SVCB"}}

	// the default: no record
	for name, settings := range map[string]string{"default": lists, "empty": "\toption dns_other_types 'empty'\n" + lists} {
		rules := dnsRulesOf(t, settings)
		require.Equal(t, refused, rules[0], name)
		fakeIP, other := find(rules, "server", tagFakeIPServer), find(rules, "action", "predefined")
		require.NotEqual(t, -1, fakeIP, name)
		require.Equal(t, []any{"A", "AAAA"}, rules[fakeIP]["query_type"], name)
		require.Len(t, rules[fakeIP]["rule_set"], 2, name)
		require.Equal(t, len(rules)-1, other, "%s: after every rule an address question may match", name)
		require.Equal(t, map[string]any{"action": "predefined", "rcode": "NOERROR", "rule_set": rules[fakeIP]["rule_set"]}, rules[other], name)
	}

	// the DNS servers: no rule for the other types, they go where the names of no list go
	rules := dnsRulesOf(t, "\toption dns_other_types 'servers'\n"+lists)
	require.Equal(t, refused, rules[0])
	fakeIP := find(rules, "server", tagFakeIPServer)
	require.Equal(t, []any{"A", "AAAA"}, rules[fakeIP]["query_type"])
	for _, rule := range rules {
		require.NotEqual(t, "predefined", rule["action"])
	}

	// a mode that is none: the default, and a warning
	result, err := buildRules(t, "\toption dns_other_types 'nonsense'\n"+lists, nil)
	require.NoError(t, err)
	require.Contains(t, strings.Join(result.Warnings, "\n"), "DNS other types \"nonsense\" is no mode")
	require.Contains(t, string(result.Config), `"action": "predefined"`)

	// a rule of subnets only, and no rule at all: no list of names
	subnets := "\nconfig section 'net'\n\toption user_subnet_list_type 'dynamic'\n\tlist user_subnets '203.0.113.0/24'\n" +
		"\nconfig member\n\toption section 'net'\n" + row("server", "own")
	for name, settings := range map[string]string{"subnets only": source + subnets, "no rule": ""} {
		rules := dnsRulesOf(t, settings)
		require.Equal(t, refused, rules[0], name)
		for _, rule := range rules[1:] {
			require.NotContains(t, rule, "rule_set", name)
			require.NotEqual(t, "predefined", rule["action"], name)
			require.NotContains(t, rule, "query_type", name)
		}
	}
}

// With dns_other_types 'rule' the other types of the names of the lists of a rule are asked
// the way its traffic goes: through its servers a DNS server of its own, the one of the
// settings reached through the outbound of the rule; a rule that goes direct the DNS servers;
// a rule that blocks answers with no record. The DNS rules of the rules are in the order of
// their route rules (those of direct and block at the top first), after every rule an address
// question may match.
func TestDNSOtherTypesThroughTheRules(t *testing.T) {
	t.Parallel()
	const source = "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n"
	const mode = "\toption dns_other_types 'rule'\n"
	rules := source +
		ruleText("link", row("server", "own")) +
		ruleText("bank", row("server", "direct")) +
		ruleText("ads", row("server", "block")) +
		ruleText("tv", row("server", "own"), row("fallback", "direct")) +
		// lists of subnets only: no names, no DNS rule and no DNS server
		"\nconfig section 'net'\n\toption user_subnet_list_type 'dynamic'\n\tlist user_subnets '203.0.113.0/24'\n" +
		"\nconfig member\n\toption section 'net'\n" + row("server", "own") +
		// two lists of names: one DNS rule of both
		strings.Replace(ruleText("two", row("server", "own")), "\toption user_domain_list_type", "\tlist community_lists 'youtube'\n\toption user_domain_list_type", 1)
	settings := mode + "\toption rule_dns_type 'doh'\n\toption rule_dns_server 'dns.example:8443/q'\n" + rules

	servers, tags := dnsServersOf(t, settings)
	require.Equal(t, []string{"dns-server", "fakeip-server", "link-out-dns", "tv-out-dns", "two-out-dns"}, tags)
	// the name of the server goes to the far end as it is: no resolver beside the detour
	require.Equal(t, map[string]any{"type": "https", "tag": "link-out-dns", "server": "dns.example", "server_port": float64(8443), "path": "/q", "detour": "link-out"}, servers["link-out-dns"])
	require.Equal(t, "tv-out", servers["tv-out-dns"]["detour"])

	all := dnsRulesOf(t, settings)
	fakeIP := -1
	for index, rule := range all {
		if rule["server"] == tagFakeIPServer && rule["rule_set"] != nil {
			fakeIP = index
		}
	}
	require.NotEqual(t, -1, fakeIP)
	require.Equal(t, []any{"A", "AAAA"}, all[fakeIP]["query_type"])
	require.Len(t, all[fakeIP]["rule_set"], 6)
	// bank and ads are at the top of the route rules (LeadingRules needs them first in the settings
	// for that; here link is first, so the order is that of the settings)
	set := func(names ...string) any {
		if len(names) == 1 {
			return names[0]
		}
		list := make([]any, len(names))
		for index, name := range names {
			list[index] = name
		}
		return list
	}
	require.Equal(t, []map[string]any{
		{"action": "route", "server": "link-out-dns", "rule_set": set("link-user-domains-ruleset")},
		{"action": "route", "server": "dns-server", "rule_set": set("bank-user-domains-ruleset")},
		{"action": "predefined", "rcode": "NOERROR", "rule_set": set("ads-user-domains-ruleset")},
		{"action": "route", "server": "tv-out-dns", "rule_set": set("tv-user-domains-ruleset")},
		{"action": "route", "server": "two-out-dns", "rule_set": set("two-youtube-community-ruleset", "two-user-domains-ruleset")},
	}, all[len(all)-5:], "the DNS rules of the rules, after all the others")
	require.Less(t, fakeIP, len(all)-5)

	// direct and block at the top of the settings go first in the route rules, and here
	top := mode + "\toption rule_dns_server '1.1.1.1'\n" + source + ruleText("ads", row("server", "block")) + ruleText("link", row("server", "own"))
	all = dnsRulesOf(t, top)
	require.Equal(t, "predefined", all[len(all)-2]["action"])
	require.Equal(t, "link-out-dns", all[len(all)-1]["server"])
	// the type of the server by default, an address: DNS over HTTPS on 443
	servers, _ = dnsServersOf(t, top)
	require.Equal(t, map[string]any{"type": "https", "tag": "link-out-dns", "server": "1.1.1.1", "server_port": float64(443), "detour": "link-out"}, servers["link-out-dns"])
	// UDP and DNS over TLS
	for kind, want := range map[string]map[string]any{
		"udp": {"type": "udp", "tag": "link-out-dns", "server": "9.9.9.9", "server_port": float64(53), "detour": "link-out"},
		"dot": {"type": "tls", "tag": "link-out-dns", "server": "9.9.9.9", "server_port": float64(853), "detour": "link-out"},
	} {
		servers, _ = dnsServersOf(t, mode+"\toption rule_dns_type '"+kind+"'\n\toption rule_dns_server '9.9.9.9'\n"+source+ruleText("link", row("server", "own")))
		require.Equal(t, want, servers["link-out-dns"], kind)
	}

	// no server, or a type that is none: a warning, and the default (no record) for every rule
	for name, broken := range map[string]string{
		"no server":   mode,
		"a bad type":  mode + "\toption rule_dns_type 'provider'\n\toption rule_dns_server '1.1.1.1'\n",
		"a bad port":  mode + "\toption rule_dns_server '1.1.1.1:dns'\n",
		"only a path": mode + "\toption rule_dns_server '/dns-query'\n",
	} {
		result, err := buildRules(t, broken+source+ruleText("link", row("server", "own"))+ruleText("tv", row("server", "own")), nil)
		require.NoError(t, err, name)
		require.Contains(t, strings.Join(result.Warnings, "\n"), "empty is used", name)
		all := dnsRulesOf(t, broken+source+ruleText("link", row("server", "own"))+ruleText("tv", row("server", "own")))
		last := all[len(all)-1]
		require.Equal(t, "predefined", last["action"], name)
		require.Len(t, last["rule_set"], 2, name)
		_, tags := dnsServersOf(t, broken+source+ruleText("link", row("server", "own"))+ruleText("tv", row("server", "own")))
		require.Equal(t, []string{"dns-server", "fakeip-server"}, tags, name)
	}

	// a rule only for devices none of which is named takes nothing: no DNS rule, no DNS server of it
	servers, tags = dnsServersOf(t, mode+"\toption rule_dns_server '1.1.1.1'\n"+source+
		strings.Replace(ruleText("kids", row("server", "own")), "\toption user_domain_list_type", "\tlist only_devices 'word'\n\toption user_domain_list_type", 1))
	require.NotContains(t, tags, "kids-out-dns")
}

// A row whose address has a number for a port that is none, 0 or above 65535, is left out and told by
// its place, and the rest of the settings runs; the DNS server of the rules says so in the same words.
func TestDNSRowPort(t *testing.T) {
	t.Parallel()
	build := func(settings string) (map[string]string, *Result) {
		result := buildText(t, exitHead+settings, Facts{})
		config, _ := outboundsOf(t, result)
		servers := make(map[string]string)
		for _, server := range config.DNS.Servers {
			address, _ := server["server"].(string)
			servers[server["tag"].(string)] = strings.TrimSpace(server["type"].(string) + " " + address)
		}
		return servers, result
	}
	left := func(row int) notice.Notice {
		return notice.Notice{Code: notice.DNSRowPort, Section: "settings", Field: "dns_server", Row: row}
	}
	none := notice.Notice{Code: notice.DNSNoRowLeft, Section: "settings", Field: "dns_server"}
	for _, row := range [][2]string{{"udp", "1.1.1.1:99999"}, {"udp", "1.1.1.1:65536"}, {"udp", "1.1.1.1:0"}, {"udp", "1.1.1.1:-53"},
		{"udp", "[2001:4860:4860::8888]:99999"}, {"udp", "127.0.0.1:99999"}, {"dot", "dns.example:85300"}, {"doh", "1.1.1.1:0/dns-query"}, {"doh", "https://dns.example:44333333333333333333/dns-query"}} {
		servers, result := build(dnsRow(row[0], row[1]))
		require.Equal(t, map[string]string{"dns-server": "provider", "fakeip-server": "fakeip"}, servers, row)
		require.Equal(t, []notice.Notice{left(1), none}, result.Notices, row)
		require.Equal(t, "DNS server 1 of the list ("+row[0]+" "+row[1]+"): the port is not a number from 1 to 65535: left out", result.Warnings[0])
	}

	// the rest of the list is asked, and the ports that are some are left alone
	servers, result := build(dnsRow("udp", "9.9.9.9:65535") + dnsRow("udp", "1.1.1.1:99999") + dnsRow("doh", "8.8.8.8:1"))
	require.Equal(t, map[string]string{"dns-server-1": "udp 9.9.9.9", "dns-server-2": "https 8.8.8.8", "dns-server": "group", "fakeip-server": "fakeip"}, servers)
	require.Equal(t, []notice.Notice{left(2)}, result.Notices)

	// the DNS server asked through the servers of the rules: its mode falls back, as with no address
	_, result = build("\toption dns_other_types 'rule'\n\toption rule_dns_type 'udp'\n\toption rule_dns_server '1.1.1.1:99999'\n" + dnsRow("udp", "9.9.9.9"))
	require.Equal(t, []notice.Notice{{Code: notice.RuleDNSServerUnusable, Section: "settings", Field: "rule_dns_server"}}, result.Notices)
	require.Contains(t, result.Warnings[0], "the port of the DNS server 1.1.1.1:99999 is not a number from 1 to 65535")

	// what is no number at all refuses the settings, as it did
	parsed, err := uci.Parse([]byte(exitHead + dnsRow("udp", "1.1.1.1:dns")))
	require.NoError(t, err)
	loaded, err := model.Load(parsed)
	require.NoError(t, err)
	_, err = Build(loaded, Facts{}, Options{DecodeLink: func(string) ([]byte, []string, error) {
		return []byte(`{"type": "socks", "server": "203.0.113.15", "server_port": 1080}`), nil, nil
	}})
	require.EqualError(t, err, "the port of the DNS server 1.1.1.1:dns is not a number")
}
