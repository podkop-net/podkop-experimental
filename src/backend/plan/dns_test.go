package plan

import (
	"encoding/json"
	"strings"
	"testing"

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
	servers, tags := dnsServersOf(t, "")
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
	require.Equal(t, "udp", servers["dns-server"]["type"])
	require.Equal(t, "8.8.8.8", servers["dns-server"]["server"])

	// one row is the server itself, its name resolved by the bootstrap server
	servers, _ = dnsServersOf(t, dnsRow("doh", "dns.example/q"))
	require.Equal(t, map[string]any{"type": "https", "tag": "dns-server", "server": "dns.example", "server_port": float64(443), "path": "/q", "domain_resolver": "bootstrap-dns-server"}, servers["dns-server"])

	// the provider alone
	servers, _ = dnsServersOf(t, dnsRow("provider", ""))
	require.Equal(t, map[string]any{"type": "provider", "tag": "dns-server"}, servers["dns-server"])
}

func TestDNSOfList(t *testing.T) {
	t.Parallel()
	rows := dnsRow("doh", "1.1.1.1") + dnsRow("provider", "") + dnsRow("dot", "dns.example:8853") + dnsRow("udp", "77.88.8.8")
	servers, tags := dnsServersOf(t, rows)
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server-1", "dns-server-2", "dns-server-3", "dns-server-4", "dns-server", "fakeip-server"}, tags)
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
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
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
	require.Equal(t, []string{"bootstrap-dns-server", "dns-server", "fakeip-server"}, tags)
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
	result, err := buildRules(t, "\toption dns_other_types 'tunnel'\n"+lists, nil)
	require.NoError(t, err)
	require.Contains(t, strings.Join(result.Warnings, "\n"), "DNS other types \"tunnel\" is no mode")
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
