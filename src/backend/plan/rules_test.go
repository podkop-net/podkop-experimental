package plan

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"

	"github.com/stretchr/testify/require"
)

// What the rules go through (Result.Rules): their servers, their fallbacks in their order with the
// servers of each, and those that take nothing, by the condition the planner warns by. A rule with a
// device routed whole, a mixed proxy or BitTorrent takes traffic without a list.
func TestRuleExits(t *testing.T) {
	t.Parallel()
	sources := "\toption bittorrent 'section'\n\toption bittorrent_section 'torrents'\n" +
		"\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#A'\n\tlist link 'vless://u@own.example:444#B'\n" +
		"\nconfig source 'one'\n\toption label 'one'\n\toption type 'links'\n\tlist link 'vless://u@one.example:443#One'\n" +
		"\nconfig source 'empty'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n"
	rule := func(name string, options string, rows ...string) string {
		text := "\nconfig section '" + name + "'\n" + options
		for _, row := range rows {
			text += "\nconfig member\n\toption section '" + name + "'\n" + row
		}
		return text
	}
	const list = "\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.example'\n"
	result, err := buildRules(t, sources+
		rule("tiers", list, row("server", "own"), row("fallback", "one"), row("fallback", "empty"), row("fallback", "own"), row("fallback", "direct"))+
		rule("pool", list+"\toption fallback_choice 'loss'\n", row("server", "one"), row("fallback", "block"), row("fallback", "own"))+
		rule("dir", list, row("server", "direct"), row("fallback", "one"))+
		rule("fallbacks", list, row("server", "empty"), row("fallback", "one"))+
		rule("nothing", list, row("server", "empty"))+
		rule("off", list+"\toption enabled '0'\n", row("server", "own"))+
		rule("nolist", "", row("server", "one"))+
		rule("nolistdir", "", row("server", "direct"))+
		rule("routed", "\tlist fully_routed_ips '192.168.1.7'\n", row("server", "one"))+
		rule("nodevice", list+"\tlist only_devices 'word'\n", row("server", "one"))+
		rule("mixed", "\toption mixed_proxy_enabled '1'\n\toption mixed_proxy_port '2080'\n", row("server", "one"))+
		rule("torrents", "", row("server", "one")), nil)
	require.NoError(t, err)
	own, one := []string{"own: A", "own: B"}, []string{"one"}
	require.Equal(t, []RuleExit{
		// the servers of a rule are no fallback of it a second time, but in a group of their own
		{Section: "tiers", Name: "tiers", Exit: model.ExitServers, Servers: own, Tiers: []RuleTier{{Tag: "one", Servers: one}, {Tag: "tiers-fallback-3-out", Servers: own}, {Tag: "direct-out"}}},
		{Section: "pool", Name: "pool", Exit: model.ExitServers, Servers: one, Tiers: []RuleTier{{Tag: "pool-fallback-out", Servers: own}, {Tag: "block"}}},
		{Section: "dir", Name: "dir", Exit: model.ExitServers, Servers: []string{"dir-direct-out"}, Tiers: []RuleTier{{Tag: "one", Servers: one}}},
		{Section: "fallbacks", Name: "fallbacks", Exit: model.ExitServers, Tiers: []RuleTier{{Tag: "one", Servers: one}}},
		{Section: "nothing", Name: "nothing", Exit: model.ExitServers},
		{Section: "nolist", Name: "nolist", Exit: model.ExitServers, Takes: TakesNoList, Servers: one},
		{Section: "nolistdir", Name: "nolistdir", Exit: model.ExitDirect, Takes: TakesNoList},
		{Section: "routed", Name: "routed", Exit: model.ExitServers, Servers: one},
		{Section: "nodevice", Name: "nodevice", Exit: model.ExitServers, Takes: TakesNoDevice, Servers: one},
		{Section: "mixed", Name: "mixed", Exit: model.ExitServers, Servers: one},
		{Section: "torrents", Name: "torrents", Exit: model.ExitServers, Servers: one},
	}, result.Rules)
	for tag, kind := range map[string]string{"direct-out": KindDirect, "dir-direct-out": KindDirect, "block": KindBlock, "one": KindServer, "own: A": KindServer} {
		require.Equal(t, kind, result.Tags.KindOf(tag), tag)
	}
}

// Shadowsocks and SOCKS send UDP as packets of their own: those that go through another source are
// told with it, unless UDP over TCP or multiplex carries it.
func TestUDPThrough(t *testing.T) {
	t.Parallel()
	json := func(name string, text string) string {
		return "\nconfig source '" + name + "'\n\toption label '" + name + "'\n\toption type 'json'\n\toption outbound_json '" + text + "'\n"
	}
	const ss = `{"type":"shadowsocks","server":"s.example","server_port":8388,"method":"aes-128-gcm","password":"p"`
	settings := json("stls", `{"type":"shadowtls","server":"t.example","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"t.example"}}`) +
		json("ss", ss+`}`) + json("uot", ss+`,"udp_over_tcp":true}`) + json("uotobject", ss+`,"udp_over_tcp":{"enabled":true,"version":2}}`) +
		json("uotoff", ss+`,"udp_over_tcp":{"enabled":false}}`) + json("mux", ss+`,"multiplex":{"enabled":true}}`) +
		json("socks", `{"type":"socks","server":"s.example","server_port":1080}`) + json("vless", `{"type":"vless","server":"s.example","server_port":443,"uuid":"6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"}`) +
		ruleText("a", row("server", "ss"), row("server", "ss", "via stls"), row("server", "uot", "via stls"), row("server", "uotobject", "via stls"),
			row("server", "uotoff", "via stls"), row("server", "mux", "via stls"), row("server", "socks", "via stls"), row("server", "vless", "via stls"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"ss via stls": "stls", "uotoff via stls": "stls", "socks via stls": "stls"}, result.UDPThrough)
}
