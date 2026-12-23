package model

import (
	"encoding/base64"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// A rule is called by its label or its section; a source by its label or as the page calls one
// without a label; names alike are told apart by the section.
func TestNames(t *testing.T) {
	t.Parallel()
	text := "config settings 'settings'\n\toption config_version '2'\n" +
		"\nconfig source 'src1'\n\toption label '  mouse \n'\n\toption type 'links'\n\tlist link 'socks5://m.example:1080#Fox'\n" +
		"\nconfig source 'src2'\n\toption type 'links'\n\tlist link 'vless://u@c.example:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20Germany'\n" +
		"\nconfig source 'src3'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.5:1080'\n" +
		"\nconfig source 'src4'\n\toption type 'links'\n\tlist link 'ss://YWVzOnBhc3M=#'\n" +
		"\nconfig source 'src5'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A vless://u@b.example:443#B'\n" +
		"\nconfig source 'src6'\n\toption type 'subscription'\n\toption url 'https://sub.example:8443/x/TOKEN'\n" +
		"\nconfig source 'src7'\n\toption type 'json'\n\toption outbound_json '\ufeff{\"type\":\"socks\",\"tag\":\"my socks\"}'\n" +
		"\nconfig source 'src8'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"trojan\"}'\n" +
		"\nconfig source 'src9'\n\toption type 'interface'\n\toption interface 'awg0'\n" +
		"\nconfig source 'src10'\n\toption type 'interface'\n" +
		"\nconfig source 'src11'\n" +
		"\nconfig source 'src12'\n\toption label 'mouse'\n\toption type 'links'\n\tlist link 'socks5://n.example:1080'\n" +
		"\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'x.example'\n" +
		"\nconfig section 'rule2'\n\toption label 'YouTube'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'y.example'\n" +
		"\nconfig section 'rule3'\n\toption label 'YouTube'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'z.example'\n"
	parsed, err := uci.Parse([]byte(text))
	require.NoError(t, err)
	config, err := Load(parsed)
	require.NoError(t, err)
	names := config.Names()
	require.Equal(t, map[string]string{"main": "main", "rule2": "YouTube", "rule3": "YouTube (rule3)"}, names.Rules)
	require.Equal(t, map[string]string{
		"src1": "mouse", "src2": "🇩🇪 Germany", "src3": "socks5 link", "src4": "ss link", "src5": "My servers",
		"src6": "Subscription", "src7": "my socks", "src8": "trojan", "src9": "awg0", "src10": "Main route", "src11": "src11",
		"src12": "mouse (src12)",
	}, names.Sources)
	require.Equal(t, "gone", names.Source("gone"))
	require.Equal(t, "mouse (src1)", names.SourceText("src1"))
	require.Equal(t, "mouse (src12)", names.SourceText("src12"))
	require.Equal(t, "main", names.RuleText("main"))
	require.Equal(t, "YouTube (rule2)", names.RuleText("rule2"))
}

// A link is named in a message by the name it gives its server: after "#", or in the JSON of a
// VMess link, which used to be shown whole, with the ID of the user in it (U0-8).
func TestLinkName(t *testing.T) {
	t.Parallel()
	vmess := func(encoding *base64.Encoding, text string) string {
		return "vmess://" + encoding.EncodeToString([]byte(text))
	}
	const fields = `{"v":"2","ps":"Франкфурт 1 ???>>>","add":"a.example","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811"}`
	for link, name := range map[string]string{
		"vless://u@a.example:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20Germany": "🇩🇪 Germany",
		"vless://u@a.example:443":                                              "",
		"vless://u@a.example:443#":                                             "",
		vmess(base64.StdEncoding, fields):                                      "Франкфурт 1 ???>>>",
		vmess(base64.RawURLEncoding, fields):                                   "Франкфурт 1 ???>>>",
		vmess(base64.StdEncoding, fields) + "#Own%20name":                      "Own name",
		vmess(base64.StdEncoding, `{"add":"a.example"}`):                       "",
		"vmess://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443?type=ws":   "",
		"vmess://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443?type=ws#W": "W",
		"not a link": "",
	} {
		require.Equal(t, name, LinkName(link), link)
	}
}

func TestIsWireGuardFile(t *testing.T) {
	t.Parallel()
	for text, is := range map[string]bool{
		"[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y":  true,
		"[interface] privatekey=x":                            true,
		"[Interface] Address = 10.0.0.2/32 [Peer] Endpoint=z": true,
		"[Interface]":                  false,
		"vless://u@a.example:443#Peer": false,
		"":                             false,
	} {
		require.Equal(t, is, IsWireGuardFile(text), text)
	}
}

func TestCleanDomain(t *testing.T) {
	t.Parallel()
	for text, clean := range map[string]string{
		"example.com":                         "example.com",
		"Example.COM":                         "example.com",
		"https://Example.com/watch?v=1#x":     "example.com",
		"http://user:pass@shop.example:8080/": "shop.example",
		"//cdn.example/x":                     "//cdn.example/x",
		"example.com/path":                    "example.com",
		"example.com:443":                     "example.com",
		"*.example.com":                       "example.com",
		"example.com.":                        "example.com",
		".example.com":                        ".example.com",
		"Пример.РФ":                           "пример.рф",
		"https://1.2.3.4/x":                   "https://1.2.3.4/x",
		"1.2.3.4/24":                          "1.2.3.4/24",
		"2001:db8::1":                         "2001:db8::1",
		"vless://u@a.example:443":             "vless://u@a.example:443",
		"https://":                            "https://",
		"bad!name":                            "bad!name",
		"ru":                                  "ru",
		".RU":                                 ".ru",
		"*.RU":                                "ru",
		"NET":                                 "NET",
		"Net.":                                "Net.",
		"net.":                                "net.",
		"Google/x":                            "Google/x",
		"http://Router/x":                     "http://Router/x",
	} {
		require.Equal(t, clean, CleanDomain(text), text)
	}
}
