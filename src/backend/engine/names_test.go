package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// A name with a dot at its end ("site.example.") is the name without it, in capitals as in small
// letters, for every way a list of a rule reaches the engine: the own list, a file of one rule, a file
// of several, a list written as text. The name is the one a device shows in its first bytes on a
// connection to a real address, of a device routed whole or of a subnet of a list, the case in which
// sing-box up to 1.14.11 found it in no list; with a FakeIP address the engine knew the name it was
// given for beside the shown one (podkop-engine r35).
func TestNameWithADotAtItsEnd(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		return path
	}
	one := write("one.json", `{"version": 3, "rules": [{"domain": ["one.example"], "ip_cidr": ["100.71.64.0/24"]}]}`)
	two := write("two.json", `{"version": 3, "rules": [{"domain_suffix": ["two.example"]}, {"domain_regex": ["^www[0-9]\\.regex\\.example$"]}, {"domain_keyword": ["keyword.exa"]}]}`)
	text := write("text.lst", "text.example\n")
	settings := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" +
		"\nconfig source 'own'\n\toption type 'links'\n\tlist link 'socks5://192.0.2.1:1080#Own'\n" +
		"\nconfig section 'sites'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'proxied.example'\n" +
		"\tlist local_domain_lists '" + one + "'\n\tlist local_domain_lists '" + two + "'\n\tlist local_domain_lists '" + text + "'\n" +
		"\nconfig member\n\toption section 'sites'\n\toption role 'server'\n\toption source 'own'\n"
	result, err := plan.Build(devicesSettings(t, settings), plan.Facts{}, plan.Options{RuleSetDir: dir, DecodeLink: DecodeLink, CheckList: CheckRuleSet})
	require.NoError(t, err)
	require.Empty(t, result.Warnings)
	for path, content := range result.Files {
		require.NoError(t, os.WriteFile(path, content, 0o644))
	}
	_, err = Check(result.Config)
	require.NoError(t, err)
	rules := routeRules(t, result.Config)
	from := M.ParseSocksaddrHostPort("192.168.78.10", 40000)
	fakeIP := func(shown string, asked string) string {
		return routeOfConnection(rules, adapter.InboundContext{Inbound: "tproxy-in", Network: N.NetworkTCP, Source: from, Destination: M.Socksaddr{Fqdn: asked, Port: 80}, FakeIP: true, Domain: shown})
	}
	address := func(shown string) string {
		return routeOfConnection(rules, adapter.InboundContext{Inbound: "tproxy-in", Network: N.NetworkTCP, Source: from, Destination: M.ParseSocksaddrHostPort("100.71.70.5", 80), Domain: shown})
	}
	listed := []string{"proxied.example", "www.proxied.example", "one.example", "two.example", "www.two.example", "www1.regex.example", "a.keyword.example", "text.example", "WWW.Text.Example"}
	for _, name := range listed {
		require.Equal(t, "sites-out", fakeIP(name, name), name)
		require.Equal(t, "sites-out", fakeIP(name+".", name), name+".")
		require.Equal(t, "sites-out", address(name), name)
	}
	for _, name := range listed {
		require.Equal(t, "sites-out", address(name+"."), name+".")
	}
	for _, name := range []string{"other.example", "proxied.example.org", "www.one.example", "www.regex.example"} {
		require.Equal(t, "final", address(name), name)
		require.Equal(t, "final", address(name+"."), name+".")
		require.Equal(t, "final", fakeIP(name+".", name), name+".")
	}
}
