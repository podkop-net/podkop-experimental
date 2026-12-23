//go:build with_quic && with_utls

package supervisor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend"
	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/render"

	"github.com/stretchr/testify/require"
)

// Links sing-box refuses: one in every build, one in that of the package podkop-exp.
const (
	badRealityLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.16:443?security=reality&pbk=CANARY0f6d2c&sid=01#Bad"
	vmessLink      = "vmess://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.17:443?type=ws#VM"
	goodLink       = "socks5://203.0.113.15:1080#Good"
)

// leftOutSettings are settings of rules by the name of their one list item, each with its rows, and
// of sources by their name with their links or their outbound JSON.
func leftOutSettings(directory string, sources map[string][]string, rules [][]string) string {
	text := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n\toption yacd_secret_key 'k'\n" +
		"\toption cache_path '" + filepath.Join(directory, "cache.db") + "'\n"
	for _, name := range []string{"own", "spare", "json", "js2"} {
		servers, found := sources[name]
		if !found {
			continue
		}
		text += "\nconfig source '" + name + "'\n\toption label '" + name + "'\n"
		if strings.HasPrefix(servers[0], "{") {
			text += "\toption type 'json'\n\toption outbound_json '" + servers[0] + "'\n"
			continue
		}
		text += "\toption type 'links'\n"
		for _, link := range servers {
			text += "\tlist link '" + link + "'\n"
		}
	}
	for _, rule := range rules {
		text += "\nconfig section '" + rule[0] + "'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains '" + rule[0] + ".lab.example'\n"
		for _, row := range rule[1:] {
			role, source, _ := strings.Cut(row, " ")
			text += "\nconfig member\n\toption section '" + rule[0] + "'\n\toption role '" + role + "'\n\toption source '" + source + "'\n"
		}
	}
	return text
}

// Servers this sing-box refuses are left out, at the boot too: 0.8.28 refused the settings whole
// for one of them, and after a reboot the router went without podkop, every rule past its server.
func TestBootLeavesServersOut(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	write := func(own ...string) {
		text := leftOutSettings(f.directory, map[string][]string{"own": own, "json": {`{"type":"trojan","server":"203.0.113.18","server_port":443,"password":"CANARY5e1b07","transport":{"type":"nonsense"}}`}},
			[][]string{{"one", "server own"}, {"two", "server json"}, {"three", "server json", "fallback direct"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(text), 0o644))
	}
	write(goodLink, badRealityLink, vmessLink)
	result := s.Boot()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	defer s.Stop()
	require.True(t, s.Running())
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	for _, name := range []string{"one", "two", "three"} {
		require.True(t, answer(name+".lab.example"), "the names of the rule %s go to podkop", name)
	}
	codes := func(result Result) map[string]string {
		found := make(map[string]string)
		for _, item := range result.Notices {
			found[item.Section+" "+string(item.Code)] += strings.Join(item.Names, ",") + "|" + strings.Join(item.Args, ",") + ";"
		}
		return found
	}
	left := codes(result)
	require.Contains(t, left["own server_refused"], "Bad|")
	require.Contains(t, left["json server_refused"], "json|")
	require.Contains(t, left, "two rule_left_refused")
	require.Contains(t, left, "three rule_left_direct")
	lost := "4"
	if podkop.Build == "slim" {
		require.Equal(t, "VM|vmess,full;", left["own server_not_in_build"])
		lost = "5"
	}
	require.Contains(t, result.Message, "; left out or changed: "+lost+", see the log")
	require.Equal(t, lost, strconv.Itoa(result.LeftOut))
	encoded, err := json.Marshal(result)
	require.NoError(t, err)
	for _, text := range append(f.lines(), string(encoded)) {
		require.NotContains(t, text, "CANARY")
		require.NotContains(t, text, "b831381d")
	}
	require.Equal(t, 1, strings.Count(strings.Join(f.lines(), "\n"), "the proxy link 2 Bad is left out"), "a line an apply: %v", f.lines())
	first := s.current.instance

	// the same again: nothing is built, and the result still tells it
	again := s.Apply()
	require.True(t, again.OK)
	require.Same(t, first, s.current.instance)
	require.Equal(t, left, codes(again))

	// one more server that is refused, beside those that run: they keep running
	write(goodLink, badRealityLink, vmessLink, strings.Replace(badRealityLink, "#Bad", "#Worse", 1))
	more := s.Apply()
	require.True(t, more.OK, more.Message)
	require.Same(t, first, s.current.instance, "%v", f.lines())
	require.Contains(t, codes(more)["own server_refused"], "Bad,Worse|")

	// a good one with a bad one: sing-box takes the good one while it runs
	write(goodLink, badRealityLink, "socks5://203.0.113.19:1080#New", strings.Replace(badRealityLink, "#Bad", "#Third", 1))
	more = s.Apply()
	require.True(t, more.OK, more.Message)
	require.Same(t, first, s.current.instance, "%v", f.lines())
	require.Contains(t, string(s.current.result.Config), "203.0.113.19")

	// mended: nothing is told any more
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(leftOutSettings(f.directory, map[string][]string{"own": {goodLink}}, [][]string{{"one", "server own"}})), 0o644))
	mended := s.Apply()
	require.True(t, mended.OK)
	require.Empty(t, mended.Notices)
	require.NotContains(t, mended.Message, "left out")
	require.Empty(t, s.refusals.known, "what no setting holds any more is forgotten")
}

// An outbound JSON that is a group is no worse for a bad server beside it: sing-box, asked about it
// alone, does not find the servers it chooses from, and the rule lost it for that. One that did lose
// its server, and names the direct outbound too, does not go out directly.
func TestBootKeepsGroup(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	boot := func(own string, group string) (Result, string) {
		text := leftOutSettings(f.directory, map[string][]string{"own": {own}, "json": {group}, "spare": {goodLink}},
			[][]string{{"one", "server own"}, {"two", "server json", "fallback direct"}, {"three", "server json"}, {"four", "server spare"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(text), 0o644))
		result := s.Boot()
		require.True(t, result.OK, "%s %v", result.Message, f.lines())
		config := string(s.current.result.Config)
		s.Stop()
		return result, config
	}
	for _, group := range []string{`{"type":"selector","outbounds":["spare","direct-out"]}`, `{"type":"urltest","outbounds":["spare"]}`} {
		result, config := boot(badRealityLink, group)
		require.Equal(t, 2, result.LeftOut, "the bad link and the rule it was the server of: %v", result.Notices)
		require.Contains(t, config, `"tag": "json"`, group)
		for _, item := range result.Notices {
			require.NotEqual(t, "json", item.Section, "%v", item)
		}
	}
	// a link no decoder reads: sing-box is not asked about it
	result, config := boot("vless://nothing", `{"type":"selector","outbounds":["own","direct-out"],"default":"own"}`)
	require.NotContains(t, config, `"tag": "json"`)
	found := make(map[string]notice.Code)
	for _, item := range result.Notices {
		found[item.Section] = item.Code
	}
	require.Equal(t, map[string]notice.Code{"own": notice.ServerRefused, "one": notice.RuleLeftRefused, "json": notice.ServerThroughLeftOut, "two": notice.RuleLeftDirect, "three": notice.RuleLeftRefused}, found)
}

// refusedServers is the error of the check of a configuration for servers of it.
func refusedServers(servers ...render.RefusedServer) error { return &render.Refused{Servers: servers} }

// sing-box is asked again only about what may have changed: a link it refused stays refused, an
// outbound JSON refused for the configuration around it is tried again with other settings.
func TestFakeRefusalsKept(t *testing.T) {
	s, fake, _, _ := fakeFixture(t)
	directory := filepath.Dir(s.options.SettingsPath)
	const outbound = `{"type":"socks","server":"203.0.113.20","server_port":1080,"domain_resolver":"none"}`
	write := func(more string, own ...string) {
		text := leftOutSettings(directory, map[string][]string{"own": own, "json": {outbound}}, [][]string{{"one", "server own", "server json"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(text, "\toption yacd", more+"\toption yacd", 1)), 0o644))
	}
	fake.refuse["203.0.113.16"] = refusedServers(render.RefusedServer{Use: plan.Link{Section: "one", Source: "own", Tag: "own: Bad", Text: badRealityLink}, Err: errors.New("bad key"), Alone: true})
	write("", goodLink, badRealityLink)
	result := s.Boot()
	require.True(t, result.OK, result.Message)
	require.Equal(t, 2, fake.checked, "refused, and taken without it")
	require.Len(t, fake.built, 1)
	require.NotContains(t, string(fake.built[0].config), "203.0.113.16")
	require.Equal(t, []notice.Item{{Code: notice.ServerRefused, Section: "own", Field: "link", Names: []string{"Bad"}, Rows: []int{2}, Count: 1, Args: []string{"bad key"}}}, result.Notices)

	// other settings: the link is left out before sing-box is asked
	write("\toption dns_rewrite_ttl '61'\n", goodLink, badRealityLink)
	require.True(t, s.Apply().OK)
	require.Equal(t, 3, fake.checked)

	// the JSON refused in this configuration alone
	fake.refuse["203.0.113.20"] = refusedServers(render.RefusedServer{Use: plan.Link{Section: "one", Source: "json", Tag: "json"}, Err: errors.New("no such server"), Outbound: []byte(outbound)})
	write("\toption dns_rewrite_ttl '62'\n", goodLink, badRealityLink)
	result = s.Apply()
	require.True(t, result.OK, result.Message)
	require.Equal(t, 5, fake.checked)
	require.Equal(t, 2, notice.Lost(s.notices))
	require.True(t, s.Apply().OK)
	require.Equal(t, 5, fake.checked, "the same settings: the same without a question")
	delete(fake.refuse, "203.0.113.20")
	write("\toption dns_rewrite_ttl '63'\n", goodLink, badRealityLink)
	result = s.Apply()
	require.True(t, result.OK, result.Message)
	require.Equal(t, 6, fake.checked)
	require.Contains(t, string(fake.built[len(fake.built)-1].config), "203.0.113.20", "other settings: asked about again")
	require.Len(t, result.Notices, 1)

	// refused, and no server is to blame: the settings are refused as before
	fake.refuse[`"rewrite_ttl": 64`] = errors.New("no such thing")
	write("\toption dns_rewrite_ttl '64'\n", goodLink, badRealityLink)
	result = s.Apply()
	require.False(t, result.OK)
	require.Contains(t, result.Message, "nothing is changed")
	// and a check that names the same servers again and again ends
	fake.refuse[`"rewrite_ttl": 65`] = refusedServers(render.RefusedServer{Use: plan.Link{Section: "one", Source: "own", Tag: "own: Good", Text: badRealityLink}, Err: errors.New("bad key"), Alone: true})
	write("\toption dns_rewrite_ttl '65'\n", goodLink, badRealityLink)
	require.False(t, s.Apply().OK)
	s.Stop()
}

// A Tor outbound the user permitted (tor_unrestricted) stays when sing-box refuses the configuration
// for another server: every outbound JSON is built alone then, and is to be built with the setting.
// The Tor outbound that is refused for something else stays left out with it, and comes back mended.
func TestFakePermittedTorBesideRefused(t *testing.T) {
	if podkop.Build == "slim" {
		t.Skip("this build has no Tor")
	}
	// the program is looked for on the PATH and not started: no sing-box starts here (fakeEngine)
	programs := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(programs, "tor"), nil, 0o755))
	t.Setenv("PATH", programs)
	s, fake, _, _ := fakeFixture(t)
	fake.sound = func(config []byte, links []plan.Link) error {
		_, err := render.Check(config, links)
		return err
	}
	directory := filepath.Dir(s.options.SettingsPath)
	write := func(outbound string, more string) {
		text := leftOutSettings(directory, map[string][]string{"own": {goodLink, badRealityLink}, "json": {outbound}}, [][]string{{"one", "server own"}, {"two", "server json"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(text, "\toption yacd", "\toption tor_unrestricted '1'\n"+more+"\toption yacd", 1)), 0o644))
	}
	sections := func(result Result) (sections []string) {
		require.True(t, result.OK, result.Message)
		for _, item := range result.Notices {
			sections = append(sections, item.Section+" "+string(item.Code))
		}
		return sections
	}
	write(`{"type":"tor","extra_args":["--quiet"]}`, "")
	require.Equal(t, []string{"own server_refused"}, sections(s.Boot()))
	require.Contains(t, string(fake.built[0].config), `"--quiet"`)
	require.NotContains(t, string(fake.built[0].config), "203.0.113.16")

	fake.swapRefused = []string{"no_such_option"}
	write(`{"type":"tor","extra_args":["--quiet"],"no_such_option":1}`, "")
	require.ElementsMatch(t, []string{"own server_refused", "json server_refused", "two rule_left_refused"}, sections(s.Apply()))
	write(`{"type":"tor","extra_args":["--quiet"],"data_directory":"/tmp/x"}`, "\toption dns_rewrite_ttl '61'\n")
	require.Equal(t, []string{"own server_refused"}, sections(s.Apply()))
	s.Stop()
}

// What the conversion of older settings changed is in the result until the user saves the rules.
func TestFakeConvertedChoice(t *testing.T) {
	s, _, _, _ := fakeFixture(t)
	directory := filepath.Dir(s.options.SettingsPath)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte("config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n\toption cache_path '"+filepath.Join(directory, "cache.db")+"'\n"+
		"\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'selector'\n\tlist selector_proxy_links 'socks5://203.0.113.15:1080#A'\n\tlist selector_proxy_links 'socks5://203.0.113.16:1080#B'\n"+
		"\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n"), 0o644))
	result := s.Boot()
	require.True(t, result.OK, result.Message)
	require.Equal(t, []notice.Item{{Code: notice.ConvertedChoice, Note: true, Section: "main", Count: 1}}, result.Notices)
	require.NotContains(t, result.Message, "left out", "nothing is lost of the settings of now")
	require.Equal(t, result.Notices, s.Apply().Notices)
	content, err := os.ReadFile(s.options.SettingsPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(string(content), "one.lab.example", "two.lab.example", 1)), 0o644))
	result = s.Apply()
	require.Equal(t, api.OutcomeApplied, result.Code)
	require.Empty(t, result.Notices)
	s.Stop()
}
