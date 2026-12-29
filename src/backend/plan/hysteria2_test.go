package plan

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// oldMode is the setting that takes the Hysteria2 servers back to the way of before 0.8.30.
const oldMode = "\toption hysteria2_old_mode '1'\n"

// hysteria2Modes are the io_mode of the Hysteria2 servers of a configuration by their tags, "" for
// none; a server of another type that has the option fails the test, as sing-box refuses it there.
func hysteria2Modes(t *testing.T, result *Result) map[string]string {
	t.Helper()
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	modes := make(map[string]string)
	for _, outbound := range config.Outbounds {
		tag := outbound["tag"].(string)
		mode, has := outbound["io_mode"]
		if outbound["type"] != "hysteria2" {
			require.False(t, has, "%s of the type %s has io_mode", tag, outbound["type"])
			continue
		}
		modes[tag], _ = mode.(string)
	}
	return modes
}

// The data of every Hysteria2 server is moved by one goroutine of sing-box, whichever way the server
// comes into the configuration: a link, one of several, a subscription, an outbound JSON; reached
// directly, through an interface, through a source of one server or of several; as a server, a fallback
// row, one of the servers of all fallbacks, for a rule with check URLs of its own, and only as the
// relay of a treatment. Hysteria 1 and TUIC have no such option. The setting takes them all back, an
// outbound JSON that says io_mode itself keeps what it says, and nothing else of the configuration nor
// the identity of a server (its treatment, its place on the page) depends on it.
func TestExitHysteria2Mode(t *testing.T) {
	t.Parallel()
	links := func(name string, more string, links ...string) string {
		text := "\nconfig source '" + name + "'\n\toption type 'links'\n\toption label '" + name + "'\n" + more
		for _, link := range links {
			text += "\tlist link '" + link + "'\n"
		}
		return text
	}
	outbound := func(name string, content string) string {
		return "\nconfig source '" + name + "'\n\toption type 'json'\n\toption label '" + name + "'\n\toption outbound_json '" + content + "'\n"
	}
	sources := links("one", "", "hy2://p@one.example:443#One") +
		links("many", "", "hy2://p@a.example:443#A", "vless://u@b.example:443#B", "hy2://p@c.example:443#C") +
		// the hello cut of a source does not act on QUIC, and leaves the server as it is
		links("cut", "\toption hello_cut '1'\n", "hy2://p@cut.example:443?security=tls#Cut") +
		links("spare", "", "hy2://p@r1.example:443#R1", "hy2://p@r2.example:443#R2") +
		"\nconfig source 'sub'\n\toption type 'subscription'\n\toption label 'sub'\n\toption url 'https://sub.example/s'\n" +
		outbound("js", `{"type":"hysteria2","server":"js.example","server_port":443,"password":"p","tls":{"enabled":true}}`) +
		outbound("own", `{"type":"hysteria2","server":"own.example","server_port":443,"password":"p","io_mode":"batch","tls":{"enabled":true}}`) +
		outbound("hy1", `{"type":"hysteria","server":"hy1.example","server_port":443,"up_mbps":10,"down_mbps":10,"tls":{"enabled":true}}`) +
		outbound("tuic", `{"type":"tuic","server":"tuic.example","server_port":443,"uuid":"u","tls":{"enabled":true}}`) +
		"\nconfig source 'wan2'\n\toption type 'interface'\n\toption label 'wan2'\n\toption interface 'wan2'\n"
	servers := map[string][]SubscriptionServer{"sub": {
		{Name: "S1", Link: "hy2://p@s1.example:443#S1"}, {Name: "S1", Link: "hy2://p@s2.example:443#S1"}, {Name: "V", Link: "vless://u@v.example:443#V"}}}
	rules := ruleText("first", row("server", "one"), row("server", "many"), row("server", "cut"), row("server", "js"), row("server", "own"), row("server", "hy1"), row("server", "tuic")) +
		ruleText("chain", row("server", "one", "via many"), row("server", "js", "via wan2"), row("server", "own", "via one"), row("server", "many", "via tuic")) +
		ruleText("order", row("server", "tuic"), row("fallback", "sub"), row("fallback", "js", "via hy1")) +
		withOptions(ruleText("pool", row("server", "tuic"), row("fallback", "one"), row("fallback", "sub", "via wan2")), "fallback_choice fastest") +
		withOptions(ruleText("checked", row("server", "one"), row("server", "sub")), "check_url https://check.example/")
	plain, err := buildRules(t, oldMode+sources+rules, servers)
	require.NoError(t, err)
	// B goes through R1 for a treatment alone: no rule has the source "spare"
	spare, err := buildRules(t, sources+ruleText("x", row("server", "spare")), servers)
	require.NoError(t, err)
	cured, relay := plain.Tags.Outbounds["many: B"].StableHash, spare.Tags.Outbounds["spare: R1"].StableHash
	require.NotEmpty(t, cured, "%v", plain.Tags.Outbounds)
	require.NotEmpty(t, relay, "%v", spare.Tags.Outbounds)
	cure := "\nconfig cure\n\toption hash '" + cured + "'\n\toption kind 'detour'\n\toption through 'spare'\n\toption relay '" + relay + "'\n"

	result, err := buildRules(t, sources+rules+cure, servers)
	require.NoError(t, err)
	require.Equal(t, "spare: R1", outboundOf(t, result, "many: B")["detour"])
	modes := hysteria2Modes(t, result)
	want := make(map[string]string)
	for _, tag := range []string{"one", "many: A", "many: C", "cut", "js", "spare: R1", "sub: S1", "sub: S1 #2",
		"one via many", "js via wan2", "many: A via tuic", "many: C via tuic", "js via hy1", "sub: S1 via wan2", "sub: S1 #2 via wan2",
		"one for checked", "sub: S1 for checked", "sub: S1 #2 for checked"} {
		want[tag] = "one"
	}
	want["own"], want["own via one"] = "batch", "batch"
	require.Equal(t, want, modes)
	require.Contains(t, result.Tags.Outbounds, "hy1")
	require.Contains(t, result.Tags.Outbounds, "tuic")

	before, err := buildRules(t, oldMode+sources+rules+cure, servers)
	require.NoError(t, err)
	for tag := range want {
		want[tag] = ""
	}
	want["own"], want["own via one"] = "batch", "batch"
	require.Equal(t, want, hysteria2Modes(t, before))
	require.Equal(t, before.Tags, result.Tags, "the tags and the identities of the servers")
	require.Equal(t, before.Warnings, result.Warnings)
	require.Equal(t, before.Notices, result.Notices)
	require.JSONEq(t, string(withoutIOMode(t, before)), string(withoutIOMode(t, result)), "the rest of the configuration")

	// what a file may hold in place of 0 and 1 is read as of every switch
	for value, one := range map[string]string{"0": "one", "": "one", "maybe": "one", "off": "one", "yes": "", "on": ""} {
		result, err := buildRules(t, "\toption hysteria2_old_mode '"+value+"'\n"+sources+ruleText("x", row("server", "one")), nil)
		require.NoError(t, err)
		require.Equal(t, map[string]string{"one": one}, hysteria2Modes(t, result), "%q", value)
	}
}

// withoutIOMode is the configuration without the option io_mode of its outbounds.
func withoutIOMode(t *testing.T, result *Result) []byte {
	t.Helper()
	var config map[string]any
	require.NoError(t, json.Unmarshal(result.Config, &config))
	for _, outbound := range config["outbounds"].([]any) {
		delete(outbound.(map[string]any), "io_mode")
	}
	content, err := json.Marshal(config)
	require.NoError(t, err)
	return content
}
