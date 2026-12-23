package plan

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

const exitHead = "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n"

// outTag is the TagOf of a tag with its content hash cleared: the label tests compare the routing
// identity (rule, source, server, via) and not the per-server StableHash, which has its own check.
func outTag(result *Result, tag string) TagOf {
	t := result.Tags.Outbounds[tag]
	t.StableHash = ""
	return t
}

// tlsOf finds the tls object of the outbound a tag names in a built configuration.
func tlsOf(t *testing.T, result *Result, tag string) map[string]any {
	t.Helper()
	tls, _ := outboundOf(t, result, tag)["tls"].(map[string]any)
	return tls
}

func outboundOf(t *testing.T, result *Result, tag string) map[string]any {
	t.Helper()
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	for _, outbound := range config.Outbounds {
		if outbound["tag"] == tag {
			return outbound
		}
	}
	t.Fatalf("no outbound tagged %q", tag)
	return nil
}

// TestExitCure applies a cure to the server its stable hash names: spoof and record_fragment
// each land on the server's tls; a kind this build does not know is left out; a cure of
// no server is a no-op.
func TestExitCure(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		ruleText("link", row("server", "own"))
	// the first build tells the stable hash of the server, which keys its cure
	result, err := buildRules(t, base, nil)
	require.NoError(t, err)
	hash := result.Tags.Outbounds["Own"].StableHash
	require.Len(t, hash, 24)
	cure := func(kind, sni string) string {
		text := "\nconfig cure\n\toption hash '" + hash + "'\n\toption kind '" + kind + "'\n"
		if sni != "" {
			text += "\toption sni '" + sni + "'\n"
		}
		return text
	}

	result, err = buildRules(t, base+cure("spoof", "packagist.org"), nil)
	require.NoError(t, err)
	require.Equal(t, "packagist.org", tlsOf(t, result, "Own")["spoof"])

	result, err = buildRules(t, base+cure("record_fragment", ""), nil)
	require.NoError(t, err)
	require.Equal(t, true, tlsOf(t, result, "Own")["record_fragment"])

	result, err = buildRules(t, base+cure("hello_cut", ""), nil)
	require.NoError(t, err)
	require.JSONEq(t, model.HelloCutMask, finalMaskOf(t, result, "Own"))

	// a mask the engine would refuse (the server's own name, or no host name) is left off: the
	// build does not fail for a row written by hand
	for _, bad := range []string{"a.example", "not a name"} {
		result, err = buildRules(t, base+cure("spoof", bad), nil)
		require.NoError(t, err, bad)
		require.Nil(t, tlsOf(t, result, "Own")["spoof"], bad)
	}

	// a kind this build does not know (oob of the hand-over builds) is skipped, not an error
	result, err = buildRules(t, base+cure("oob", ""), nil)
	require.NoError(t, err)
	require.Nil(t, tlsOf(t, result, "Own")["oob"])

	// a cure whose hash names no server does nothing, and is not an error
	result, err = buildRules(t, base+"\nconfig cure\n\toption hash '000000000000000000000000'\n\toption kind 'spoof'\n\toption sni 'x.example'\n", nil)
	require.NoError(t, err)
	require.Nil(t, tlsOf(t, result, "Own")["spoof"])
}

// A spoof on a server whose hello carries no host name (addressed by IP with no server_name) is left
// off with a warning, and so is a treatment sing-box refuses although the plan lets it through
// (Options.CheckOutbound): the server is kept without it, and the configuration is not refused
// (F10). A server sing-box refuses with its treatment and without keeps it: the check of the
// configuration tells why.
func TestExitTreatmentSingBoxRefuses(t *testing.T) {
	t.Parallel()
	build := func(settings string, check func([]byte) error) *Result {
		parsed, err := uci.Parse([]byte(exitHead + settings))
		require.NoError(t, err)
		config, err := model.Load(parsed)
		require.NoError(t, err)
		result, err := Build(config, Facts{}, Options{DecodeLink: decodeTestLink, CheckOutbound: check})
		require.NoError(t, err)
		return result
	}
	cureOf := func(result *Result, kind, sni string) string {
		text := "\nconfig cure\n\toption hash '" + result.Tags.Outbounds["Own"].StableHash + "'\n\toption kind '" + kind + "'\n"
		if sni != "" {
			text += "\toption sni '" + sni + "'\n"
		}
		return text
	}
	byIP := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@192.0.2.10:443?security=tls&sni=-#Own'\n" + ruleText("link", row("server", "own"))
	result := build(byIP+cureOf(build(byIP, nil), "spoof", "packagist.org"), nil)
	require.Nil(t, tlsOf(t, result, "Own")["spoof"])
	require.Contains(t, result.Warnings, `server Own: the mask "packagist.org" cannot be used: the server's TLS has no host name to replace: its SNI would be the IP address 192.0.2.10; the treatment is left off`)
	// with a host name the same server takes it
	byName := strings.Replace(byIP, "192.0.2.10", "own.example", 1)
	result = build(byName+cureOf(build(byName, nil), "spoof", "packagist.org"), nil)
	require.Equal(t, "packagist.org", tlsOf(t, result, "Own")["spoof"])

	refusing := func(outbound []byte) error {
		if strings.Contains(string(outbound), `"record_fragment"`) {
			return errors.New("record_fragment is not supported")
		}
		return nil
	}
	treated := byName + cureOf(build(byName, nil), "record_fragment", "")
	result = build(treated, refusing)
	require.Nil(t, tlsOf(t, result, "Own")["record_fragment"])
	require.Contains(t, result.Warnings, "server Own: sing-box refuses its treatment (record_fragment is not supported); it is left off")
	result = build(treated, func([]byte) error { return errors.New("refused either way") })
	require.Equal(t, true, tlsOf(t, result, "Own")["record_fragment"])
	result = build(treated, func(outbound []byte) error {
		require.NotContains(t, string(outbound), `"detour"`, "an outbound is checked alone")
		return nil
	})
	require.Equal(t, true, tlsOf(t, result, "Own")["record_fragment"])
}

// A Tor outbound starts its program (executable_path, or tor on the PATH) within the start of
// sing-box, which dies without it, every rule with it; the check of the configuration takes it
// (lab/r34/n/c3tor.sh). The server of an outbound JSON of Tor whose program the router does not
// have (Options.LookPath) is left out with a warning: its rule goes by its other servers, a rule
// with no other one has its connections refused, and the other rules run. A build without Tor
// refuses the outbound alone (Options.CheckOutbound): it is kept, and the check of the
// configuration names the package that has it. Without the lookup nothing is looked for.
func TestTorWithoutItsProgram(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		"\nconfig source 'onion'\n\toption type 'json'\n\toption label 'Onion'\n\toption outbound_json '{\"type\": \"tor\"}'\n" +
		"\nconfig source 'mine'\n\toption type 'json'\n\toption label 'Mine'\n\toption outbound_json '{\"type\": \"tor\", \"executable_path\": \"/opt/tor/bin/tor\"}'\n" +
		ruleText("both", row("server", "own"), row("server", "onion")) + ruleText("dark", row("server", "mine")) + ruleText("plain", row("server", "own"))
	build := func(lookPath func(string) (string, error), check func([]byte) error) *Result {
		parsed, err := uci.Parse([]byte(exitHead + settings))
		require.NoError(t, err)
		config, err := model.Load(parsed)
		require.NoError(t, err)
		result, err := Build(config, Facts{}, Options{DecodeLink: decodeTestLink, LookPath: lookPath, CheckOutbound: check})
		require.NoError(t, err)
		return result
	}
	tors := func(result *Result) []string {
		_, outbounds := outboundsOf(t, result)
		var tags []string
		for tag, outbound := range outbounds {
			if outbound.Type == "tor" {
				tags = append(tags, tag)
			}
		}
		slices.Sort(tags)
		return tags
	}
	var looked []string
	missing := func(file string) (string, error) {
		looked = append(looked, file)
		return "", errors.New("executable file not found in $PATH")
	}
	found := func(file string) (string, error) { return "/usr/bin/tor", nil }
	takes := func([]byte) error { return nil }
	var checked []string
	refuses := func(outbound []byte) error {
		checked = append(checked, string(outbound))
		return errors.New("tor outbound is not included in this build")
	}

	require.Equal(t, []string{"Mine", "Onion"}, tors(build(nil, takes)), "nothing is looked for")
	require.Equal(t, []string{"Mine", "Onion"}, tors(build(found, takes)), "the router has the program")

	result := build(missing, takes)
	require.Empty(t, tors(result))
	require.ElementsMatch(t, []string{"tor", "/opt/tor/bin/tor"}, looked)
	require.Contains(t, result.Warnings, "the source Onion (onion): its Tor outbound starts the program tor, which this router does not have "+
		"(the package tor: opkg install tor, or apk add tor): the source has no server until the settings are applied with it")
	require.Contains(t, result.Warnings, "the source Mine (mine): its Tor outbound starts the program /opt/tor/bin/tor (executable_path), "+
		"which this router does not have: the source has no server until the settings are applied with it")
	require.Contains(t, result.Warnings, "rule dark: its sources name no server now: its connections are refused")
	require.NotContains(t, string(result.Config), `"Onion"`)
	require.NotContains(t, string(result.Config), `"Mine"`)
	for _, link := range result.Links {
		require.NotContains(t, []string{"Onion", "Mine"}, link.Tag)
	}
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"Own"}, outbounds["both-out"].Outbounds, "the rule goes by its other server")
	require.Equal(t, []string{"Own"}, outbounds["plain-out"].Outbounds)

	looked = nil
	result = build(missing, refuses)
	require.Equal(t, []string{"Mine", "Onion"}, tors(result), "the check of the configuration tells what the build leaves out")
	require.Len(t, checked, 2, "each outbound is checked once")
	require.Contains(t, checked, `{"type":"tor","tag":"Onion"}`, "the outbound is checked alone")
}

// A Tor outbound sing-box does not permit (it may start another program than tor) refuses the whole
// configuration: the source has no server instead, told once with the setting that permits it, a
// rule goes by its other servers or by its fallback, and one that has none is closed. With the
// setting the outbound is there and the configuration says so; without it the configuration says
// nothing (an engine before r35 does not know the option).
func TestTorRestricted(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		"\nconfig source 'quiet'\n\toption type 'json'\n\toption label 'Quiet'\n\toption outbound_json '{\"type\": \"tor\", \"extra_args\": [\"--quiet\"]}'\n" +
		"\nconfig source 'onion'\n\toption type 'json'\n\toption label 'Onion'\n\toption outbound_json '{\"type\": \"tor\"}'\n" +
		ruleText("both", row("server", "own"), row("server", "quiet")) + ruleText("dark", row("server", "quiet")) +
		ruleText("back", row("server", "quiet"), row("fallback", "own")) + ruleText("tor", row("server", "onion")) + ruleText("plain", row("server", "own"))
	var asked []string
	restricted := func(outbound []byte) string {
		asked = append(asked, string(outbound))
		if strings.Contains(string(outbound), "extra_args") {
			return "extra_args: arguments for tor"
		}
		return ""
	}
	build := func(option string) *Result {
		parsed, err := uci.Parse([]byte(exitHead + option + settings))
		require.NoError(t, err)
		config, err := model.Load(parsed)
		require.NoError(t, err)
		result, err := Build(config, Facts{}, Options{DecodeLink: decodeTestLink, TorRestricted: restricted})
		require.NoError(t, err)
		return result
	}
	const told = "the source Quiet (quiet): its Tor outbound may start another program than tor or open tor to others (extra_args: arguments for tor): the source has no server. " +
		"The setting tor_unrestricted '1' permits it: only for an outbound you trust, podkop runs as root"

	result := build("")
	_, outbounds := outboundsOf(t, result)
	require.NotContains(t, outbounds, "Quiet")
	require.Contains(t, outbounds, "Onion")
	notRestricted := func(one notice.Notice) bool { return one.Code != notice.TorRestricted }
	require.Equal(t, []notice.Notice{{Code: notice.TorRestricted, Section: "quiet", Field: "outbound_json", Args: []string{"extra_args: arguments for tor"}}}, slices.DeleteFunc(slices.Clone(result.Notices), notRestricted))
	require.Contains(t, result.Notices, notice.Notice{Code: notice.RuleLeftRefused, Section: "dark", Field: notice.FieldServers})
	require.Equal(t, 1, strings.Count(strings.Join(result.Warnings, "\n"), told))
	require.Contains(t, result.Warnings, "rule dark: its sources name no server now: its connections are refused")
	require.Equal(t, []string{"Own"}, outbounds["both-out"].Outbounds)
	require.Equal(t, []string{"block"}, outbounds["dark-out"].Outbounds, "the rule is closed, its traffic does not go directly")
	require.Equal(t, []string{"Own"}, outbounds["plain-out"].Outbounds)
	require.Contains(t, string(result.Config), `"Own"`)
	require.NotContains(t, string(result.Config), "tor_unrestricted")
	require.ElementsMatch(t, []string{`{"type":"tor","extra_args":["--quiet"],"tag":"Quiet"}`, `{"type":"tor","tag":"Onion"}`}, asked, "each outbound alone, once, and no other type")

	asked = nil
	result = build("\toption tor_unrestricted '1'\n")
	_, outbounds = outboundsOf(t, result)
	require.Contains(t, outbounds, "Quiet")
	require.Empty(t, result.Notices)
	require.Empty(t, asked)
	require.NotContains(t, strings.Join(result.Warnings, "\n"), "tor_unrestricted")
	var document struct {
		Experimental struct {
			TorUnrestricted bool `json:"tor_unrestricted"`
		} `json:"experimental"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &document))
	require.True(t, document.Experimental.TorUnrestricted)
	require.NotContains(t, string(build("\toption tor_unrestricted '0'\n").Config), "tor_unrestricted")
}

// finalMaskOf is the finalmask of the outbound a tag names, as JSON ("" when it has none).
func finalMaskOf(t *testing.T, result *Result, tag string) string {
	t.Helper()
	var config struct {
		Outbounds []map[string]json.RawMessage `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	var tags []string
	for _, outbound := range config.Outbounds {
		var name string
		require.NoError(t, json.Unmarshal(outbound["tag"], &name))
		if name == tag {
			return string(outbound["finalmask"])
		}
		tags = append(tags, name)
	}
	t.Fatalf("no outbound tagged %q of %q", tag, tags)
	return ""
}

// TestExitHelloCut puts the hello cut on what it acts on: the cut of a source reaches its servers
// with TLS over TCP reached directly, not one with a finalmask of its own (the provider's), a QUIC
// one, one with a treatment of its own, or a use through another source (an interface too: the
// masks are the server's own dialer's); the cure of one server replaces a finalmask of its own, and
// one reached another way is left off with a warning.
func TestExitHelloCut(t *testing.T) {
	t.Parallel()
	own := `{"type":"vless","server":"b.example","server_port":443,"uuid":"c0ffee00-0000-4000-8000-000000000001",` +
		`"tls":{"enabled":true,"server_name":"b.example"},"finalmask":{"tcp":[{"type":"fragment","packets":"tlshello","length":"10-20"}]}}`
	sources := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n\toption hello_cut '1'\n" +
		"\tlist link 'vless://u@a.example:443?security=tls#A'\n" +
		"\tlist link 'hy2://p@c.example:443?security=tls#C'\n" +
		"\tlist link 'vless://u@d.example:443?security=tls#D'\n" +
		"\nconfig source 'js'\n\toption type 'json'\n\toption label 'js'\n\toption hello_cut '1'\n\toption outbound_json '" + own + "'\n" +
		"\nconfig source 'wan2'\n\toption type 'interface'\n\toption interface 'wan2'\n"
	rules := ruleText("link", row("server", "own"), row("server", "js")) + ruleText("viaif", row("server", "own", "via wan2"))
	result, err := buildRules(t, sources+rules, nil)
	require.NoError(t, err)
	jsTag := ""
	for tag, of := range result.Tags.Outbounds {
		if of.Source == "js" && of.Via == "" {
			jsTag = tag
		}
	}
	require.NotEmpty(t, jsTag)
	require.JSONEq(t, model.HelloCutMask, finalMaskOf(t, result, "own: A"))
	require.JSONEq(t, model.HelloCutMask, finalMaskOf(t, result, "own: D"))
	require.NotContains(t, finalMaskOf(t, result, jsTag), "1-1", "the server's own mask is kept")
	require.Contains(t, finalMaskOf(t, result, jsTag), "10-20")
	require.Equal(t, "", finalMaskOf(t, result, "own: C"), "QUIC")
	viaTag := "own: A via wan2"
	require.Equal(t, "wan2", result.Tags.Outbounds[viaTag].Via)
	require.Equal(t, "", finalMaskOf(t, result, viaTag), "through an interface the masks would not act")

	// a treatment of its own wins over the cut of the source; the cure of the JSON server replaces
	// its own mask
	d, b := result.Tags.Outbounds["own: D"].StableHash, result.Tags.Outbounds[jsTag].StableHash
	cures := "\nconfig cure\n\toption hash '" + d + "'\n\toption kind 'record_fragment'\n" +
		"\nconfig cure\n\toption hash '" + b + "'\n\toption kind 'hello_cut'\n"
	result, err = buildRules(t, sources+rules+cures, nil)
	require.NoError(t, err)
	require.Equal(t, "", finalMaskOf(t, result, "own: D"))
	require.Equal(t, true, tlsOf(t, result, "own: D")["record_fragment"])
	require.JSONEq(t, model.HelloCutMask, finalMaskOf(t, result, jsTag))

	// the cure of one server reached through the interface is left off, with a warning
	viaHash := result.Tags.Outbounds[viaTag].StableHash
	viaCure := "\nconfig cure\n\toption hash '" + viaHash + "'\n\toption via 'wan2'\n\toption kind 'hello_cut'\n"
	result, err = buildRules(t, strings.ReplaceAll(sources, "\toption hello_cut '1'\n", "")+rules+viaCure, nil)
	require.NoError(t, err)
	require.Equal(t, "", finalMaskOf(t, result, viaTag))
	require.Equal(t, "", finalMaskOf(t, result, "own: A"), "no cut without the switch")
	require.Contains(t, strings.Join(result.Warnings, "\n"), "acts only on a server reached directly")
}

// TestExitCureDetour connects a server through the servers of another source when its detour cure
// says so: its tag and identity stay; a detour back from the relay is left off (no loop), and so is
// one through the server's own source.
func TestExitCureDetour(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		"\nconfig source 'relay'\n\toption type 'links'\n\tlist link 'vless://u@relay.example:443?security=reality#Relay'\n" +
		ruleText("link", row("server", "own"))
	result, err := buildRules(t, base, nil)
	require.NoError(t, err)
	own := result.Tags.Outbounds["Own"].StableHash
	require.Len(t, own, 24)
	before := outTag(result, "Own")
	detour := func(hash, through string) string {
		return "\nconfig cure\n\toption hash '" + hash + "'\n\toption kind 'detour'\n\toption through '" + through + "'\n"
	}

	result, err = buildRules(t, base+detour(own, "relay"), nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, "Relay", outbounds["Own"].Detour, "the server goes through the relay source")
	require.Empty(t, outbounds["Relay"].Detour)
	require.Equal(t, before, outTag(result, "Own"), "its tag and identity stay")
	require.Equal(t, own, result.Tags.Outbounds["Own"].StableHash)

	// the relay treated to go back through own: it is no way of a treatment, the only server of
	// relay, so neither goes through the other (no loop), as a relay detoured itself is not taken
	// by a treatment that names it (TestExitCureRelay)
	relayHash := result.Tags.Outbounds["Relay"].StableHash
	result, err = buildRules(t, base+detour(own, "relay")+detour(relayHash, "own"), nil)
	require.NoError(t, err)
	_, outbounds = outboundsOf(t, result)
	require.Empty(t, outbounds["Own"].Detour)
	require.Empty(t, outbounds["Relay"].Detour, "no loop")
	require.Contains(t, strings.Join(result.Warnings, "\n"), "is connected through another one by a treatment of its own")

	// through its own source: left off
	result, err = buildRules(t, base+detour(own, "own"), nil)
	require.NoError(t, err)
	_, outbounds = outboundsOf(t, result)
	require.Empty(t, outbounds["Own"].Detour)
}

// TestExitCureRelay connects a server through the one server its detour cure names (relay): of
// its own source (one subscription), or of a source no rule uses, which is put in once. A relay
// that is gone, is the server itself, or is detoured by a treatment of its own leaves the
// treatment off.
func TestExitCureRelay(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'sub'\n\toption type 'links'\n" +
		"\tlist link 'vless://u@us.example:443?security=reality#US'\n" +
		"\tlist link 'vless://u@de.example:443?security=reality#DE'\n" +
		"\tlist link 'vless://u@ee.example:443?security=reality#EE'\n" +
		"\nconfig source 'other'\n\toption type 'links'\n\tlist link 'vless://u@fi.example:443?security=reality#FI'\n" +
		ruleText("link", row("server", "sub"))
	result, err := buildRules(t, base, nil)
	require.NoError(t, err)
	tagOf := func(result *Result, host string) string {
		for tag, info := range result.Tags.Outbounds {
			if info.Source != "" && strings.Contains(tag, host) && info.Via == "" {
				return tag
			}
		}
		t.Fatalf("no tag of %s in %v", host, result.Tags.Outbounds)
		return ""
	}
	us, de, ee := tagOf(result, "US"), tagOf(result, "DE"), tagOf(result, "EE")
	hash := func(tag string) string { return result.Tags.Outbounds[tag].StableHash }
	usHash, deHash := hash(us), hash(de)
	relay := func(hash, through, relay string) string {
		return "\nconfig cure\n\toption hash '" + hash + "'\n\toption kind 'detour'\n\toption through '" + through + "'\n\toption relay '" + relay + "'\n"
	}

	// the report's case: US through DE, a server of its own source
	got, err := buildRules(t, base+relay(usHash, "sub", deHash), nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, got)
	require.Equal(t, de, outbounds[us].Detour, "US goes through DE")
	require.Empty(t, outbounds[de].Detour, "DE goes directly")
	require.Empty(t, outbounds[ee].Detour)
	require.Equal(t, usHash, got.Tags.Outbounds[us].StableHash, "the identity of US stays")
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(got.Config, &config))
	count := 0
	for _, outbound := range config.Outbounds {
		if outbound["tag"] == de {
			count++
		}
	}
	require.Equal(t, 1, count, "DE is in once, the same outbound for the rule and for the treatment")

	// a relay of a source no rule uses: put in once, directly
	fiHash := ""
	withFI, err := buildRules(t, base+ruleText("fi", row("server", "other")), nil)
	require.NoError(t, err)
	fiHash = withFI.Tags.Outbounds[tagOf(withFI, "FI")].StableHash
	got, err = buildRules(t, base+relay(usHash, "other", fiHash), nil)
	require.NoError(t, err)
	_, outbounds = outboundsOf(t, got)
	fi := tagOf(got, "FI")
	require.Equal(t, fi, outbounds[us].Detour)
	require.Empty(t, outbounds[fi].Detour)

	// left off: a relay gone from its source, the server itself, a relay detoured itself
	for name, cures := range map[string]string{
		"gone":    relay(usHash, "sub", "000000000000000000000000"),
		"itself":  relay(usHash, "sub", usHash),
		"a chain": relay(usHash, "sub", deHash) + relay(deHash, "other", fiHash),
	} {
		got, err = buildRules(t, base+cures, nil)
		require.NoError(t, err, name)
		_, outbounds = outboundsOf(t, got)
		require.Empty(t, outbounds[us].Detour, name)
	}
}

// A treatment stored by the identity 0.8.28 gave a VMess server with the packet encoding XUDP
// (serverid.Before0829) is taken for it still, its own and that of a relay; so is one stored by the
// identity of now, and the last row of the two wins.
func TestExitCureOfTheIdentityBefore(t *testing.T) {
	t.Parallel()
	source := func(name string, outbound string) string {
		return "\nconfig source '" + name + "'\n\toption label '" + name + "'\n\toption type 'json'\n\toption outbound_json '" + outbound + "'\n"
	}
	const vmess = `{"type":"vmess","server":"a.example","server_port":443,"uuid":"6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11","tls":{"enabled":true},"packet_encoding":"xudp"}`
	base := source("vm", vmess) + "\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		ruleText("yt", row("server", "vm")) + ruleText("tg", row("server", "own"))
	result, err := buildRules(t, base, nil)
	require.NoError(t, err)
	vm, own := result.Tags.Outbounds["vm"], result.Tags.Outbounds["own"]
	require.NotEmpty(t, vm.BeforeHash)
	require.NotEqual(t, vm.StableHash, vm.BeforeHash)
	require.Empty(t, own.BeforeHash)
	require.Equal(t, map[string]string{vm.BeforeHash: vm.StableHash}, result.Tags.RenamedServers())

	cure := func(options ...string) string {
		return "\nconfig cure\n\toption " + strings.Join(options, "\n\toption ") + "\n"
	}
	fragments := func(cures string) bool {
		got, err := buildRules(t, base+cures, nil)
		require.NoError(t, err)
		return strings.Contains(string(got.Config), `"record_fragment"`)
	}
	require.False(t, fragments(""))
	split := func(hash string) string { return cure("hash '"+hash+"'", "kind 'record_fragment'") }
	spoof := func(hash string) string { return cure("hash '"+hash+"'", "kind 'spoof'", "sni 'packagist.org'") }
	require.True(t, fragments(split(vm.BeforeHash)))
	require.True(t, fragments(split(vm.StableHash)))
	require.True(t, fragments(spoof(vm.BeforeHash)+split(vm.StableHash)), "the last row wins")
	require.False(t, fragments(split(vm.StableHash)+spoof(vm.BeforeHash)), "the last row wins")

	detour := func(hash string, through string, relay string) string {
		return cure("hash '"+hash+"'", "kind 'detour'", "through '"+through+"'", "relay '"+relay+"'")
	}
	detours := func(cures string) map[string]exitOutbound {
		got, err := buildRules(t, base+cures, nil)
		require.NoError(t, err)
		_, outbounds := outboundsOf(t, got)
		return outbounds
	}
	for _, relay := range []string{vm.BeforeHash, vm.StableHash} {
		require.Equal(t, "vm", detours(detour(own.StableHash, "vm", relay))["own"].Detour, "through the server by either identity")
		require.Empty(t, detours(detour(vm.BeforeHash, "vm", relay))["vm"].Detour, "itself, by either identity")
		chain := detours(detour(own.StableHash, "vm", relay) + detour(vm.BeforeHash, "own", own.StableHash))
		require.Empty(t, chain["own"].Detour, "a chain, by either identity")
	}

	// the supervisor keeps the treatments by the identities of now
	config := &model.Config{Cures: []model.Cure{{Hash: own.StableHash, Kind: model.CureDetour, Through: "vm", Relay: vm.BeforeHash}, {Hash: vm.BeforeHash, Kind: model.CureRecordFragment}}}
	config.RenameCures(result.Tags.RenamedServers())
	require.Equal(t, vm.StableHash, config.Cures[0].Relay)
	require.NotNil(t, config.Cure(vm.StableHash, ""))
	require.Nil(t, config.Cure(vm.BeforeHash, ""))
}

// An SSH server taken with any host key is told of, one in use and once: any of its forms without a
// key.
func TestAnyHostKey(t *testing.T) {
	t.Parallel()
	source := func(name string, fields string) string {
		return "\nconfig source '" + name + "'\n\toption label '" + name + "'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"ssh\",\"server\":\"box.example\",\"user\":\"u\",\"password\":\"p\"" + fields + "}'\n"
	}
	result, err := buildRules(t, source("open", "")+source("emptylist", `,"host_key":[]`)+source("unused", "")+
		source("one", `,"host_key":"ssh-ed25519 AAAA"`)+source("two", `,"host_key":["ssh-ed25519 AAAA","ssh-rsa AAAA"]`)+
		ruleText("yt", row("server", "open"), row("server", "one"), row("server", "two"), row("fallback", "emptylist"))+ruleText("tg", row("server", "open")), nil)
	require.NoError(t, err)
	require.Equal(t, []string{"open", "emptylist"}, result.AnyHostKey)
	told := 0
	for _, warning := range result.Warnings {
		if strings.Contains(warning, "host_key") {
			told++
			require.Contains(t, warning, "anyone on the path can pose as this server")
			require.NotContains(t, warning, "box.example")
		}
	}
	require.Equal(t, 2, told)
}

// A detour of 0.8.13 (no relay) through a source leaves out the servers of that source treated to
// go through another server themselves: whatever the order of the rules, they keep that treatment
// for their other uses, and the treated server never goes through them (a chain, or a loop).
func TestExitCureLegacyDetourOrder(t *testing.T) {
	t.Parallel()
	sources := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		"\nconfig source 'relay'\n\toption type 'links'\n" +
		"\tlist link 'vless://u@y.example:443?security=reality#Y'\n" +
		"\tlist link 'vless://u@z.example:443?security=reality#Z'\n" +
		"\nconfig source 'far'\n\toption type 'links'\n\tlist link 'vless://u@w.example:443?security=reality#W'\n"
	ownRule, relayRule := ruleText("link", row("server", "own")), ruleText("yt", row("server", "relay"))
	// the tag of a server reached directly; server "" for the one server of a source (TagOf.Server)
	tagOf := func(result *Result, source string, server string) string {
		for tag, info := range result.Tags.Outbounds {
			if info.Source == source && info.Server == server && info.Via == "" {
				return tag
			}
		}
		t.Fatalf("no tag of %s %q in %v", source, server, result.Tags.Outbounds)
		return ""
	}
	result, err := buildRules(t, sources+ownRule+relayRule+ruleText("w", row("server", "far")), nil)
	require.NoError(t, err)
	own, y, z, w := tagOf(result, "own", ""), tagOf(result, "relay", "Y"), tagOf(result, "relay", "Z"), tagOf(result, "far", "")
	detour := func(tag string, through string) string {
		return "\nconfig cure\n\toption hash '" + result.Tags.Outbounds[tag].StableHash + "'\n\toption kind 'detour'\n\toption through '" + through + "'\n"
	}
	cures := detour(own, "relay") + detour(y, "far")
	for name, rules := range map[string]string{"treated first": ownRule + relayRule, "relays first": relayRule + ownRule} {
		got, err := buildRules(t, sources+rules+cures, nil)
		require.NoError(t, err, name)
		_, outbounds := outboundsOf(t, got)
		require.Equal(t, z, outbounds[own].Detour, name+": Own goes through Z, not through Y")
		require.Equal(t, w, outbounds[y].Detour, name+": Y keeps its own treatment")
		require.Empty(t, outbounds[z].Detour, name)
	}
}

// TestExitSpoofThroughProxyLeftOff leaves tls.spoof off a server reached through a proxy, with a
// warning, instead of failing the build: it needs the server's own socket, which a detour does not
// give. The same server reached directly keeps it; record_fragment is carried through a detour.
func TestExitSpoofThroughProxyLeftOff(t *testing.T) {
	t.Parallel()
	base := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443?security=reality#Own'\n" +
		"\nconfig source 'relay'\n\toption type 'links'\n\tlist link 'vless://u@relay.example:443?security=reality#Relay'\n" +
		ruleText("link", row("server", "own", "via relay"))
	result, err := buildRules(t, base, nil)
	require.NoError(t, err)
	viaTagOf := func(result *Result, source string) (string, TagOf) {
		for candidate, info := range result.Tags.Outbounds {
			if info.Source == source && info.Via == "relay" {
				return candidate, info
			}
		}
		t.Fatalf("no tag of %s through relay in %v", source, result.Tags.Outbounds)
		return "", TagOf{}
	}
	tag, via := viaTagOf(result, "own")
	require.Len(t, via.StableHash, 24)
	// a spoof cure stored for that way (set_cure refuses one: a row written by hand, or a way
	// that has become a proxy since): left off there, and the settings are built
	spoofCure := "\nconfig cure\n\toption hash '" + via.StableHash + "'\n\toption via 'relay'\n\toption kind 'spoof'\n\toption sni 'packagist.org'\n"
	result, err = buildRules(t, base+spoofCure, nil)
	require.NoError(t, err)
	require.Nil(t, tlsOf(t, result, tag)["spoof"])
	require.Contains(t, strings.Join(result.Warnings, "\n"), "tls.spoof does not work through a proxy")
	// record_fragment is carried through a detour and is allowed
	rfCure := "\nconfig cure\n\toption hash '" + via.StableHash + "'\n\toption via 'relay'\n\toption kind 'record_fragment'\n"
	result, err = buildRules(t, base+rfCure, nil)
	require.NoError(t, err)
	require.Equal(t, true, tlsOf(t, result, tag)["record_fragment"])

	// an outbound JSON that carries spoof itself keeps it where it is reached directly, and goes
	// without it through the proxy
	jsonSource := "\nconfig source 'js'\n\toption label 'js'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"vless\",\"server\":\"j.example\",\"server_port\":443,\"uuid\":\"6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11\",\"tls\":{\"enabled\":true,\"server_name\":\"j.example\",\"spoof\":\"packagist.org\"}}'\n" +
		ruleText("first", row("server", "js")) + ruleText("second", row("server", "js", "via relay"))
	result, err = buildRules(t, base+jsonSource, nil)
	require.NoError(t, err)
	direct := ""
	for candidate, info := range result.Tags.Outbounds {
		if info.Source == "js" && info.Via == "" {
			direct = candidate
		}
	}
	require.NotEmpty(t, direct)
	proxied, _ := viaTagOf(result, "js")
	require.Equal(t, "packagist.org", tlsOf(t, result, direct)["spoof"])
	require.Nil(t, tlsOf(t, result, proxied)["spoof"])
}

// decodeTestLink decodes a link of a test: the host is the server, the name after # the tag,
// socks5 and ss give their types, a host "bad.example" is refused.
func decodeTestLink(link string) ([]byte, []string, error) {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Hostname() == "bad.example" {
		return nil, nil, errors.New("not a link")
	}
	kind := map[string]string{"socks5": "socks", "ss": "shadowsocks", "hy2": "hysteria2", "trojan": "trojan"}[parsed.Scheme]
	if kind == "" {
		kind = "vless"
	}
	outbound := map[string]any{"type": kind, "server": parsed.Hostname(), "server_port": 443, "tag": parsed.Fragment}
	// a link with a security parameter carries a TLS object, so a cure has something to set on
	if security := parsed.Query().Get("security"); security == "tls" || security == "reality" {
		tls := map[string]any{"enabled": true, "server_name": "a.example"}
		if security == "reality" {
			tls["reality"] = map[string]any{"enabled": true}
		}
		// fp: a uTLS fingerprint, as the decoder of the engine writes it
		if fingerprint := parsed.Query().Get("fp"); fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
		}
		// sni=-: a server with no server_name, whose hello carries its address
		if parsed.Query().Get("sni") == "-" {
			delete(tls, "server_name")
		}
		outbound["tls"] = tls
	}
	content, _ := json.Marshal(outbound)
	return content, nil, nil
}

func subscriptionList(names ...string) []SubscriptionServer {
	var result []SubscriptionServer
	for index, name := range names {
		result = append(result, SubscriptionServer{Name: name, Link: "vless://u@s" + string(rune('a'+index)) + ".example:443#" + url.PathEscape(name)})
	}
	return result
}

// ruleText is a rule with a list of its own and its rows.
func ruleText(name string, rows ...string) string {
	text := "\nconfig section '" + name + "'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains '" + name + ".example'\n"
	for _, row := range rows {
		text += "\nconfig member\n\toption section '" + name + "'\n" + row
	}
	return text
}

// row is a member: "server prov1" or "fallback direct", then options as "include AI".
func row(role string, source string, more ...string) string {
	text := "\toption role '" + role + "'\n\toption source '" + source + "'\n"
	for _, option := range more {
		name, value, _ := strings.Cut(option, " ")
		switch name {
		case "include", "exclude", "protocols":
			text += "\tlist " + name + " '" + value + "'\n"
		default:
			text += "\toption " + name + " '" + value + "'\n"
		}
	}
	return text
}

type exitOutbound struct {
	Type           string   `json:"type"`
	Tag            string   `json:"tag"`
	Server         string   `json:"server"`
	Default        string   `json:"default"`
	Detour         string   `json:"detour"`
	BindInterface  string   `json:"bind_interface"`
	RoutingMark    int      `json:"routing_mark"`
	DomainResolver string   `json:"domain_resolver"`
	Outbounds      []string `json:"outbounds"`
	Fallbacks      []string `json:"fallbacks"`
	Interval       string   `json:"interval"`
	IdleTimeout    string   `json:"idle_timeout"`
	URLs           []string `json:"urls"`
	Tolerance      int      `json:"tolerance"`
	DownloadURL    *string  `json:"download_url"`
	Mode           string   `json:"mode"`
	LossURL        string   `json:"loss_url"`
	LossInterval   string   `json:"loss_interval"`
	LossThreshold  float64  `json:"loss_threshold"`
	UDPOverTCP     *struct {
		Enabled bool `json:"enabled"`
	} `json:"udp_over_tcp"`
}

type exitConfig struct {
	DNS struct {
		Servers []map[string]any `json:"servers"`
	} `json:"dns"`
	Outbounds []exitOutbound `json:"outbounds"`
	Route     struct {
		Rules []map[string]any `json:"rules"`
	} `json:"route"`
}

func buildRules(t *testing.T, settings string, servers map[string][]SubscriptionServer) (*Result, error) {
	t.Helper()
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	return Build(config, Facts{}, Options{DecodeLink: decodeTestLink, Servers: servers})
}

func outboundsOf(t *testing.T, result *Result) (exitConfig, map[string]exitOutbound) {
	t.Helper()
	var config exitConfig
	require.NoError(t, json.Unmarshal(result.Config, &config))
	byTag := make(map[string]exitOutbound)
	for _, outbound := range config.Outbounds {
		_, twice := byTag[outbound.Tag]
		require.False(t, twice, "the tag %s is there twice", outbound.Tag)
		byTag[outbound.Tag] = outbound
	}
	return config, byTag
}

// ruleRoutes are the outbounds and actions of the route rules of the rules, in their order.
func ruleRoutes(config exitConfig) []string {
	var routes []string
	for _, rule := range config.Route.Rules {
		if rule["inbound"] != tagTProxyInbound {
			continue
		}
		if outbound, found := rule["outbound"]; found {
			routes = append(routes, outbound.(string))
		} else {
			routes = append(routes, rule["action"].(string))
		}
	}
	return routes
}

func TestExitsOfRows(t *testing.T) {
	t.Parallel()
	// the sources are labelled as their sections: the tags are made of the labels
	settings := "\toption urltest_check_interval '1m'\n\toption urltest_tolerance '80'\n\toption urltest_download_check 'off'\n" +
		"\nconfig source 'prov1'\n\toption label 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		"\nconfig source 'warp'\n\toption label 'warp'\n\toption type 'interface'\n\toption interface 'awg0'\n\toption routing_mark '0x10000'\n" +
		"\toption domain_resolver_enabled '1'\n\toption domain_resolver_dns_type 'doh'\n\toption domain_resolver_dns_server '1.1.1.1'\n" +
		"\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'socks5://own.example:1080#Own'\n\toption udp_over_tcp '1'\n" +
		"\nconfig source 'pair'\n\toption label 'pair'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A'\n\tlist link 'vless://u@b.example:443#B'\n" +
		ruleText("main", row("server", "prov1", "exclude AI"), row("fallback", "own"), row("fallback", "direct")) +
		ruleText("ai", row("server", "prov1", "include AI", "via warp"), row("server", "prov1", "exclude AI")) +
		ruleText("yt", row("server", "prov1", "include NL"), row("fallback", "prov1", "include DE"), row("fallback", "block")) +
		ruleText("duo", row("server", "pair", "via own"))
	result, err := buildRules(t, settings, map[string][]SubscriptionServer{"prov1": subscriptionList("🇳🇱 NL 1", "🇩🇪 DE 1", "🇩🇪 DE 2", "🇺🇸 USA AI-1", "🇪🇸 Spain")})
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)
	// the routing mark of warp takes the place of OutboundMark: the firewall lets it go by
	require.Equal(t, []uint32{0x10000}, result.Dataplane.OwnMarks)
	// a routing mark with a bit of podkop's marks would send warp's connections back into sing-box:
	// warp is left out, with the row through it, and its mark is let by nowhere
	for _, bad := range []string{"0x100000", "0x410000"} {
		result, err := buildRules(t, strings.Replace(settings, "routing_mark '0x10000'", "routing_mark '"+bad+"'", 1), map[string][]SubscriptionServer{"prov1": subscriptionList("🇳🇱 NL 1", "🇺🇸 USA AI-1")})
		require.NoError(t, err, bad)
		require.Empty(t, result.Dataplane.OwnMarks, bad)
		require.Contains(t, result.Notices, notice.Notice{Code: notice.InterfaceUnusable, Section: "warp", Field: "routing_mark", Args: []string{notice.WhyMarkOfPodkop}}, bad)
		_, outbounds := outboundsOf(t, result)
		require.NotContains(t, outbounds, "warp", bad)
		require.Equal(t, []string{"prov1: 🇳🇱 NL 1"}, outbounds["ai-urltest-out"].Outbounds, bad)
	}

	nl, de1, de2, spain := "prov1: 🇳🇱 NL 1", "prov1: 🇩🇪 DE 1", "prov1: 🇩🇪 DE 2", "prov1: 🇪🇸 Spain"
	require.Equal(t, "vless", outbounds[nl].Type)
	require.Equal(t, "sa.example", outbounds[nl].Server)
	viaWarp := outbounds["prov1: 🇺🇸 USA AI-1 via warp"]
	require.Equal(t, "warp", viaWarp.Detour)
	_, aiDirect := outbounds["prov1: 🇺🇸 USA AI-1"]
	require.False(t, aiDirect, "AI is taken only through warp")
	_, spainViaWarp := outbounds["prov1: 🇪🇸 Spain via warp"]
	require.False(t, spainViaWarp, "\"AI\" does not take Spain: a filter matches the start of a word")

	warp := outbounds["warp"]
	require.Equal(t, "direct", warp.Type)
	require.Equal(t, "awg0", warp.BindInterface)
	require.Equal(t, 65536, warp.RoutingMark)
	require.Equal(t, "warp-domain-resolver", warp.DomainResolver)
	var resolver map[string]any
	for _, server := range config.DNS.Servers {
		if server["tag"] == "warp-domain-resolver" {
			resolver = server
		}
	}
	require.NotNil(t, resolver)
	require.Equal(t, "https", resolver["type"])
	require.Equal(t, "warp", resolver["detour"])
	// given by address: nobody resolves its name, and no server for names is written
	require.Nil(t, resolver["domain_resolver"])
	for _, server := range config.DNS.Servers {
		require.NotEqual(t, "bootstrap-dns-server", server["tag"])
	}
	// given by name: the provider's servers and the last resort resolve it (the one server of
	// the list is not shared with them)
	named, err := buildRules(t, strings.Replace(settings, "domain_resolver_dns_server '1.1.1.1'", "domain_resolver_dns_server 'dns.example/q'", 1),
		map[string][]SubscriptionServer{"prov1": subscriptionList("🇳🇱 NL 1", "🇩🇪 DE 1", "🇩🇪 DE 2", "🇺🇸 USA AI-1", "🇪🇸 Spain")})
	require.NoError(t, err)
	namedConfig, _ := outboundsOf(t, named)
	byTag := map[string]map[string]any{}
	for _, server := range namedConfig.DNS.Servers {
		byTag[server["tag"].(string)] = server
	}
	require.Equal(t, "bootstrap-dns-server", byTag["warp-domain-resolver"]["domain_resolver"])
	require.Equal(t, []any{"bootstrap-provider", "bootstrap-last"}, byTag["bootstrap-dns-server"]["servers"])
	require.Nil(t, byTag["dns-server"]["domain_resolver"])

	own := outbounds["own"]
	require.Equal(t, "socks", own.Type)
	require.NotNil(t, own.UDPOverTCP)
	require.True(t, own.UDPOverTCP.Enabled)
	require.Equal(t, "own", outbounds["pair: A via own"].Detour)
	require.Equal(t, "own", outbounds["pair: B via own"].Detour)

	main := outbounds["main-urltest-out"]
	require.Equal(t, "urltest", main.Type)
	require.Equal(t, []string{nl, de1, de2, spain}, main.Outbounds)
	require.Equal(t, []string{"own", "direct-out"}, main.Fallbacks)
	require.Equal(t, "1m", main.Interval)
	require.Equal(t, model.DefaultTestingURLs, main.URLs, "the five URLs of the default, taken in turn by the engine")
	require.Equal(t, 80, main.Tolerance)
	require.NotNil(t, main.DownloadURL)
	require.Empty(t, *main.DownloadURL, "the download check is off")
	require.Equal(t, exitOutbound{Type: "selector", Tag: "main-out", Default: "main-urltest-out", Outbounds: []string{"main-urltest-out", nl, de1, de2, spain, "own"}}, outbounds["main-out"])

	require.Equal(t, []string{"prov1: 🇺🇸 USA AI-1 via warp", nl, de1, de2, spain}, outbounds["ai-urltest-out"].Outbounds)

	yt := outbounds["yt-urltest-out"]
	require.Equal(t, []string{nl}, yt.Outbounds)
	require.Equal(t, []string{"yt-fallback-1-out", "block"}, yt.Fallbacks)
	require.Equal(t, []string{de1, de2}, outbounds["yt-fallback-1-out"].Outbounds)
	// the servers of a fallback of several servers are offered one by one, not by its URL test
	require.Equal(t, []string{"yt-urltest-out", nl, de1, de2}, outbounds["yt-out"].Outbounds)

	require.Equal(t, []string{"main-out", "ai-out", "yt-out", "duo-out"}, ruleRoutes(config))
	for tag := range outbounds {
		if tag == tagDirectOutbound || tag == tagBlockOutbound {
			continue
		}
		require.True(t, result.Swappable[tag], "%s is swapped while sing-box runs", tag)
	}
	var routes []string
	for _, link := range result.Links {
		routes = append(routes, link.Name)
	}
	require.Contains(t, routes, nl, "the servers are ways to download a subscription")
	require.Contains(t, routes, "own")
}

// A rule of one server and no fallback has no URL test, whatever the source other than a
// subscription, which can bring more servers at any time. A fallback keeps the test. The
// sources have no label: their tags are the names the page gives them.
func TestExitOfOneServer(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		"\nconfig source 'warp'\n\toption type 'interface'\n\toption interface 'awg0'\n" +
		"\nconfig source 'json'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"socks\",\"server\":\"j.example\",\"server_port\":1080}'\n" +
		"\nconfig source 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		ruleText("link", row("server", "own")) + ruleText("iface", row("server", "warp")) + ruleText("obj", row("server", "json")) +
		ruleText("sub", row("server", "prov1")) + ruleText("spare", row("server", "own"), row("fallback", "direct")) +
		ruleText("twice", row("server", "own"), row("server", "own"))
	result, err := buildRules(t, settings, map[string][]SubscriptionServer{"prov1": subscriptionList("NL 1")})
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)
	for rule, server := range map[string]string{"link": "Own", "iface": "awg0", "obj": "socks", "twice": "Own"} {
		_, hasTest := outbounds[rule+"-urltest-out"]
		require.False(t, hasTest, rule)
		require.Equal(t, exitOutbound{Type: "selector", Tag: rule + "-out", Default: server, Outbounds: []string{server}}, outbounds[rule+"-out"], rule)
		require.True(t, result.Swappable[rule+"-out"], rule)
	}
	require.Equal(t, []string{"Subscription: NL 1"}, outbounds["sub-urltest-out"].Outbounds)
	require.Equal(t, []string{"Own"}, outbounds["spare-urltest-out"].Outbounds)
	require.Equal(t, []string{"link-out", "iface-out", "obj-out", "sub-out", "spare-out", "twice-out"}, ruleRoutes(config))
}

// A rule of one server with check URLs of its own has a URL test of its server, checked with
// them: the Clash API of podkop-engine r34 tests a server by hand with an http:// URL only when a
// URL test of the server names it, and without the test a rule's own http:// URL was tested as
// www.gstatic.com. Check URLs none of which can be used leave the rule as one without them.
func TestExitOfOneServerWithCheckURLs(t *testing.T) {
	t.Parallel()
	ownURL := func(text string, url string) string {
		return strings.Replace(text, "\tlist user_domains", "\tlist check_url '"+url+"'\n\tlist user_domains", 1)
	}
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		ownURL(ruleText("site", row("server", "own")), "http://site.example/generate_204") +
		ownURL(ruleText("bad", row("server", "own")), "site.example") +
		ruleText("plain", row("server", "own"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)

	test := outbounds["site-urltest-out"]
	require.Equal(t, "urltest", test.Type)
	require.Equal(t, []string{"http://site.example/generate_204"}, test.URLs)
	require.Len(t, test.Outbounds, 1)
	server := test.Outbounds[0]
	require.Equal(t, "site", outTag(result, server).Check, "the server is an outbound of the rule's own")
	require.Equal(t, exitOutbound{Type: "selector", Tag: "site-out", Default: "site-urltest-out", Outbounds: []string{"site-urltest-out", server}}, outbounds["site-out"])
	require.Equal(t, "site-urltest-out", result.Tags.Rules["site"].Test)

	for _, rule := range []string{"bad", "plain"} {
		_, hasTest := outbounds[rule+"-urltest-out"]
		require.False(t, hasTest, rule)
		require.Equal(t, exitOutbound{Type: "selector", Tag: rule + "-out", Default: "Own", Outbounds: []string{"Own"}}, outbounds[rule+"-out"], rule)
		require.Empty(t, result.Tags.Rules[rule].Test, rule)
	}
	require.Equal(t, []string{"site-out", "bad-out", "plain-out"}, ruleRoutes(config))
}

// The URL test of a rule of one server and its check URLs has nothing to choose from: with the
// server choice avoiding loss or balance it goes by the fastest all the same, and probes no loss
// (a probe of 256 KB every 30 minutes, about 12 MB a day, for nothing). A choice among the servers
// of a fallback goes as set: there are servers to choose from.
func TestOneServerChoosesNothing(t *testing.T) {
	t.Parallel()
	ownURL := func(text string) string {
		return strings.Replace(text, "\tlist user_domains", "\tlist check_url 'https://site.example/generate_204'\n\tlist user_domains", 1)
	}
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		"\nconfig source 'more'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A'\n\tlist link 'vless://u@b.example:443#B'\n" +
		ownURL(withOptions(ruleText("lossy", row("server", "own")), "server_choice loss")) +
		ownURL(withOptions(ruleText("bal", row("server", "own")), "server_choice balance", "loss_threshold 2")) +
		ownURL(withOptions(ruleText("spare", row("server", "own"), row("fallback", "more")), "server_choice loss"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	for _, rule := range []string{"lossy", "bal"} {
		test := outbounds[rule+"-urltest-out"]
		require.Len(t, test.Outbounds, 1, rule)
		require.Empty(t, test.Mode, rule)
		require.Empty(t, test.LossURL, rule)
		require.Zero(t, test.LossThreshold, rule)
	}
	require.Equal(t, "loss", outbounds["spare-urltest-out"].Mode, "the rule has a fallback to choose")
}

// The selector of a rule of one server for good whose URL test checks it with the rule's own check
// URLs takes the test at a start, and when the rule gains the test: a choice of the dashboard
// that names the server chooses nothing. Not a rule whose subscription may bring more servers,
// nor one with a fallback; nor a rule that had the test of the same server before.
func TestUnpinnedTheOnlyServer(t *testing.T) {
	t.Parallel()
	ownURL := func(text string) string {
		return strings.Replace(text, "\tlist user_domains", "\tlist check_url 'https://site.example/generate_204'\n\tlist user_domains", 1)
	}
	sources := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		"\nconfig source 'prov1'\n\toption label 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n"
	servers := map[string][]SubscriptionServer{"prov1": subscriptionList("NL 1")}
	result, err := buildRules(t, sources+ownURL(ruleText("site", row("server", "own")))+
		ownURL(ruleText("sub", row("server", "prov1")))+ownURL(ruleText("spare", row("server", "own"), row("fallback", "prov1"))), servers)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	site := result.Tags.Rules["site"]
	require.Equal(t, []string{site.Test, site.Only}, outbounds["site-out"].Outbounds)
	require.Equal(t, []string{site.Only}, outbounds[site.Test].Outbounds)
	for _, rule := range []string{"sub", "spare"} {
		require.NotEmpty(t, result.Tags.Rules[rule].Test, rule)
		require.Empty(t, result.Tags.Rules[rule].Only, rule)
	}
	require.Equal(t, map[string]string{"site-out": "site-urltest-out"}, Unpinned(result, nil), "a start")
	require.Empty(t, Unpinned(result, result), "the rule had its test")
	before, err := buildRules(t, sources+ruleText("site", row("server", "own")), servers)
	require.NoError(t, err)
	require.Empty(t, before.Tags.Rules["site"].Test)
	require.Equal(t, map[string]string{"site-out": "site-urltest-out"}, Unpinned(result, before), "the rule gained its test")
}

func TestExitsWithoutServers(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		"\nconfig source 'empty'\n" +
		ruleText("a", row("server", "prov1")) +
		ruleText("b", row("server", "prov1"), row("fallback", "direct")) +
		ruleText("c", row("server", "empty")) +
		ruleText("d", row("server", "block")) +
		ruleText("e", row("server", "direct")) +
		ruleText("f")
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)
	require.Equal(t, exitOutbound{Type: "selector", Tag: "a-out", Default: "block", Outbounds: []string{"block"}}, outbounds["a-out"])
	b := outbounds["b-urltest-out"]
	require.NotNil(t, b.Outbounds, "no servers: an empty list, the engine takes it with fallbacks")
	require.Empty(t, b.Outbounds)
	require.Equal(t, []string{"direct-out"}, b.Fallbacks)
	for _, tag := range []string{"c-out", "d-out", "e-out", "f-out"} {
		_, found := outbounds[tag]
		require.False(t, found, tag)
	}
	require.Equal(t, []string{"a-out", "b-out", "reject", "direct-out"}, ruleRoutes(config), "c does nothing, d and e keep their places")
	warnings := strings.Join(result.Warnings, "\n")
	require.Contains(t, warnings, "rule a: its sources name no server now: its connections are refused")
	require.Contains(t, warnings, "rule c: its sources are not filled yet: the rule does nothing")
	require.Contains(t, warnings, "source Subscription (prov1) has no servers yet", "a source named by its name and its section")
}

// Rows that repeat a fallback, or name a server of the rule as a fallback, give each outbound
// once: sing-box refuses a URL test that lists one twice. Two rows of direct are a rule of direct.
func TestExitRepeatedRows(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		ruleText("x", row("server", "own"), row("fallback", "direct"), row("fallback", "own"), row("fallback", "direct"), row("fallback", "block")) +
		ruleText("y", row("server", "direct"), row("server", "direct"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"Own"}, outbounds["x-urltest-out"].Outbounds)
	require.Equal(t, []string{"direct-out", "block"}, outbounds["x-urltest-out"].Fallbacks)
	_, hasY := outbounds["y-out"]
	require.False(t, hasY)
	require.Equal(t, []string{"x-out", "direct-out"}, ruleRoutes(config))
}

// The rules of direct and block at the top go before the devices routed whole, as the block and
// exclusion sections of 0.8 did; a rule of direct below another goes after it.
func TestFullyRoutedAfterLeadingDirectAndBlock(t *testing.T) {
	t.Parallel()
	tv := strings.Replace(ruleText("tv", row("server", "own")), "list user_domains 'tv.example'\n", "list user_domains 'tv.example'\n\tlist fully_routed_ips '192.168.1.50'\n", 1)
	settings := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" +
		ruleText("bank", row("server", "direct")) + ruleText("ads", row("server", "block")) + tv + ruleText("late", row("server", "direct"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, _ := outboundsOf(t, result)
	require.Equal(t, []string{"direct-out", "reject", "tv-out", "tv-out", "direct-out"}, ruleRoutes(config))
	var whole map[string]any
	for _, rule := range config.Route.Rules {
		if rule["source_ip_cidr"] != nil {
			whole = rule
		}
	}
	require.Equal(t, "tv-out", whole["outbound"])
}

func TestExitViaSourceOfSeveralServers(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'pair'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A'\n\tlist link 'vless://u@b.example:443#B'\n" +
		"\nconfig source 'far'\n\toption type 'links'\n\tlist link 'vless://u@far.example:443#Far'\n" +
		ruleText("x", row("server", "far", "via pair"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	// links without a label: "My servers", as the page calls them, and the name of the link
	require.Equal(t, "My servers-best", outbounds["Far via My servers"].Detour)
	require.Equal(t, []string{"My servers: A", "My servers: B"}, outbounds["My servers-best"].Outbounds)
	require.True(t, result.Swappable["My servers-best"])
	require.Equal(t, TagOf{Source: "pair"}, result.Tags.Outbounds["My servers-best"])
	require.Equal(t, TagOf{Source: "far", Via: "pair"}, outTag(result, "Far via My servers"))
	require.Equal(t, TagOf{Source: "pair", Server: "B"}, outTag(result, "My servers: B"))
}

// A row through a subscription not downloaded yet takes no server for now: the rule goes by its
// fallbacks instead of the whole configuration being refused.
func TestExitViaSourceWithoutServers(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		"\nconfig source 'far'\n\toption type 'links'\n\tlist link 'vless://u@far.example:443#Far'\n" +
		ruleText("x", row("server", "far", "via prov1"), row("fallback", "direct"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Empty(t, outbounds["x-urltest-out"].Outbounds)
	require.Equal(t, []string{"direct-out"}, outbounds["x-urltest-out"].Fallbacks)
	require.Contains(t, strings.Join(result.Warnings, "\n"), "the source Subscription (prov1) to connect through has no servers yet")
}

func TestExitMistakes(t *testing.T) {
	t.Parallel()
	sources := "\nconfig source 'one'\n\toption type 'links'\n\tlist link 'vless://u@one.example:443#One'\n" +
		"\nconfig source 'warp'\n\toption type 'interface'\n\toption interface 'awg0'\n" +
		"\nconfig source 'bad'\n\toption type 'links'\n\tlist link 'vless://u@bad.example:443#Bad'\n"
	// a row that cannot go the way it names takes no server: the rule goes by its fallback,
	// and the rest of the settings run
	for _, testCase := range []struct{ rows, warning string }{
		{row("server", "one", "via one"), "rule x: a row of the source One (one) connects through the same source: the row takes no server"},
		{row("server", "warp", "via one"), "rule x: the interface of the source awg0 (warp) does not connect through another source: the row takes no server"},
		{row("server", "one", "via gone"), "rule x: there is no source gone to connect through: the row takes no server"},
		{row("server", "one", "via empty"), "rule x: the source empty to connect through is not filled: the row takes no server"},
		{row("server", "odd"), "rule x: the source odd is of a type podkop does not know (wireguard): its row takes no server"},
	} {
		settings := sources + "\nconfig source 'empty'\n\toption type 'links'\n\nconfig source 'odd'\n\toption type 'wireguard'\n" +
			ruleText("x", testCase.rows, row("fallback", "direct")) + ruleText("y", row("server", "one"))
		result, err := buildRules(t, settings, nil)
		require.NoError(t, err, testCase.warning)
		require.Contains(t, result.Warnings, testCase.warning)
		_, outbounds := outboundsOf(t, result)
		require.Empty(t, outbounds["x-urltest-out"].Outbounds, testCase.warning)
		require.Equal(t, []string{"direct-out"}, outbounds["x-urltest-out"].Fallbacks, testCase.warning)
		require.Equal(t, []string{"One"}, outbounds["y-out"].Outbounds, testCase.warning)
	}
	_, err := buildRules(t, "\toption urltest_tolerance 'much'\n", nil)
	require.ErrorContains(t, err, "tolerance")
}

func TestExitTagsOfNames(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		"\nconfig section 'block'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'b.example'\n" +
		"\nconfig member\n\toption section 'block'\n\toption role 'server'\n\toption source 'prov1'\n"
	result, err := buildRules(t, settings, map[string][]SubscriptionServer{"prov1": subscriptionList("NL", "NL", "")})
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"Subscription: NL", "Subscription: NL #2", "Subscription: server 3"}, outbounds["block-urltest-out"].Outbounds)
	require.Equal(t, TagOf{Source: "prov1", Server: "NL #2"}, outTag(result, "Subscription: NL #2"))
	// a server carries a stable content identity (24 hex); a group does not
	require.Len(t, result.Tags.Outbounds["Subscription: NL #2"].StableHash, 24)
	require.Empty(t, result.Tags.Outbounds["block-urltest-out"].StableHash)
	require.Equal(t, "block", outbounds["block"].Type, "a rule named block keeps the block outbound apart")
	require.Equal(t, "selector", outbounds["block-out"].Type)
}

// The way of a row and the detour of an outbound JSON agree with the tag: the "Through" of the
// row is taken over a detour of the JSON, with a warning; a detour that names another source is
// taken as a "Through" is, and the tag tells it.
func TestExitsOfJSONDetour(t *testing.T) {
	t.Parallel()
	// labelled as their sections: the detour names a section, the tag the label
	settings := "\nconfig source 'warp'\n\toption label 'warp'\n\toption type 'interface'\n\toption interface 'awg0'\n" +
		"\nconfig source 'other'\n\toption label 'other'\n\toption type 'links'\n\tlist link 'socks5://other.example:1080#Other'\n" +
		"\nconfig source 'js'\n\toption label 'js'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"socks\",\"server\":\"j.example\",\"server_port\":1080,\"detour\":\"other\"}'\n" +
		"\nconfig source 'js2'\n\toption label 'js2'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"socks\",\"server\":\"k.example\",\"server_port\":1080,\"detour\":\"own-chain\"}'\n" +
		ruleText("a", row("server", "js")) +
		ruleText("b", row("server", "js", "via warp")) +
		ruleText("c", row("server", "js2"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)

	// the detour names the source "other": taken as a "Through", told by the tag
	viaOther, found := outbounds["js via other"]
	require.True(t, found, "the tag tells the way of the detour")
	require.Equal(t, "other", viaOther.Detour)
	require.Equal(t, "socks", outbounds["other"].Type, "the source it goes through is there")
	_, plain := outbounds["js"]
	require.False(t, plain, "no tag of js without its way")

	// the row connects through warp: the tag and the detour say warp, the JSON's way is replaced
	require.Equal(t, "warp", outbounds["js via warp"].Detour)
	require.Contains(t, strings.Join(result.Warnings, "\n"), "the outbound JSON of the source js connects through other; the row connects it through warp instead")

	// a detour that names nothing the configuration has: sing-box would fail at every start, so the
	// source is left out, and its rule refuses its connections
	require.NotContains(t, outbounds, "js2")
	require.Equal(t, []string{"block"}, outbounds["c-out"].Outbounds)
	require.Contains(t, result.Notices, notice.Notice{Code: notice.ServerThroughLeftOut, Section: "js2", Field: "outbound_json", Names: []string{"js2"}, Args: []string{"own-chain"}})
}

// The tags are made of the names of the rules and the sources (model.Names): a label changed on
// the page changes them, while the rows keep naming the sections. Tags tell what each tag is.
func TestExitTagsFollowLabels(t *testing.T) {
	t.Parallel()
	sources := func(cat string) string {
		return "\nconfig source 'src1'\n\toption label 'mouse'\n\toption type 'links'\n\tlist link 'socks5://m.example:1080'\n" +
			"\nconfig source 'src2'\n\toption label '" + cat + "'\n\toption type 'links'\n\tlist link 'socks5://c.example:1080'\n"
	}
	rule := strings.Replace(ruleText("rule1", row("server", "src1", "via src2"), row("fallback", "direct")),
		"config section 'rule1'\n", "config section 'rule1'\n\toption label 'Cats'\n", 1)
	for _, cat := range []string{"cat", "dog"} {
		result, err := buildRules(t, sources(cat)+rule, nil)
		require.NoError(t, err)
		config, outbounds := outboundsOf(t, result)
		chain := "mouse via " + cat
		require.Equal(t, cat, outbounds[chain].Detour, cat)
		require.Equal(t, "socks", outbounds[cat].Type, cat)
		require.Equal(t, []string{chain}, outbounds["Cats-urltest-out"].Outbounds, cat)
		require.Equal(t, []string{"Cats-out"}, ruleRoutes(config), cat)
		require.Equal(t, RuleTags{Name: "Cats", Selector: "Cats-out", Test: "Cats-urltest-out"}, result.Tags.Rules["rule1"], cat)
		require.Equal(t, TagOf{Source: "src1", Via: "src2"}, outTag(result, chain), cat)
		require.Equal(t, TagOf{Source: "src2"}, outTag(result, cat), cat)
		require.Equal(t, TagOf{Rule: "rule1"}, result.Tags.Outbounds["Cats-urltest-out"], cat)
	}
}

// Names alike are told apart: two sources of one label by the section, a source named as an
// outbound of a rule or of podkop by a number.
func TestExitTagsOfNamesAlike(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'a'\n\toption label 'Germany'\n\toption type 'links'\n\tlist link 'socks5://a.example:1080'\n" +
		"\nconfig source 'b'\n\toption label 'Germany'\n\toption type 'links'\n\tlist link 'socks5://b.example:1080'\n" +
		"\nconfig source 'c'\n\toption label 'x-out'\n\toption type 'links'\n\tlist link 'socks5://c.example:1080'\n" +
		"\nconfig source 'd'\n\toption label 'direct-out'\n\toption type 'links'\n\tlist link 'socks5://d.example:1080'\n" +
		ruleText("x", row("server", "a"), row("server", "b"), row("server", "c"), row("server", "d"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"Germany", "Germany (b)", "x-out #2", "direct-out #2"}, outbounds["x-urltest-out"].Outbounds)
	require.Equal(t, "selector", outbounds["x-out"].Type)
	require.Equal(t, "direct", outbounds["direct-out"].Type)
	require.Equal(t, TagOf{Source: "c"}, outTag(result, "x-out #2"))
}

// An outbound JSON that names outbounds of podkop by the tags they had while tags were made of
// sections ("src1", "main-out") gets the tags of now; one that is nowhere is left out of the group.
func TestExitJSONOfOldTags(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'src1'\n\toption label 'mouse'\n\toption type 'links'\n\tlist link 'socks5://m.example:1080'\n" +
		"\nconfig source 'pick'\n\toption label 'pick'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"selector\",\"outbounds\":[\"src1\",\"main-out\",\"direct-out\",\"nothing\"]}'\n" +
		"\nconfig source 'hop'\n\toption label 'hop'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"socks\",\"server\":\"h.example\",\"server_port\":1080,\"detour\":\"main-out\"}'\n" +
		strings.Replace(ruleText("main", row("server", "src1")), "config section 'main'\n", "config section 'main'\n\toption label 'Main'\n", 1) +
		ruleText("p", row("server", "pick")) + ruleText("h", row("server", "hop"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"mouse", "Main-out", "direct-out"}, outbounds["pick"].Outbounds)
	require.Contains(t, result.Notices, notice.Notice{Code: notice.GroupMembersLeftOut, Section: "pick", Field: "outbound_json", Names: []string{"nothing"}, Count: 1})
	require.Equal(t, "Main-out", outbounds["hop"].Detour)
	require.Equal(t, "Main-out", RuleOutbound(mustConfig(t, settings), "main"))
}

func mustConfig(t *testing.T, settings string) *model.Config {
	t.Helper()
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	return config
}

// withOptions puts options in the section of a rule text.
func withOptions(text string, options ...string) string {
	head, rest, _ := strings.Cut(text, "\n\tlist user_domains")
	for _, option := range options {
		name, value, _ := strings.Cut(option, " ")
		head += "\n\toption " + name + " '" + value + "'"
	}
	return head + "\n\tlist user_domains" + rest
}

// The server choice of a rule goes to the URL test of its servers, not to the URL test of a
// fallback of several servers; values that are not valid are warned about and left to the
// engine's defaults.
func TestServerChoice(t *testing.T) {
	t.Parallel()
	settings := "\toption urltest_loss_url 'https://loss.example/1m'\n" +
		"\nconfig source 'prov1'\n\toption label 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		withOptions(ruleText("fast", row("server", "prov1")), "server_choice fastest") +
		withOptions(ruleText("lossy", row("server", "prov1", "include NL"), row("fallback", "prov1", "include DE")), "server_choice loss", "loss_check_interval 10") +
		withOptions(ruleText("bal", row("server", "prov1")), "server_choice balance", "loss_check_interval 0", "loss_threshold 2.5") +
		withOptions(ruleText("bad", row("server", "prov1")), "server_choice balance", "loss_threshold 99") +
		withOptions(ruleText("odd", row("server", "prov1")), "server_choice random")
	result, err := buildRules(t, settings, map[string][]SubscriptionServer{"prov1": subscriptionList("🇳🇱 NL 1", "🇳🇱 NL 2", "🇩🇪 DE 1", "🇩🇪 DE 2")})
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Empty(t, outbounds["fast-urltest-out"].Mode)
	lossy := outbounds["lossy-urltest-out"]
	require.Equal(t, "loss", lossy.Mode)
	require.Equal(t, "https://loss.example/1m", lossy.LossURL)
	require.Equal(t, "10m", lossy.LossInterval)
	require.Zero(t, lossy.LossThreshold, "the threshold is of balance")
	require.Empty(t, outbounds["lossy-fallback-1-out"].Mode, "a fallback group goes by the fastest")
	bal := outbounds["bal-urltest-out"]
	require.Equal(t, "balance", bal.Mode)
	require.Empty(t, bal.LossInterval)
	require.Equal(t, 2.5, bal.LossThreshold)
	require.Equal(t, "balance", outbounds["bad-urltest-out"].Mode)
	require.Zero(t, outbounds["bad-urltest-out"].LossThreshold)
	require.Empty(t, outbounds["odd-urltest-out"].Mode)
	warnings := strings.Join(result.Warnings, "\n")
	require.Contains(t, warnings, "the loss check interval \"0\" is not a number of minutes")
	require.Contains(t, warnings, "the loss threshold \"99\" is not a percentage")
	require.Contains(t, warnings, "the server choice \"random\" is not known")
}

// Without the option the loss URL is the default.
func TestLossURLDefault(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'prov1'\n\toption label 'prov1'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		withOptions(ruleText("lossy", row("server", "prov1")), "server_choice loss")
	result, err := buildRules(t, settings, map[string][]SubscriptionServer{"prov1": subscriptionList("A", "B")})
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, model.DefaultLossURL, outbounds["lossy-urltest-out"].LossURL)
}

// An interface source without a label, with a domain resolver: the DNS server of the resolver
// goes through the outbound by its tag of now, numbered when another source has the name.
func TestInterfaceResolverDetour(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'src2'\n\toption type 'interface'\n\toption interface 'awg0'\n" +
		"\toption domain_resolver_enabled '1'\n\toption domain_resolver_dns_type 'udp'\n\toption domain_resolver_dns_server '1.1.1.1'\n" +
		"\nconfig source 'src3'\n\toption label 'awg0'\n\toption type 'interface'\n\toption interface 'awg1'\n" +
		"\toption domain_resolver_enabled '1'\n\toption domain_resolver_dns_type 'udp'\n\toption domain_resolver_dns_server '8.8.8.8'\n" +
		ruleText("main", row("server", "src2")) + ruleText("second", row("server", "src3"))
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	config, outbounds := outboundsOf(t, result)
	resolvers := make(map[string]string)
	for _, server := range config.DNS.Servers {
		if tag, _ := server["tag"].(string); strings.HasSuffix(tag, "-domain-resolver") {
			resolvers[tag], _ = server["detour"].(string)
		}
	}
	require.Len(t, resolvers, 2)
	for tag, detour := range resolvers {
		outbound, found := outbounds[detour]
		require.True(t, found, "the DNS server %s goes through %q, which is no outbound", tag, detour)
		require.Equal(t, tag, outbound.DomainResolver)
	}
}

// The tags of v0.8.10 map to those of now, for the choices of the dashboard the cache file
// keeps; a rule renamed carries its selector over.
func TestLegacyTagsAndAdoptions(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'src3'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A'\n\tlist link 'vless://u@b.example:443#B'\n" +
		withOptions(ruleText("main", row("server", "src3")), "label Cats")
	result, err := buildRules(t, settings, nil)
	require.NoError(t, err)
	require.Equal(t, "My servers: A", result.Legacy["src3: A"])
	require.Equal(t, "Cats-out", result.Legacy["main-out"])
	require.Equal(t, "Cats-urltest-out", result.Legacy["main-urltest-out"])
	selectors, members := Adoptions(result, nil)
	require.Equal(t, "Cats-out", selectors["main-out"])
	require.Equal(t, "My servers: B", members["src3: B"])
	renamed, err := buildRules(t, strings.Replace(settings, "label 'Cats'", "label 'Dogs'", 1), nil)
	require.NoError(t, err)
	require.Equal(t, "Dogs-out", renamed.Tags.Rules["main"].Selector)
	selectors, members = Adoptions(renamed, result)
	require.Equal(t, "Dogs-out", selectors["Cats-out"])
	require.Equal(t, "Dogs-urltest-out", members["Cats-urltest-out"])
}

// TestExitCipherOrder: AES chosen in the settings goes to the servers that connect with a uTLS
// fingerprint and to the SSH servers, unless they say it themselves; the default writes nothing
// (the engine goes by the CPU), nor does the third value of earlier versions, and the identity
// of a server does not depend on it.
func TestExitCipherOrder(t *testing.T) {
	t.Parallel()
	own := `{"type":"vless","server":"j.example","server_port":443,"uuid":"c0ffee00-0000-4000-8000-000000000001",` +
		`"tls":{"enabled":true,"server_name":"j.example","utls":{"enabled":true,"fingerprint":"chrome","cipher_order":"chacha20_first"}}}`
	sources := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n" +
		"\tlist link 'vless://u@a.example:443?security=tls&fp=chrome#A'\n" +
		"\tlist link 'vless://u@b.example:443?security=tls#B'\n" +
		"\tlist link 'ss://m@c.example:443#C'\n" +
		"\nconfig source 'js'\n\toption type 'json'\n\toption label 'js'\n\toption outbound_json '" + own + "'\n" +
		"\nconfig source 'wan2'\n\toption type 'interface'\n\toption interface 'wan2'\n"
	for name, cipher := range map[string]string{"ssh1": "", "ssh2": `,"cipher":["aes256-ctr"]`} {
		sources += "\nconfig source '" + name + "'\n\toption type 'json'\n\toption label '" + name + "'\n\toption outbound_json '" +
			`{"type":"ssh","server":"s.example","server_port":22,"user":"u","password":"p","host_key":"ssh-ed25519 AAAA"` + cipher + "}'\n"
	}
	rules := ruleText("link", row("server", "own"), row("server", "js"), row("server", "ssh1"), row("server", "ssh2")) + ruleText("viaif", row("server", "own", "via wan2"))
	cipherOf := func(result *Result, source string) any {
		for tag, of := range result.Tags.Outbounds {
			if of.Source == source {
				return outboundOf(t, result, tag)["cipher"]
			}
		}
		t.Fatal("no server of the source ", source)
		return nil
	}
	orderOf := func(result *Result, tag string) any {
		utls, _ := tlsOf(t, result, tag)["utls"].(map[string]any)
		return utls["cipher_order"]
	}
	jsTagOf := func(result *Result) string {
		for tag, of := range result.Tags.Outbounds {
			if of.Source == "js" && of.Via == "" {
				return tag
			}
		}
		t.Fatal("no server of the JSON source")
		return ""
	}

	plain, err := buildRules(t, sources+rules, nil)
	require.NoError(t, err)
	require.Nil(t, orderOf(plain, "own: A"), "the default writes nothing")
	require.Equal(t, "chacha20_first", orderOf(plain, jsTagOf(plain)))

	require.Nil(t, cipherOf(plain, "ssh1"), "the engine goes by the CPU")
	require.Equal(t, []any{"aes256-ctr"}, cipherOf(plain, "ssh2"))

	result, err := buildRules(t, "\toption tls_cipher_order 'aes_first'\n"+sources+rules, nil)
	require.NoError(t, err)
	require.Equal(t, "aes_first", orderOf(result, "own: A"))
	require.Equal(t, "aes_first", orderOf(result, "own: A via wan2"), "also through another source")
	require.Nil(t, tlsOf(t, result, "own: B")["utls"], "a server without a uTLS fingerprint")
	require.Nil(t, tlsOf(t, result, "own: C"))
	require.Equal(t, "chacha20_first", orderOf(result, jsTagOf(result)), "an outbound JSON that says it itself")
	require.Equal(t, plain.Tags.Outbounds["own: A"].StableHash, result.Tags.Outbounds["own: A"].StableHash, "the identity of the server")
	require.Equal(t, []any{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}, cipherOf(result, "ssh1"))
	require.Equal(t, []any{"aes256-ctr"}, cipherOf(result, "ssh2"), "an outbound JSON that says it itself")
	require.Empty(t, result.Warnings)

	for _, order := range []string{"auto", "", "chacha20_first"} {
		result, err := buildRules(t, "\toption tls_cipher_order '"+order+"'\n"+sources+rules, nil)
		require.NoError(t, err)
		require.Equal(t, string(plain.Config), string(result.Config), "%q is the default", order)
		require.Empty(t, result.Warnings)
	}
	result, err = buildRules(t, "\toption tls_cipher_order 'fastest'\n"+sources+rules, nil)
	require.NoError(t, err)
	require.Nil(t, orderOf(result, "own: A"))
	require.Contains(t, strings.Join(result.Warnings, "\n"), `the cipher order "fastest" is not known (aes_first): the default is used`)
}

// TestExitSelectorTakesOpenConnections: the selector of a rule closes the open connections when
// its choice changes (a server chosen by hand); the URL test under it does not.
func TestExitSelectorTakesOpenConnections(t *testing.T) {
	t.Parallel()
	sources := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n" +
		"\tlist link 'vless://u@a.example:443?security=tls#A'\n" +
		"\tlist link 'vless://u@b.example:443?security=tls#B'\n" +
		"\nconfig source 'one'\n\toption type 'links'\n\toption label 'one'\n" +
		"\tlist link 'vless://u@c.example:443?security=tls#C'\n"
	result, err := buildRules(t, sources+ruleText("two", row("server", "own"))+ruleText("single", row("server", "one")), nil)
	require.NoError(t, err)
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	selectors, tests := 0, 0
	for _, outbound := range config.Outbounds {
		switch outbound["type"] {
		case "selector":
			selectors++
			require.Equal(t, true, outbound["interrupt_exist_connections"], outbound["tag"])
		case "urltest":
			tests++
			require.NotContains(t, outbound, "interrupt_exist_connections", outbound["tag"])
		}
	}
	require.Equal(t, 2, selectors)
	require.Equal(t, 1, tests)
}

// TestExitUDPTest: every URL test of a configuration asks the engine to judge the UDP of its
// servers.
func TestExitUDPTest(t *testing.T) {
	t.Parallel()
	sources := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n" +
		"\tlist link 'vless://u@a.example:443?security=tls#A'\n" +
		"\tlist link 'vless://u@b.example:443?security=tls#B'\n" +
		"\nconfig source 'spare'\n\toption type 'links'\n\toption label 'spare'\n" +
		"\tlist link 'vless://u@c.example:443?security=tls#C'\n" +
		"\tlist link 'vless://u@d.example:443?security=tls#D'\n"
	result, err := buildRules(t, sources+ruleText("main", row("server", "own"), row("fallback", "spare")), nil)
	require.NoError(t, err)
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	tests := 0
	for _, outbound := range config.Outbounds {
		if outbound["type"] == "urltest" {
			tests++
			require.Equal(t, []any{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"}, outbound["udp_test"], outbound["tag"])
		}
	}
	require.GreaterOrEqual(t, tests, 2, "the servers of the rule and the servers of its fallback")
}

// TestExitCheckURLsOfARule: a rule with check URLs of its own is checked with them, and its
// servers are outbounds of its own, apart from the same servers in another rule.
func TestExitCheckURLsOfARule(t *testing.T) {
	t.Parallel()
	sources := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n" +
		"\tlist link 'vless://u@a.example:443?security=tls#A'\n" +
		"\tlist link 'vless://u@b.example:443?security=tls#B'\n" +
		"\nconfig source 'spare'\n\toption type 'links'\n\toption label 'spare'\n" +
		"\tlist link 'vless://u@c.example:443?security=tls#C'\n" +
		"\tlist link 'vless://u@d.example:443?security=tls#D'\n"
	plain := ruleText("main", row("server", "own"))
	video := strings.Replace(ruleText("video", row("server", "own"), row("fallback", "spare")),
		"\tlist user_domains", "\tlist check_url 'https://video.example/generate_204'\n\tlist check_url ' ftp://video.example/x '\n\tlist check_url 'https://video.example/generate_204'\n\tlist user_domains", 1)
	result, err := buildRules(t, sources+plain+video, nil)
	require.NoError(t, err)
	_, outbounds := outboundsOf(t, result)

	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &config))
	urlsOf := func(tag string) any {
		for _, outbound := range config.Outbounds {
			if outbound["tag"] == tag {
				return outbound["urls"]
			}
		}
		t.Fatalf("no outbound %q", tag)
		return nil
	}
	settingsURLs := urlsOf("main-urltest-out")
	require.NotEmpty(t, settingsURLs)
	own := []any{"https://video.example/generate_204"}
	require.Equal(t, own, urlsOf("video-urltest-out"), "the URL once, the one that is no http URL left out")
	require.Contains(t, strings.Join(result.Warnings, "\n"), `rule video: the check URL "ftp://video.example/x" is no http or https URL with a host: it is left out`)

	// the servers of the rule are its own outbounds; the other rule keeps the shared ones
	require.Equal(t, []string{"own: A", "own: B"}, outbounds["main-urltest-out"].Outbounds)
	require.Equal(t, []string{"own: A for video", "own: B for video"}, outbounds["video-urltest-out"].Outbounds)
	require.Contains(t, outbounds, "own: A")
	require.Contains(t, outbounds, "own: A for video")
	require.Equal(t, TagOf{Source: "own", Server: "A", Check: "video"}, outTag(result, "own: A for video"))
	require.Equal(t, TagOf{Source: "own", Server: "A"}, outTag(result, "own: A"))
	require.Equal(t, result.Tags.Outbounds["own: A"].StableHash, result.Tags.Outbounds["own: A for video"].StableHash, "one server: a treatment of it is for both")

	// its fallback's servers too, and the URL test of the fallback is checked with its URLs
	fallback := ""
	for tag, outbound := range outbounds {
		if outbound.Type == "urltest" && slices.Contains(outbound.Outbounds, "spare: C for video") {
			fallback = tag
		}
	}
	require.NotEmpty(t, fallback, "the URL test of the fallback's servers")
	require.Equal(t, own, urlsOf(fallback))
	require.NotContains(t, outbounds, "spare: C", "nobody else uses the servers of the fallback")

	// without the option: nothing of this
	result, err = buildRules(t, sources+plain+ruleText("video", row("server", "own")), nil)
	require.NoError(t, err)
	_, outbounds = outboundsOf(t, result)
	require.Equal(t, []string{"own: A", "own: B"}, outbounds["video-urltest-out"].Outbounds)
	require.NotContains(t, outbounds, "own: A for video")
	// every URL of the rule unusable: the URLs of the settings, the shared servers
	result, err = buildRules(t, sources+plain+strings.Replace(ruleText("video", row("server", "own")), "\tlist user_domains", "\tlist check_url 'video.example'\n\tlist user_domains", 1), nil)
	require.NoError(t, err)
	_, outbounds = outboundsOf(t, result)
	require.Equal(t, []string{"own: A", "own: B"}, outbounds["video-urltest-out"].Outbounds)
}

// dns_rewrite_ttl is a whole number of seconds, as sing-box takes it: anything else, which sing-box
// refused with the whole configuration, is 60 with a warning. A routing_excluded_ips item that is
// no address or subnet is left out with a warning, the others kept (F41).
func TestValuesSingBoxRefuses(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{"60": "60", "0": "0", "+30": "30", "0120": "120", " 45 ": "45", "4294967295": "4294967295"} {
		ttl, whole := rewriteTTL(text)
		require.True(t, whole, text)
		require.Equal(t, want, string(ttl), text)
	}
	for _, text := range []string{"60s", "1.5", "-1", "", "4294967296", "sixty", "1e3"} {
		ttl, whole := rewriteTTL(text)
		require.False(t, whole, text)
		require.Equal(t, "60", string(ttl), text)
	}
	link := "\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@own.example:443#Own'\n" + ruleText("link", row("server", "own"))
	result, err := buildRules(t, "\toption dns_rewrite_ttl '60s'\n\tlist routing_excluded_ips '192.168.1.5'\n\tlist routing_excluded_ips 'printer'\n"+
		"\tlist routing_excluded_ips '192.168.2.0/24 192.168.3.7'\n"+link, nil)
	require.NoError(t, err)
	require.Contains(t, result.Warnings, `dns_rewrite_ttl "60s" is not a whole number of seconds: 60 is used`)
	require.Contains(t, result.Warnings, `routing_excluded_ips: "printer" is no address or subnet; it is left out`)
	config := strings.Join(strings.Fields(string(result.Config)), "")
	require.Contains(t, config, `"rewrite_ttl":60`)
	require.Contains(t, config, `"source_ip_cidr":["192.168.1.5","192.168.2.0/24","192.168.3.7"]`)
	require.NotContains(t, config, "printer")
}
