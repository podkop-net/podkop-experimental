package plan

import (
	"fmt"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// helloServer is an outbound JSON of a VLESS server: the end of its address, its uTLS options and its
// transport.
const helloServer = `{"type":"vless","server":"192.0.2.%d","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"a.example"%s}%s}`

func buildHellos(t *testing.T, settings string, noAES bool) *Result {
	t.Helper()
	parsed, err := uci.Parse([]byte(settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	result, err := Build(config, Facts{NoAES: noAES}, Options{DecodeLink: func(link string) ([]byte, []string, error) {
		host, fingerprint, _ := strings.Cut(link, "?fp=")
		fingerprint, name, _ := strings.Cut(fingerprint, "#")
		return []byte(`{"type":"vless","tag":"` + name + `","server":"` + strings.TrimPrefix(host, "vless://") + `","server_port":443,"uuid":"u","tls":{"enabled":true,` +
			`"reality":{"enabled":true},"utls":{"enabled":true,"fingerprint":"` + fingerprint + `"}}}`), nil, nil
	}})
	require.NoError(t, err)
	return result
}

// On a CPU without the AES instructions the fingerprints without an order for one give way to that of
// Chrome, in the links of the user and of a subscription and in an outbound JSON, for the download leg of
// XHTTP too, and the log tells it once for a source. With them, and when the user asks for AES, every
// server connects with its own. The identity of a server is that of its link either way: its treatment
// stays attached.
func TestStandInFingerprint(t *testing.T) {
	t.Parallel()
	links := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n"
	for index, fingerprint := range []string{"chrome", "safari", "ios", "qq", "android", "360", "firefox", "edge", "random", "randomized", "safari"} {
		links += fmt.Sprintf("\tlist link 'vless://192.0.2.%d?fp=%s#%d-%s'\n", index+1, fingerprint, index, fingerprint)
	}
	outbound := func(name string, utls string, transport string) string {
		return "\nconfig source '" + name + "'\n\toption type 'json'\n\toption label '" + name + "'\n\toption outbound_json '" + fmt.Sprintf(helloServer, len(name)+100, utls, transport) + "'\n"
	}
	settings := func(order string) string {
		return "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" + order + links +
			outbound("plain", `,"utls":{"enabled":true,"fingerprint":"ios"}`, "") +
			outbound("ordered", `,"utls":{"enabled":true,"fingerprint":"ios","cipher_order":"auto"}`, "") +
			outbound("off", `,"utls":{"enabled":false,"fingerprint":"ios"}`, "") +
			outbound("h3", `,"alpn":["h3"],"utls":{"enabled":true,"fingerprint":"ios"}`, `,"transport":{"type":"xhttp"}`) +
			outbound("legs", `,"utls":{"enabled":true,"fingerprint":"firefox"}`, `,"transport":{"type":"xhttp","download":{"server":"192.0.2.99","server_port":443,"tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"qq"}}}}`) +
			strings.Replace(coverSources[strings.Index(coverSources, "\nconfig source 'cover'"):], `"fingerprint":"chrome"`, `"fingerprint":"ios"`, 1) +
			ruleText("x", row("server", "own"), row("server", "plain"), row("server", "ordered"), row("server", "off"), row("server", "h3"), row("server", "legs"), row("server", "cover"),
				row("server", "plain", "via own"))
	}
	fingerprints := func(result *Result) map[string]string {
		found := make(map[string]string)
		for tag, of := range result.Tags.Outbounds {
			if of.StableHash == "" {
				continue
			}
			utls, _ := tlsOf(t, result, tag)["utls"].(map[string]any)
			text, _ := utls["fingerprint"].(string)
			if order, _ := utls["cipher_order"].(string); order != "" {
				text += " " + order
			}
			if transport, _ := outboundOf(t, result, tag)["transport"].(map[string]any); transport["download"] != nil {
				utls = transport["download"].(map[string]any)["tls"].(map[string]any)["utls"].(map[string]any)
				text += ", " + utls["fingerprint"].(string)
				if order, _ := utls["cipher_order"].(string); order != "" {
					text += " " + order
				}
			}
			found[tag] = text
		}
		return found
	}
	own := map[string]string{
		"own: 0-chrome": "chrome", "own: 1-safari": "safari", "own: 2-ios": "ios", "own: 3-qq": "qq", "own: 4-android": "android", "own: 5-360": "360",
		"own: 6-firefox": "firefox", "own: 7-edge": "edge", "own: 8-random": "random", "own: 9-randomized": "randomized", "own: 10-safari": "safari",
		"plain": "ios", "plain via own": "ios", "ordered": "ios auto", "off": "ios", "h3": "ios", "legs": "firefox, qq", "cover": "ios",
	}
	withAES := buildHellos(t, settings(""), false)
	require.Equal(t, own, fingerprints(withAES))

	without := buildHellos(t, settings(""), true)
	replaced := map[string]string{"plain": "chrome", "plain via own": "chrome", "legs": "firefox, chrome"}
	for tag, fingerprint := range own {
		if strings.HasPrefix(tag, "own: ") && model.StandInFingerprint(fingerprint) != "" {
			replaced[tag] = "chrome"
		}
		if replaced[tag] == "" {
			replaced[tag] = fingerprint
		}
	}
	require.Equal(t, replaced, fingerprints(without))
	for tag, of := range withAES.Tags.Outbounds {
		require.Equal(t, of.StableHash, without.Tags.Outbounds[tag].StableHash, tag)
		require.Equal(t, of.BeforeHash, without.Tags.Outbounds[tag].BeforeHash, tag)
	}
	var said []string
	for _, line := range without.Warnings {
		if strings.Contains(line, "fingerprint") {
			line, _, _ = strings.Cut(line, " connect with")
			said = append(said, line)
		}
	}
	require.Equal(t, []string{
		"the source own: its servers with the TLS fingerprint safari, ios, qq, android, 360",
		"the source plain: its servers with the TLS fingerprint ios",
		"the source legs: its servers with the TLS fingerprint qq",
	}, said)
	standsIn := make(map[string]bool)
	for _, link := range without.Links {
		standsIn[link.Tag] = link.StandIn
	}
	require.True(t, standsIn["own: 4-android"])
	require.True(t, standsIn["legs"])
	require.False(t, standsIn["own: 0-chrome"])
	require.False(t, standsIn["cover"])

	// the user asks for AES: each with its own, on both legs
	asked := buildHellos(t, settings("\toption tls_cipher_order 'aes_first'\n"), true)
	kept := make(map[string]string)
	for tag, fingerprint := range own {
		kept[tag] = strings.ReplaceAll(fingerprint, ",", " aes_first,") + " aes_first"
	}
	kept["ordered"], kept["off"], kept["h3"] = "ios auto", "ios", "ios"
	require.Equal(t, kept, fingerprints(asked))
	require.NotContains(t, strings.Join(asked.Warnings, "\n"), "fingerprint")
}
