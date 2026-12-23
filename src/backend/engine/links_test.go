package engine

import (
	"encoding/json"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend"
	"github.com/podkop-net/podkop-experimental/src/backend/model"

	"github.com/sagernet/sing-box/common/sharelink"
	"github.com/stretchr/testify/require"
)

// A link is decoded without sing-box building its outbound; CheckLink builds it and tells why
// this sing-box cannot use it, without what the link keeps secret.
func TestDecodeLinkDoesNotBuild(t *testing.T) {
	const canary = "CANARY0f6d2c"
	const uuid = "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"
	// a REALITY key that is none: the decoder takes it, the outbound cannot be built
	link := "vless://" + uuid + "@example.org:443?security=reality&pbk=" + canary + "&sid=01"
	_, _, err := DecodeLink(link)
	require.NoError(t, err)
	err = CheckLink(link, false)
	require.Error(t, err)
	require.NotContains(t, err.Error(), canary)
	require.NotContains(t, err.Error(), uuid)
	require.NoError(t, CheckLink("socks5://203.0.113.15:1080", false))
	// what the decoder refuses is refused by both
	_, _, err = DecodeLink("vless://broken")
	require.Error(t, err)
	require.Error(t, CheckLink("vless://broken", false))
}

// The protocols the rows of the rules choose servers by (model.Protocols) are the types of the
// outbounds the links make: every scheme the decoder reads is of one of them, by model.LinkProtocol
// (the page counts the servers of a row by it) as by the type of the outbound (the plan goes by it),
// and each of them has a scheme and the options of this sing-box.
func TestLinkProtocols(t *testing.T) {
	schemes := sharelink.Schemes()
	require.GreaterOrEqual(t, len(schemes), 18)
	found := make(map[string]bool)
	for scheme, kind := range schemes {
		require.Equal(t, kind, model.LinkProtocol(scheme+"://host.example:443"), scheme)
		require.Contains(t, model.Protocols, kind, scheme)
		found[kind] = true
	}
	for _, protocol := range model.Protocols {
		require.True(t, found[protocol], "no link makes a server of %s", protocol)
		require.NotNil(t, outboundOptions(protocol), protocol)
	}

	// links read: the type of the outbound is the protocol of the link
	const uuid = "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"
	for _, link := range []string{
		"vless://" + uuid + "@example.org:443?security=tls&sni=example.org",
		"trojan://p@example.org:443?sni=example.org",
		"ss://aes-256-gcm:p@example.org:8388",
		"hy2://p@example.org:443/?sni=example.org",
		"hysteria2://p@example.org:443/?sni=example.org",
		"tuic://" + uuid + ":p@example.org:443?sni=example.org",
		"socks5h://example.org:1080",
		"https://u:p@example.org:8443",
		"anytls://p@example.org:443?sni=example.org",
		"naive+https://u:p@example.org:443",
	} {
		content, _, err := DecodeLink(link)
		require.NoError(t, err, link)
		var outbound struct {
			Type string `json:"type"`
		}
		require.NoError(t, json.Unmarshal(content, &outbound))
		require.Equal(t, outbound.Type, model.LinkProtocol(link), link)
	}
}

// The reason of a refused outbound is told without the engine's advice about its own packages or
// a build: an outbound podkop-exp leaves out names podkop-exp-full, naive only where that package
// has it, and a whole configuration is told so too (the engine's texts: include/
// podkop_full_stub.go and naive_outbound_stub.go of podkop-engine; TestCheckLinkWordsTheBuild
// has this very engine's).
func TestRefusalWords(t *testing.T) {
	t.Parallel()
	words := func(text string, naiveInFull bool) string {
		message, advice := refusalOf(text, naiveInFull)
		return message + advice
	}
	const slimStub = " (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full"
	for _, naiveInFull := range []bool{true, false} {
		vmess := "vmess outbound is not included in this build" + slimStub
		require.Equal(t, "vmess outbound is not included in this build: podkop-exp-full has it", words(vmess, naiveInFull))
		require.Equal(t, "initialize outbound[7]: vmess outbound is not included in this build: podkop-exp-full has it",
			words("initialize outbound[7]: "+vmess, naiveInFull))
		other := "the mKCP transport is not supported"
		require.Equal(t, other, words(other, naiveInFull))
		require.Equal(t, "QUIC is not included in this build", words("QUIC is not included in this build, rebuild with -tags with_quic", naiveInFull))
	}
	slimNaive := "naive outbound is not included in this build" + slimStub
	fullNaive := "naive outbound is not included in this build, rebuild with -tags with_naive_outbound"
	require.Equal(t, "naive outbound is not included in this build: podkop-exp-full has it", words(slimNaive, true))
	require.Equal(t, "initialize outbound[2]: naive outbound is not included in this build: podkop-exp-full has it", words("initialize outbound[2]: "+slimNaive, true))
	require.Equal(t, "naive outbound is not included in this build", words(fullNaive, true), "a lab's build: podkop_full without cronet")
	const nowhere = "naive outbound is not included in this build: no podkop-exp package has it for this router's architecture"
	require.Equal(t, nowhere, words(slimNaive, false))
	require.Equal(t, nowhere, words(fullNaive, false))
	require.Equal(t, "initialize outbound[2]: "+nowhere, words("initialize outbound[2]: "+fullNaive, false))
}

// The words of this very engine for a link of each protocol of podkop-exp-full: taken where the
// build has the outbound, refused where it has not, with the package that has it, or with none
// when no package of this router's architecture has naive (podkop_naive_arch: the architectures
// of podkop/naive.pkgarchs). A secret of the link that is also a word of the advice (a password
// "full", a user "engine") leaves the advice whole: it is put after the secrets are masked.
func TestCheckLinkWordsTheBuild(t *testing.T) {
	const leftOut = " outbound is not included in this build"
	const inFull = ": podkop-exp-full has it"
	const nowhere = ": no podkop-exp package has it for this router's architecture"
	for _, link := range []string{
		"vmess://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?type=ws",
		"hysteria://example.org:443?auth=full&peer=example.org&upmbps=10&downmbps=50",
		"anytls://full@example.org:443?sni=example.org",
	} {
		err := CheckLink(link, false)
		if podkop.Build != "slim" {
			require.NoError(t, err, link)
			continue
		}
		require.EqualError(t, err, model.LinkProtocol(link)+leftOut+inFull, link)
	}
	for _, link := range []string{"naive+https://engine:full@example.org:443", "naive+https://u:p@example.org:443"} {
		err := CheckLink(link, false)
		switch {
		case podkop.Naive:
			require.NoError(t, err, link)
		case naiveInFull && podkop.Build == "slim":
			require.EqualError(t, err, "naive"+leftOut+inFull, link)
		case naiveInFull:
			// a build with podkop_full and without cronet where the package has it: a lab's only
			require.EqualError(t, err, "naive"+leftOut, link)
		default:
			require.EqualError(t, err, "naive"+leftOut+nowhere, link)
		}
	}
}

// The check of a whole configuration words an outbound the build leaves out as a link's check
// does: podkop's package, not the engine's (an outbound JSON names any type of sing-box).
func TestCheckWordsTheWholeConfiguration(t *testing.T) {
	_, err := Check([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct-out"},` +
		`{"type":"ssh","tag":"box","server":"192.0.2.2","server_port":22,"user":"u","password":"p"}]}`))
	if podkop.Build != "slim" {
		require.NoError(t, err)
		return
	}
	require.EqualError(t, err, "initialize outbound[1]: ssh outbound is not included in this build: podkop-exp-full has it")
}

// The Tor outbound of an outbound JSON: what sing-box does not permit is told before anything is
// built, by sing-box's own rule, and permitted with the setting. sing-box itself takes the
// configuration and keeps the outbound closed: nobody but this question tells the page.
func TestTorRestrictedOutbound(t *testing.T) {
	quiet := []byte(`{"type":"tor","tag":"t","extra_args":["--quiet"]}`)
	if podkop.Build == "slim" {
		require.Empty(t, TorRestricted(quiet), "the build has no Tor: that is another refusal")
		_, err := CheckOutbound(quiet, false)
		var notIncluded *NotIncluded
		require.ErrorAs(t, err, &notIncluded)
		return
	}
	require.Equal(t, "extra_args: arguments for tor", TorRestricted(quiet))
	_, err := CheckOutbound(quiet, false)
	var restricted *TorNotPermitted
	require.ErrorAs(t, err, &restricted)
	require.Equal(t, "extra_args: arguments for tor", restricted.Why)
	_, err = CheckOutbound(quiet, true)
	require.NoError(t, err)
	_, err = Check([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"d"},` + string(quiet) + `]}`))
	require.NoError(t, err, "no other outbound is to stop for it")
	require.Empty(t, TorRestricted([]byte(`{"type":"tor","tag":"t"}`)))
	require.Empty(t, TorRestricted([]byte(`{"type":"socks","server":"192.0.2.1","server_port":1080}`)))
	// refused for another reason, which the check tells
	for _, broken := range []string{`{"type":"tor","tag":"t","no_such_option":1}`, `{"type":"tor","tag":"t","extra_args":["--quiet"],"no_such_option":1}`} {
		require.Empty(t, TorRestricted([]byte(broken)))
		_, err = CheckOutbound([]byte(broken), false)
		require.ErrorContains(t, err, "no_such_option")
	}
}

// No link brings a Tor outbound, so no subscription does: neither by its scheme nor by the path of
// an option (a list of links; subscription.TestSingBoxTypes for a sing-box JSON).
func TestNoTorOfALink(t *testing.T) {
	for _, link := range []string{
		"tor://192.0.2.1:9050#t",
		"socks5://192.0.2.1:9050?sb.type=tor#t",
		"socks5://192.0.2.1:9050?sb.type=tor&sb.extra_args=--quiet#t",
	} {
		content, _, err := DecodeLink(link)
		if err == nil {
			require.NotContains(t, string(content), `"tor"`, link)
			require.NotContains(t, string(content), "extra_args", link)
			continue
		}
		require.Error(t, CheckLink(link, false))
	}
}

// An outbound JSON is built alone: what it names of the configuration around it is no fault of it,
// and the words of sing-box about it come without what the user wrote in it.
func TestCheckJSON(t *testing.T) {
	require.NoError(t, CheckJSON([]byte(`{"type":"socks","server":"proxy.example","server_port":1080,"detour":"another","domain_resolver":{"server":"dns-none"}}`), false))
	require.EqualError(t, CheckJSON([]byte(`[]`), false), "it is not a JSON object")
	for _, test := range []struct{ outbound, says string }{
		{`{"type":"brook","server":"canary.example","server_port":1}`, "unknown outbound type: brook"},
		{`{"type":"vless","server":"canary.example","server_port":443,"uuid":"canary-uuid","tls":{"enabled":true,"server_name":"canary.example","utls":{"enabled":true},"reality":{"enabled":true,"public_key":"canary-key"}}}`, "public_key"},
		{`{"type":"shadowsocks","server":"canary.example","server_port":443,"method":"rot13","password":"canary"}`, "rot13"},
		{`{"type":"socks","server":"canary.example","server_port":"canary"}`, ""},
		{`{"type":"trojan","server":"canary.example","server_port":443,"password":"canary","tls":{"enabled":true,"certificate_path":"/etc/canary/x.pem"}}`, ""},
	} {
		err := CheckJSON([]byte(test.outbound), false)
		require.ErrorContains(t, err, test.says, test.outbound)
		require.NotContains(t, err.Error(), "canary", test.outbound)
		require.NotContains(t, err.Error(), "outbound[0]", test.outbound)
		require.NotContains(t, err.Error(), "outbounds[0]", test.outbound)
	}
	// a group is no worse for being alone: what it chooses from is the plan's to see
	for _, group := range []string{
		`{"type":"selector","tag":"own","outbounds":["a","b","direct-out"],"default":"b"}`,
		`{"type":"urltest","tag":"own","outbounds":["a","b"],"fallbacks":["c"],"detour":"gone"}`,
	} {
		require.NoError(t, CheckJSON([]byte(group), false), group)
	}
	require.ErrorContains(t, CheckJSON([]byte(`{"type":"urltest","outbounds":[]}`), false), "missing")
	require.Error(t, CheckJSON([]byte(`{"type":"selector","tag":"own","outbounds":["own"]}`), false), "a group of itself")
	// a Tor outbound is checked with the setting tor_unrestricted
	if podkop.Build != "slim" {
		quiet := []byte(`{"type":"tor","tag":"own","extra_args":["--quiet"]}`)
		require.EqualError(t, CheckJSON(quiet, false), "extra_args: arguments for tor; the setting tor_unrestricted permits it")
		require.NoError(t, CheckJSON(quiet, true))
	}
	err := CheckJSON([]byte(`{"type":"ssh","server":"192.0.2.2","server_port":22,"user":"u","password":"p"}`), false)
	if podkop.Build != "slim" {
		require.NoError(t, err)
		return
	}
	var notIncluded *NotIncluded
	require.ErrorAs(t, err, &notIncluded)
	require.Equal(t, "ssh", notIncluded.Protocol)
	require.True(t, notIncluded.Full)
	require.EqualError(t, err, "ssh outbound is not included in this build: podkop-exp-full has it")
	require.EqualError(t, &NotIncluded{Protocol: "ssh", Full: true}, err.Error())
	// of a link too, and of a whole configuration
	require.ErrorAs(t, CheckLink("vmess://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?type=ws", false), &notIncluded)
	require.Equal(t, "vmess", notIncluded.Protocol)
	_, err = Check([]byte(`{"outbounds":[{"type":"direct","tag":"d"},{"type":"tor","tag":"t"}]}`))
	require.ErrorAs(t, err, &notIncluded)
	require.Equal(t, "tor", notIncluded.Protocol)
}
