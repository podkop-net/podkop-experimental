package plan

import (
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/notice"

	"github.com/stretchr/testify/require"
)

// coverSources are a Shadowsocks server and the ShadowTLS server that covers it, as the guide has them:
// two sources, the second one chosen in the column Through of the row of the first.
const coverSources = "\nconfig source 'ss'\n\toption type 'links'\n\toption label 'ss'\n\tlist link 'ss://YWVzLTEyOC1nY206cA@192.0.2.1:443#SS'\n" +
	"\nconfig source 'cover'\n\toption type 'json'\n\toption label 'cover'\n\toption outbound_json '" +
	`{"type":"shadowtls","server":"192.0.2.1","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"site.example","utls":{"enabled":true,"fingerprint":"chrome"}}}` + "'\n"

// Neither the switch of its source nor a treatment cuts the hello of a ShadowTLS server, which takes it
// only in one record: with the cut every connection through it failed. Where the user turned it on he is
// told so.
func TestNoHelloCutOnShadowTLS(t *testing.T) {
	t.Parallel()
	rules := ruleText("x", row("server", "ss", "via cover"))
	result, err := buildRules(t, coverSources+"\toption hello_cut '1'\n"+rules, nil)
	require.NoError(t, err)
	require.Equal(t, "cover", outboundOf(t, result, "ss via cover")["detour"])
	require.Empty(t, finalMaskOf(t, result, "cover"))
	require.Equal(t, []notice.Notice{{Code: notice.TreatmentLeftOff, Section: "cover", Field: "hello_cut", Names: []string{"cover"}, Args: []string{notice.WhyWholeHello}}}, result.Notices)
	require.Equal(t, []string{"server cover: the cut of the hello of its source breaks ShadowTLS, whose server checks the first message in one piece; it is left off"}, result.Warnings)

	hash := result.Tags.Outbounds["cover"].StableHash
	for _, kind := range []string{"hello_cut", "record_fragment"} {
		result, err = buildRules(t, coverSources+rules+"\nconfig cure\n\toption hash '"+hash+"'\n\toption kind '"+kind+"'\n", nil)
		require.NoError(t, err, kind)
		require.Empty(t, finalMaskOf(t, result, "cover"), kind)
		require.NotContains(t, tlsOf(t, result, "cover"), "record_fragment", kind)
		require.Equal(t, []notice.Notice{{Code: notice.TreatmentLeftOff, Section: "cover", Field: notice.FieldTreatment, Names: []string{"cover"}, Args: []string{notice.WhyWholeHello}}}, result.Notices, kind)
	}

	// a treatment that leaves the hello whole stays
	result, err = buildRules(t, coverSources+rules+"\nconfig cure\n\toption hash '"+hash+"'\n\toption kind 'spoof'\n\toption sni 'mask.example'\n", nil)
	require.NoError(t, err)
	require.Equal(t, "mask.example", tlsOf(t, result, "cover")["spoof"])
	require.Empty(t, result.Notices)
}

// A ShadowTLS server carries nothing by itself: a row of it beside other servers or fallbacks takes
// none, wherever it stands and however it is reached, and the user is told what to do. As the only
// row of a rule it stays, since the one service behind it is reached so. Its outbound stays in the
// configuration in either case: the outbound JSON of another source may connect through it by its tag.
func TestShadowTLSAlone(t *testing.T) {
	t.Parallel()
	const own = "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n\tlist link 'vless://u@own.example:443#Own'\n"
	// one names the source as its way, which is taken as Through; the other the tag of its outbound
	inner := func(name string, detour string) string {
		return "\nconfig source '" + name + "'\n\toption type 'json'\n\toption label '" + name + "'\n\toption outbound_json '" +
			`{"type":"shadowsocks","server":"192.0.2.1","server_port":443,"method":"aes-128-gcm","password":"p","detour":"` + detour + `"}` + "'\n"
	}
	through := inner("inner", "cover") + inner("other", "The cover") +
		strings.NewReplacer("source 'cover'", "source 'second'", "label 'cover'", "label 'The cover'").Replace(coverSources[strings.Index(coverSources, "\nconfig source 'cover'"):])
	told := func(field string) notice.Notice {
		return notice.Notice{Code: notice.ShadowTLSAlone, Section: "x", Field: field, Names: []string{"cover"}}
	}
	left := func(code notice.Code) notice.Notice {
		return notice.Notice{Code: code, Section: "x", Field: notice.FieldServers}
	}
	for _, test := range []struct {
		name      string
		rows      []string
		servers   []string
		fallbacks []string
		notices   []notice.Notice
	}{
		{"beside another server", []string{row("server", "cover"), row("server", "own")}, []string{"own"}, nil, []notice.Notice{told(notice.FieldServers)}},
		{"through another source", []string{row("server", "cover", "via own"), row("server", "own")}, []string{"own"}, nil, []notice.Notice{told(notice.FieldServers)}},
		{"with a fallback", []string{row("server", "cover"), row("fallback", "own")}, nil, []string{"own"}, []notice.Notice{told(notice.FieldServers), left(notice.RuleLeftFallback)}},
		{"with Directly as the fallback", []string{row("server", "cover"), row("fallback", "direct")}, nil, []string{"direct-out"}, []notice.Notice{told(notice.FieldServers), left(notice.RuleLeftDirect)}},
		{"as a fallback", []string{row("server", "own"), row("fallback", "cover")}, []string{"own"}, nil, []notice.Notice{told(notice.FieldFallbacks)}},
		{"alone", []string{row("server", "cover")}, []string{"cover"}, nil, []notice.Notice{told(notice.FieldServers)}},
		{"as the way of another one", []string{row("server", "ss", "via cover"), row("server", "own")}, []string{"ss via cover", "own"}, nil, nil},
		{"as the way an outbound JSON names", []string{row("server", "inner"), row("server", "cover")}, []string{"inner via cover"}, nil, []notice.Notice{told(notice.FieldServers)}},
		{"as the way an outbound JSON names by its tag", []string{row("server", "other"), row("server", "second"), row("server", "cover")}, []string{"other"}, nil,
			[]notice.Notice{{Code: notice.ShadowTLSAlone, Section: "x", Field: notice.FieldServers, Names: []string{"The cover"}}, told(notice.FieldServers)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			result, err := buildRules(t, coverSources+own+through+ruleText("x", test.rows...), nil)
			require.NoError(t, err)
			require.Len(t, result.Rules, 1)
			exit := result.Rules[0]
			require.Equal(t, test.servers, exit.Servers)
			var fallbacks []string
			for _, tier := range exit.Tiers {
				fallbacks = append(fallbacks, tier.Tag)
			}
			require.Equal(t, test.fallbacks, fallbacks)
			require.Equal(t, test.notices, result.Notices)
			covers := 0
			for tag, outbound := range result.Tags.Outbounds {
				if outbound.Source == "cover" {
					require.Equal(t, "shadowtls", outboundOf(t, result, tag)["type"])
					covers++
				}
			}
			require.Equal(t, 1, covers)
		})
	}
}
