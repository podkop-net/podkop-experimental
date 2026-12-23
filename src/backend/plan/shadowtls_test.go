package plan

import (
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
