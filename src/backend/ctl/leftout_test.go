package ctl

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// The global check, which people paste for help, has what the settings ask for and do not get.
func TestLeftOutLines(t *testing.T) {
	t.Parallel()
	parsed, err := uci.Parse([]byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" +
		"\nconfig source 'src1'\n\toption label 'My VPS'\n\toption type 'links'\n\tlist link 'socks5://a.example:1080'\n\nconfig section 'main'\n"))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	require.Empty(t, leftOutLines(api.Result{}, config))
	require.Equal(t, []string{
		"⚠️ Of the settings, left out or changed:",
		"\tsource My VPS (src1) (link): Left out: NL. This package has no protocol vmess: the package podkop-exp-full has it.",
		"\trule main (servers): It has no server it can use: its connections are refused.",
		"\tsettings (ipv6_routing): The router has no IPv6: IPv6 goes past podkop.",
		"ℹ️ Worth knowing of the settings:",
		"\tsource My VPS (src1) (link): The certificate is not checked for A, … (in all: 3): the link asks for that. Anyone on the way can pose as this server.",
		"\tand 7 more: the first 20 are shown, the log has them all",
	}, leftOutLines(api.Result{Notices: []notice.Item{
		{Code: notice.ServerNotInBuild, Section: "src1", Field: "link", Names: []string{"NL"}, Count: 1, Args: []string{"vmess", "full"}},
		{Code: notice.RuleLeftRefused, Section: "main", Field: "servers", Count: 1},
		{Code: notice.IPv6Missing, Section: "settings", Field: "ipv6_routing", Count: 1},
		{Code: notice.TLSNotVerified, Note: true, Section: "src1", Field: "link", Names: []string{"A"}, Count: 3},
	}, NoticesMore: 7}, config))
}

// "Additional marking rules found" is said when there are some, and only then.
func TestForeignMarkLines(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{"✅ No other marking rules found"}, foreignMarkLines(nil))
	require.Equal(t, []string{"⚠️  Additional marking rules found:", "\tchain inet fw4 mangle_prerouting sets a packet mark"}, foreignMarkLines([]string{"inet fw4 mangle_prerouting"}))
}
