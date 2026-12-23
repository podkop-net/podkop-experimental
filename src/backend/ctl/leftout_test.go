package ctl

import (
	"errors"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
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

// What check_links tells of what a person pastes: the name of the server, why it is not taken as a
// code, and never the text itself.
func TestCheckLink(t *testing.T) {
	t.Parallel()
	const vmess = "vmess://eyJwcyI6IkZyYW5rZnVydCAxIiwiYWRkIjoiYS5leGFtcGxlIiwiaWQiOiJiODMxMzgxZC02MzI0LTRkNTMtYWQ0Zi04Y2RhNDhiMzA4MTEifQ=="
	call := &Call{env: Environment{
		CheckLink: func(link string, _ bool) error {
			switch link {
			case vmess:
				return &engine.NotIncluded{Protocol: "vmess", Full: true}
			case "vless://b":
				return errors.New("missing server port")
			}
			return nil
		},
		CheckJSON: func([]byte, bool) error { return &engine.NotIncluded{Protocol: "naive"} },
	}}
	file := "[Interface]\nPrivateKey = SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB+ed4eEE7YnRc=\n[Peer]"
	for _, test := range []struct {
		text   string
		ofFile bool
		result LinkCheck
	}{
		{"socks5://a.example:1080#My%20VPS", false, LinkCheck{OK: true, Name: "My VPS"}},
		{vmess, false, LinkCheck{Error: "vmess outbound is not included in this build: podkop-exp-full has it", Code: notice.ServerNotInBuild, Args: []string{"vmess", "full"}, Name: "Frankfurt 1"}},
		{"vless://b", false, LinkCheck{Error: "missing server port", Code: notice.ServerRefused, Args: []string{"missing server port"}}},
		{file, false, LinkCheck{Error: notice.WireGuardFile.Text(), Code: notice.WireGuardFile}},
		{"PrivateKey", true, LinkCheck{Error: notice.WireGuardFile.Text(), Code: notice.WireGuardFile}},
		{"socks5://a.example:1080", true, LinkCheck{OK: true}},
		{"vpn://AAAAAAAAAAAA", false, LinkCheck{Error: notice.AmneziaKey.Text(), Code: notice.AmneziaKey}},
		{" {\"type\":\"naive\"}", false, LinkCheck{Error: "naive outbound is not included in this build: no podkop-exp package has it for this router's architecture", Code: notice.ServerNotInBuild, Args: []string{"naive", "nowhere"}}},
		{"{\"type\":", false, LinkCheck{Error: notice.OutboundUnreadable.Text(), Code: notice.OutboundUnreadable}},
	} {
		require.Equal(t, test.result, call.checkLink(test.text, test.ofFile), test.text)
	}
	require.False(t, (&Call{}).checkLink("socks5://a.example:1080", false).OK)
}
