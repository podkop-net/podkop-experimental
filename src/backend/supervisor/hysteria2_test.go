//go:build with_quic && with_utls

package supervisor

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/engine"

	"github.com/stretchr/testify/require"
)

// The way the data of the Hysteria2 servers is moved changes with the setting at Save & Apply, there and
// back, without a new sing-box: the Hysteria2 servers are replaced, the others stay. What the block
// detector makes its copies of (detect.Server.Content) and what the test of a server asks through is the
// outbound that runs, so theirs change with it.
func TestHysteria2ModeApplied(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	write := func(setting string) {
		text := leftOutSettings(f.directory, map[string][]string{
			"own": {goodLink, "hysteria2://p@203.0.113.21:443?sni=a.example#HY"},
			"js2": {`{"type":"hysteria2","server":"203.0.113.22","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example"}}`},
		}, [][]string{{"one", "server own", "server js2"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(text, "\nconfig source", setting+"\nconfig source", 1)), 0o644))
	}
	modes := func() map[string]string {
		found := make(map[string]string)
		for _, server := range engine.ServersOf(s.current.result.Config) {
			var outbound struct {
				Type   string `json:"type"`
				IOMode string `json:"io_mode"`
			}
			require.NoError(t, json.Unmarshal(server.Content, &outbound))
			if outbound.Type == "hysteria2" {
				found[server.Tag] = outbound.IOMode
			}
		}
		return found
	}
	byOne := map[string]string{"own: HY": "one", "js2": "one"}

	write("")
	result := s.Boot()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	defer s.Stop()
	require.Empty(t, result.Notices)
	require.Equal(t, byOne, modes())
	first := s.current.instance

	write("\toption hysteria2_old_mode '1'\n")
	result = s.Apply()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	require.Equal(t, map[string]string{"own: HY": "", "js2": ""}, modes())
	require.Same(t, first, s.current.instance, "%v", f.lines())
	// the two servers, and the group and the selector of the rule they are in
	require.Contains(t, strings.Join(f.lines(), "\n"), "the servers of the groups are replaced (0 new outbounds, 4 rebuilt, 0 taken out;")

	write("")
	result = s.Apply()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	require.Equal(t, byOne, modes())
	require.Same(t, first, s.current.instance, "%v", f.lines())
}
