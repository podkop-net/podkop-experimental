package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/plan"

	"github.com/stretchr/testify/require"
)

// The URL tests podkop makes start with any interval of the server check: that of a rule, of a
// fallback of several servers, of all the fallbacks as one and of a source others connect through.
// Checking the configuration does not find an interval the engine refuses, only its start does.
func TestPlannedGroupsStart(t *testing.T) {
	const sources = "\nconfig source 'one'\n\toption label 'one'\n\toption type 'links'\n\tlist link 'socks5://127.0.0.1:1#A'\n\tlist link 'socks5://127.0.0.1:2#B'\n" +
		"\nconfig source 'two'\n\toption label 'two'\n\toption type 'links'\n\tlist link 'socks5://127.0.0.1:3#C'\n\tlist link 'socks5://127.0.0.1:4#D'\n"
	rule := func(name string, options string) string {
		return "\nconfig section '" + name + "'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains '" + name + ".example'\n" + options +
			"\nconfig member\n\toption section '" + name + "'\n\toption role 'server'\n\toption source 'one'\n\toption via 'two'\n" +
			"\nconfig member\n\toption section '" + name + "'\n\toption role 'fallback'\n\toption source 'two'\n"
	}
	for _, interval := range []string{"", "1m", "30m", "31m", "1h", "1d"} {
		t.Run(interval, func(t *testing.T) {
			settings := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n"
			if interval != "" {
				settings += "\toption urltest_check_interval '" + interval + "'\n"
			}
			settings += sources + rule("x", "\toption server_choice 'loss'\n") + rule("y", "\toption fallback_choice 'balance'\n")
			planned, err := plan.Build(devicesSettings(t, settings), plan.Facts{}, plan.Options{DecodeLink: DecodeLink})
			require.NoError(t, err)
			var made map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(planned.Config, &made))
			// nothing but the outbounds: the start asks for no port of the router
			config, err := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, "outbounds": made["outbounds"]})
			require.NoError(t, err)
			instance, err := Build(config)
			require.NoError(t, err)
			started := instance.Start()
			require.NoError(t, instance.Close(10*time.Second))
			require.NoError(t, started)
		})
	}
}
