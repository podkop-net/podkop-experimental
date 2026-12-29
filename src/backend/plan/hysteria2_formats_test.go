//go:build with_quic && with_utls && with_clash_api

package plan_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/render"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// providersOwnMode is a configuration of sing-box whose Hysteria2 server says io_mode itself.
const providersOwnMode = `{"outbounds":[{"type":"hysteria2","tag":"Own","server":"h.example.net","server_port":443,"password":"p","io_mode":"batch",
	"tls":{"enabled":true,"server_name":"h.example.net"}}]}`

// A Hysteria2 server of a subscription has its data moved by one goroutine of sing-box in every format
// a provider sends (links, Xray JSON, sing-box JSON), with obfs, port hopping and a pinned certificate
// too, and whatever the provider's own configuration says of it: how the data is moved is a setting of
// the router. sing-box takes the configuration, and with the setting that asks for the way of before too.
func TestHysteria2ModeOfEveryFormat(t *testing.T) {
	t.Parallel()
	bodies := map[string][]byte{"the provider's own io_mode": []byte(providersOwnMode)}
	files, err := filepath.Glob("../subscription/testdata/remnawave/hy2-*/*")
	require.NoError(t, err)
	formats := make(map[string]bool)
	for _, file := range files {
		if name := filepath.Base(file); name != "links.txt" && name != "xray.json" && name != "singbox.json" {
			continue
		}
		formats[filepath.Base(file)] = true
		bodies[strings.TrimPrefix(file, "../subscription/testdata/remnawave/")], err = os.ReadFile(file)
		require.NoError(t, err)
	}
	require.Len(t, formats, 3, "a format has no case")
	servers := 0
	for _, name := range slices.Sorted(maps.Keys(bodies)) {
		list, err := subscription.ParseList(t.Context(), bodies[name], subscription.Codec{Decode: engine.DecodeLink, Normalize: engine.NormalizeOutbound})
		require.NoError(t, err, name)
		var taken []plan.SubscriptionServer
		want := 0
		for _, server := range list.Servers {
			if !server.Usable() {
				continue
			}
			taken = append(taken, plan.SubscriptionServer{Name: server.Name, Link: server.Link})
			if model.LinkProtocol(server.Link) == "hysteria2" {
				want++
			}
		}
		if want == 0 {
			// Xray JSON has no server for one of them (testdata: its notes.txt)
			t.Logf("%s: no Hysteria2 server that can be used", name)
			continue
		}
		servers += want
		for _, old := range []string{"", "\toption hysteria2_old_mode '1'\n"} {
			parsed, err := uci.Parse([]byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" + old +
				"\nconfig source 'sub'\n\toption type 'subscription'\n\toption url 'https://sub.example/s'\n" +
				"\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'a.example'\n" +
				"\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source 'sub'\n"))
			require.NoError(t, err)
			config, err := model.Load(parsed)
			require.NoError(t, err)
			result, err := plan.Build(config, plan.Facts{}, plan.Options{DecodeLink: engine.DecodeLink, RuleSetDir: t.TempDir(),
				Servers: map[string][]plan.SubscriptionServer{"sub": taken}})
			require.NoError(t, err, name)
			require.Equal(t, want, hysteria2Servers(t, result.Config, old != ""), name)
			for _, file := range result.FileOrder {
				require.NoError(t, render.WriteFile(file, result.Files[file]), name)
			}
			_, err = render.Check(result.Config, result.Links)
			require.NoError(t, err, name)
		}
	}
	require.GreaterOrEqual(t, servers, 13)
}

// hysteria2Servers fails a configuration with a Hysteria2 server that has not the io_mode of the
// settings (old: hysteria2_old_mode), and tells how many it has.
func hysteria2Servers(t *testing.T, config []byte, old bool) int {
	t.Helper()
	var document struct {
		Outbounds []struct {
			Type   string  `json:"type"`
			Tag    string  `json:"tag"`
			IOMode *string `json:"io_mode"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(config, &document); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, outbound := range document.Outbounds {
		switch {
		case outbound.Type != "hysteria2":
			if outbound.IOMode != nil {
				t.Errorf("%s of the type %s has io_mode", outbound.Tag, outbound.Type)
			}
			continue
		case old && outbound.IOMode != nil:
			t.Errorf("%s has io_mode %s, and the settings ask for the way of before", outbound.Tag, *outbound.IOMode)
		case !old && (outbound.IOMode == nil || *outbound.IOMode != model.Hysteria2IOMode):
			t.Errorf("the Hysteria2 server %s has not io_mode %s", outbound.Tag, model.Hysteria2IOMode)
		}
		count++
	}
	return count
}
