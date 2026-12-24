package ctl

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/diag"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/stretchr/testify/require"
)

func TestDNSServerLines(t *testing.T) {
	t.Parallel()
	// one server: the line before the list
	one := &diag.DNS{Type: "doh", Server: "1.1.1.1", ServerAnswers: true, Upstreams: []diag.DNSUpstreamReport{{Type: "doh", Server: "1.1.1.1", Answers: true}}}
	require.Equal(t, []string{"✅ Main DNS: 1.1.1.1 [doh]"}, dnsServerLines(one))

	// the provider alone tells how many servers it has, not their addresses
	provider := &diag.DNS{Type: "provider", Upstreams: []diag.DNSUpstreamReport{{Type: "provider", Providers: []string{"192.0.2.53", "192.0.2.54"}}}}
	require.Equal(t, []string{"❌ Main DNS: the provider's DNS (2 servers known to netifd) (no reply)"}, dnsServerLines(provider))

	list := &diag.DNS{Mode: "fastest", ServerAnswers: true, State: diag.DNSNextServer, Upstreams: []diag.DNSUpstreamReport{
		{Type: "udp", Server: "77.88.8.8"},
		{Type: "provider", Providers: []string{"192.0.2.53"}, Answers: true},
	}}
	require.Equal(t, []string{
		"ℹ️ DNS servers: 2, asked the fastest first",
		"⚠️ DNS 1: 77.88.8.8 [udp] (no reply)",
		"✅ DNS 2: the provider's DNS (1 server known to netifd)",
	}, dnsServerLines(list))
	list.Mode = "order"
	require.Equal(t, "ℹ️ DNS servers: 2, asked in their order", dnsServerLines(list)[0])

	// a server that replies with a refusal is not counted as answering, and says so
	list.Upstreams[0].Refusal = "REFUSED"
	require.Equal(t, "⚠️ DNS 1: 77.88.8.8 [udp] (replies REFUSED)", dnsServerLines(list)[1])
	// a silent server is a failure when no name is looked up, or when podkop does not run
	for _, state := range []diag.DNSState{diag.DNSSilent, diag.DNSNoFallback, diag.DNSNotRouter, diag.DNSNotTold} {
		list.State = state
		require.Equal(t, "❌ DNS 1: 77.88.8.8 [udp] (replies REFUSED)", dnsServerLines(list)[1], state)
	}
	// one that answers late serves the names, slowly
	slow := &diag.DNS{State: diag.DNSWell, Upstreams: []diag.DNSUpstreamReport{{Type: "udp", Server: "77.88.8.8", Answers: true, Slow: 2520 * time.Millisecond}}}
	require.Equal(t, []string{"⚠️ Main DNS: 77.88.8.8 [udp] (slow: it answered after 2.5 s)"}, dnsServerLines(slow))
	// one podkop cannot ask is a failure also while names are looked up without it
	unusable := &diag.DNS{State: diag.DNSByProvider, Upstreams: []diag.DNSUpstreamReport{{Type: "udp", Server: "8.8.8.8:99999", Unusable: true}}}
	require.Equal(t, []string{"❌ Main DNS: 8.8.8.8:99999 [udp] (cannot be used: the port is not a number from 1 to 65535)"}, dnsServerLines(unusable))
	refusing := &diag.DNS{Type: "udp", Server: "77.88.8.8", Upstreams: []diag.DNSUpstreamReport{{Type: "udp", Server: "77.88.8.8", Refusal: "SERVFAIL"}}}
	require.Equal(t, []string{"❌ Main DNS: 77.88.8.8 [udp] (replies SERVFAIL)"}, dnsServerLines(refusing))
}

// What the check of the DNS takes of the running backend: whether sing-box runs, and which DNS servers of
// the provider it asks when the list is silent. The state (diag.DNSState) is decided by these facts.
func TestDNSSettingsOfTheBackend(t *testing.T) {
	t.Parallel()
	known := []string{"192.0.2.53", "8.8.8.8"}
	runs := &api.Status{Running: true}
	const all, none = "192.0.2.53 8.8.8.8", "not asked"
	for name, test := range map[string]struct {
		status  *api.Status
		servers []string
		running bool
		want    string
	}{
		"no backend answers":                     {nil, []string{"9.9.9.9"}, false, none},
		"sing-box does not run":                  {&api.Status{}, []string{"9.9.9.9"}, false, none},
		"the fallback is on":                     {runs, []string{"9.9.9.9"}, true, all},
		"the fallback is off":                    {&api.Status{Running: true, DNSFallbackOff: true}, []string{"9.9.9.9"}, true, none},
		"resolvers of the LAN alone":             {runs, []string{"192.168.1.5", "10.0.0.1"}, true, none},
		"a resolver of the LAN and one outside":  {runs, []string{"192.168.1.5", "8.8.8.8"}, true, all},
		"the one server is one of the provider":  {runs, []string{"8.8.8.8"}, true, "192.0.2.53"},
		"no row is usable":                       {runs, []string{"9.9.9.9:99999"}, true, all},
		"no row is usable, the fallback is off":  {&api.Status{Running: true, DNSFallbackOff: true}, []string{"9.9.9.9:99999"}, true, all},
		"one row is left out, the other in LAN":  {runs, []string{"9.9.9.9:99999", "192.168.1.5"}, true, none},
		"one row is left out, the other asks on": {runs, []string{"9.9.9.9:99999", "8.8.8.8"}, true, "192.0.2.53"},
	} {
		config := new(model.Config)
		for _, server := range test.servers {
			config.Settings.DNSUpstreams = append(config.Settings.DNSUpstreams, model.DNSUpstream{Type: "udp", Server: server})
		}
		got := dnsSettings(config, test.status, func() []string { return known })
		require.Equal(t, test.running, got.Running, name)
		require.Empty(t, got.Providers, name)
		if test.want == none {
			require.Nil(t, got.Fallback, name)
			continue
		}
		require.NotNil(t, got.Fallback, name)
		require.Equal(t, test.want, strings.Join(got.Fallback(), " "), name)
	}
	require.Equal(t, []string{"192.0.2.53", "8.8.8.8"}, known, "the list of the backend is not changed")

	// a row of the provider, and the name of a DNS server, are asked at the same servers
	for _, upstream := range []model.DNSUpstream{{Type: model.DNSTypeProvider}, {Type: "doh", Server: "dns.example"}} {
		config := &model.Config{Settings: model.Settings{DNSUpstreams: []model.DNSUpstream{upstream}}}
		require.Equal(t, known, dnsSettings(config, runs, func() []string { return known }).Providers)
	}

	// the servers are those the running backend tells, and not those netifd has for every uplink
	settings := filepath.Join(t.TempDir(), "podkop")
	require.NoError(t, os.WriteFile(settings, []byte("config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '9.9.9.9'\n"), 0o600))
	call := &Call{Context: context.Background(), env: Environment{Paths: diag.Paths{Settings: settings}}, client: api.Direct{Backend: &backend{provider: known}}}
	require.Equal(t, known, call.dnsSettings(runs).Fallback())
}

// The global check has the lines of the DNS servers and the closing sentence of their state. Its context
// has ended, so that nothing outside is waited for: every server is silent.
func TestGlobalCheckTellsTheDNSState(t *testing.T) {
	t.Parallel()
	ended, end := context.WithCancel(context.Background())
	end()
	settings := filepath.Join(t.TempDir(), "podkop")
	require.NoError(t, os.WriteFile(settings, []byte("config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '192.0.2.1'\n"), 0o600))
	for _, test := range []struct {
		running bool
		state   diag.DNSState
	}{{true, diag.DNSNoFallback}, {false, diag.DNSNotTold}} {
		var output strings.Builder
		call := &Call{Context: ended, Output: &output, Errors: io.Discard, env: Environment{Paths: diag.Paths{Settings: settings}},
			client: api.Direct{Backend: &backend{status: api.Status{Running: test.running, DNSFallbackOff: true}}}}
		require.Zero(t, call.globalCheck())
		lines := strings.Split(output.String(), "\n")
		at := slices.Index(lines, "❌ Main DNS: 192.0.2.1 [udp] (no reply)")
		require.Positive(t, at, output.String())
		require.Equal(t, "❌ DNS on router", lines[at+1])
		if told := dnsStateLines(test.state); len(told) > 0 {
			require.Equal(t, told[0], lines[at+2])
			continue
		}
		for _, text := range dnsStateTexts {
			require.NotContains(t, output.String(), text)
		}
	}
}

// The closing line of the DNS servers: none when all is well and when podkop does not run, a warning
// while names are looked up, a failure otherwise.
func TestDNSStateLines(t *testing.T) {
	t.Parallel()
	for state, mark := range map[diag.DNSState]string{
		diag.DNSNotTold: "", diag.DNSWell: "", diag.DNSNextServer: "⚠️ ", diag.DNSByProvider: "⚠️ ", diag.DNSLate: "⚠️ ",
		diag.DNSPastPodkop: "❌ ", diag.DNSSilent: "❌ ", diag.DNSNoFallback: "❌ ", diag.DNSNotRouter: "❌ ",
	} {
		lines := dnsStateLines(state)
		if mark == "" {
			require.Empty(t, lines, state)
			continue
		}
		require.Equal(t, []string{mark + dnsStateTexts[state]}, lines)
	}
}

// The page has the same sentence for each state, and the same colours: fe-app-podkop keeps them by the
// words of diag.DNSState in checks/dnsState.ts.
func TestDNSStateTexts(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "fe-app-podkop", "src", "podkop", "tabs", "diagnostic", "checks", "dnsState.ts"))
	require.NoError(t, err)
	page := make(map[diag.DNSState]string)
	colours := make(map[diag.DNSState]string)
	unquote := strings.NewReplacer(`\'`, "'", `\"`, `"`)
	for _, found := range regexp.MustCompile(`case '([a-z_]+)':\s*return \{\s*state: '([a-z]+)',\s*text: _\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"),?\s*\)`).FindAllStringSubmatch(string(source), -1) {
		state := diag.DNSState(found[1])
		page[state], colours[state] = unquote.Replace(found[3]+found[4]), found[2]
	}
	require.Equal(t, dnsStateTexts, page)
	for state, colour := range colours {
		require.Equal(t, mark(state.LooksUp(), "warning", "error"), colour, state)
	}
}
