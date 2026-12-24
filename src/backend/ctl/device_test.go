package ctl

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"

	"github.com/stretchr/testify/require"
)

const (
	asksElsewhere = "ip saddr 192.168.78.10 ip daddr 8.8.8.8 ip protocol udp udp sport 40000 udp dport 53"
	asksRouter    = "ip saddr 192.168.78.10 ip daddr 192.168.78.1 ip protocol udp udp sport 40000 udp dport 53"
)

// traced are the lines of a trace of one packet that passed the chain with the rule, if any.
func traced(packet string, chain string, rule string) []string {
	lines := []string{"trace id 1 inet PodkopTrace trace packet: iif \"br-lan\" " + packet, "trace id 1 " + chain + " packet: iif \"br-lan\" " + packet}
	if rule != "" {
		lines = append(lines, "trace id 1 "+chain+" rule "+rule)
	}
	return lines
}

// Why the DNS questions of a browser did not come to podkop: the word and the facts the page has its
// sentence from, beside what the global check tells of the same.
func TestBrowserAnswer(t *testing.T) {
	t.Parallel()
	hooks := map[string]string{"inet fw4 forward": "forward", "inet fw4 input": "input", "inet foreign dstnat": "prerouting", "inet fw4 forward_lan": ""}
	device := &deviceCheck{label: "0a1b2c3d4e5f", port: 40001, sources: []string{"br-lan"}}
	none := &api.ProbeResult{}
	router := []netip.Addr{netip.MustParseAddr("192.168.78.1")}
	const asked = "192.168.78.10"
	for name, test := range map[string]struct {
		facts  deviceFacts
		want   browserAnswer
		report string
		client string
	}{
		"all is well": {deviceFacts{result: &api.ProbeResult{DNS: true, Connection: true, Client: "192.168.78.10", Address: "198.18.0.9"}},
			browserAnswer{DNS: true, Connection: true}, "✅ The DNS question of this device came to podkop", "192.168.78.10"},
		"the connection did not come": {deviceFacts{result: &api.ProbeResult{DNS: true, Address: "198.18.0.9"}, hooks: hooks},
			browserAnswer{DNS: true}, "✅ The DNS question of this device came to podkop", ""},
		"another DNS server": {deviceFacts{result: none, hooks: hooks, traced: traced(asksElsewhere, "inet fw4 forward", "")},
			browserAnswer{Reason: "other_server", Device: asked, Server: "8.8.8.8"}, "asks the DNS server 8.8.8.8, not the router", "192.168.78.10"},
		"the router does not pass them on": {deviceFacts{result: none, hooks: hooks, traced: traced(asksRouter, "inet fw4 input", "")},
			browserAnswer{Reason: "router", Device: asked}, "they reach the router (192.168.78.1)", "192.168.78.10"},
		"a rule drops them": {deviceFacts{result: none, hooks: hooks, traced: traced(asksElsewhere, "inet fw4 forward", "udp dport 53 drop (verdict drop)")},
			browserAnswer{Reason: "dropped", Device: asked, Server: "8.8.8.8", Rule: "inet fw4 forward: udp dport 53 drop"}, "❌ ", "192.168.78.10"},
		"a rule drops those to the router": {deviceFacts{result: none, hooks: hooks, traced: traced(asksRouter, "inet fw4 input", "udp dport 53 drop (verdict drop)")},
			browserAnswer{Reason: "dropped", Device: asked, Rule: "inet fw4 input: udp dport 53 drop"}, "❌ ", "192.168.78.10"},
		"a rule sends those to another server past podkop": {deviceFacts{result: none, hooks: hooks, traced: traced(asksElsewhere, "inet foreign dstnat", "udp dport 53 dnat ip to 192.168.78.5 (verdict accept)")},
			browserAnswer{Reason: "redirected", Device: asked, Server: "8.8.8.8", Rule: "inet foreign dstnat: udp dport 53 dnat ip to 192.168.78.5"}, "❌ ", "192.168.78.10"},
		"a rule sends those to the router to another server": {deviceFacts{result: none, hooks: hooks, traced: traced(asksRouter, "inet foreign dstnat", "udp dport 53 dnat ip to 192.168.78.5 (verdict accept)")},
			browserAnswer{Reason: "redirected", Device: asked, Rule: "inet foreign dstnat: udp dport 53 dnat ip to 192.168.78.5"}, "❌ ", "192.168.78.10"},
		"no question came": {deviceFacts{result: none, hooks: hooks},
			browserAnswer{Reason: "none"}, "it asks a DNS server of the home network (AdGuard Home, Pi-hole)", ""},
		"the packets could not be traced": {deviceFacts{result: none, traceErr: errors.New("no such file")},
			browserAnswer{Reason: "unknown"}, "they could not be traced (no such file)", ""},
		"the backend did not answer": {deviceFacts{err: errors.New("closed")},
			browserAnswer{Reason: "unknown"}, "❌ The backend did not answer: closed", ""},
	} {
		test.facts.router = router
		require.Equal(t, test.want, test.facts.browser(), name)
		lines, client := device.report(test.facts)
		require.Contains(t, lines[0], test.report, name)
		if test.client != "" {
			require.Equal(t, netip.MustParseAddr(test.client), client, name)
		} else {
			require.False(t, client.IsValid(), name)
		}
	}
}

// The commands a device asks with take the label of a check name and a port; anything else is none.
func TestAskingDevice(t *testing.T) {
	t.Parallel()
	require.Nil(t, askingDevice(&Call{Arguments: []string{"0a1b2c3d4e5f"}}))
	for _, arguments := range [][]string{{"UPPER", "40001"}, {"0a1b2c3d4e5f", "0"}, {"0a1b2c3d4e5f", "70000"}, {"0a1b2c3d4e5f", "x"}} {
		require.Nil(t, askingDevice(&Call{Arguments: arguments}), arguments)
	}
	require.Less(t, 2*time.Second, deviceWait, "the page opens its first connection two seconds after it asked")
}
