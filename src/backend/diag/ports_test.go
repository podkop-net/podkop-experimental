package diag

import (
	"net/netip"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/sockets"

	"github.com/stretchr/testify/require"
)

// Another program on the port of the Clash API is named as one on the ports of the DNS and of the
// transparent proxy is, with what is lost by it: sing-box starts without that port.
func TestBackendPorts(t *testing.T) {
	t.Parallel()
	on := func(program string, pid int, protocol string, address string) sockets.Listener {
		return sockets.Listener{Program: program, PID: pid, Protocol: protocol, Address: netip.MustParseAddrPort(address)}
	}
	for _, test := range []struct {
		name      string
		listeners []sockets.Listener
		yacd      bool
		want      []string
	}{
		{"nothing is taken", []sockets.Listener{on("podkop", 1, "tcp", "127.0.0.42:53"), on("podkop", 1, "tcp", "127.0.0.1:9090"), on("dnsmasq", 2, "udp", "127.0.0.1:53")}, false, nil},
		{"the DNS", []sockets.Listener{on("unbound", 3, "udp", "0.0.0.0:53")}, false, []string{"❌ 127.0.0.42:53 is taken: unbound (pid 3) on 0.0.0.0:53"}},
		{"the Clash API", []sockets.Listener{on("prometheus", 4, "tcp", "[::]:9090")}, false,
			[]string{"ℹ️ 127.0.0.1:9090 is taken: prometheus (pid 4) on [::]:9090: the traffic and podkop's page work without it, YACD would not"}},
		{"the Clash API with YACD", []sockets.Listener{on("prometheus", 4, "tcp", "0.0.0.0:9090")}, true,
			[]string{"❌ TCP port 9090 is taken: prometheus (pid 4) on 0.0.0.0:9090: YACD does not open; the traffic and podkop's page work without it"}},
		// YACD listens on every address: one address of the router held by another program is enough
		{"an address of the LAN with YACD", []sockets.Listener{on("cockpit", 5, "tcp", "192.168.1.1:9090")}, true,
			[]string{"❌ TCP port 9090 is taken: cockpit (pid 5) on 192.168.1.1:9090: YACD does not open; the traffic and podkop's page work without it"}},
		{"an address of the LAN without YACD", []sockets.Listener{on("cockpit", 5, "tcp", "192.168.1.1:9090")}, false, nil},
		{"the same port over UDP", []sockets.Listener{on("game", 6, "udp", "0.0.0.0:9090")}, true, nil},
		{"podkop itself", []sockets.Listener{on("podkop", 1, "tcp", "0.0.0.0:9090")}, true, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, test.want, BackendPorts(test.listeners, test.yacd))
		})
	}
}
