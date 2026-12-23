package supervisor

import (
	"net/netip"
	"os"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/notice"

	"github.com/stretchr/testify/require"
)

// The router's own address as the DNS server: the servers of the provider are asked in its place, from
// the start or, when the address comes up with an interface after podkop, from that change on. An
// address that goes away with its interface changes nothing.
func TestOwnDNSServer(t *testing.T) {
	s, fake, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	content, err := os.ReadFile(s.options.SettingsPath)
	require.NoError(t, err)
	content = append(content, "\nconfig dns_server\n\toption type 'udp'\n\toption server '192.168.7.1'\n"...)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, content, 0o644))
	left := []notice.Notice{{Code: notice.DNSRowOwn, Section: "settings", Field: "dns_server", Row: 1}, {Code: notice.DNSNoRowLeft, Section: "settings", Field: "dns_server"}}

	require.True(t, s.Boot().OK)
	require.Contains(t, string(fake.built[0].config), `"server": "192.168.7.1"`)
	require.Empty(t, s.leftOut())
	require.Equal(t, "nothing was missing", s.restoreRouting())

	system.dnsAtRouter = []netip.Prefix{netip.MustParsePrefix("192.168.7.1/32")}
	require.Contains(t, s.restoreRouting(), "a DNS server of the list is an address of this router")
	require.Len(t, fake.built, 2)
	require.NotContains(t, string(fake.built[1].config), "192.168.7.1")
	require.Contains(t, string(fake.built[1].config), `"type": "provider"`)
	require.Equal(t, left, s.leftOut())
	require.Equal(t, "nothing was missing", s.restoreRouting())

	system.dnsAtRouter = nil
	require.Equal(t, "nothing was missing", s.restoreRouting())
	require.Len(t, fake.built, 2)
}
