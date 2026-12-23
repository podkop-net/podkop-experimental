package supervisor

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"

	"github.com/stretchr/testify/require"
)

// addressOf is the address a listener has.
func addressOf(t *testing.T, listener net.Listener) netip.AddrPort {
	t.Helper()
	address, err := netip.ParseAddrPort(listener.Addr().String())
	require.NoError(t, err)
	return address
}

// TestHoldPort is the program of TestPortTaken that holds a port: this test binary, started again.
func TestHoldPort(t *testing.T) {
	at := os.Getenv("PODKOP_TEST_HOLD")
	if at == "" {
		t.Skip("only as the other program of TestPortTaken")
	}
	listener, err := net.Listen("tcp", at)
	if err != nil {
		os.Stdout.WriteString("failed " + err.Error() + "\n")
		return
	}
	os.Stdout.WriteString("holds " + listener.Addr().String() + "\n")
	_, _ = os.Stdin.Read(make([]byte, 1))
}

// hold starts another program that listens at an address, and tells the one it got; end ends it.
func hold(t *testing.T, at string) (address netip.AddrPort, end func()) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestHoldPort$")
	command.Env = append(os.Environ(), "PODKOP_TEST_HOLD="+at)
	input, err := command.StdinPipe()
	require.NoError(t, err)
	output, err := command.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, command.Start())
	end = func() {
		input.Close()
		_ = command.Wait()
	}
	line := make([]byte, 200)
	read, err := output.Read(line)
	require.NoError(t, err)
	text, held := strings.CutPrefix(strings.SplitN(string(line[:read]), "\n", 2)[0], "holds ")
	require.True(t, held, string(line[:read]))
	address, err = netip.ParseAddrPort(text)
	require.NoError(t, err)
	return address, end
}

// A port counts as taken when another program listens there, at the address or at every address of the
// system. It does not when this process does (the sing-box that runs), when a connection of a program
// that has ended waits for its end (TIME_WAIT), or when the router does not have the address.
func TestPortTaken(t *testing.T) {
	at, end := hold(t, "127.0.0.1:0")
	program, taken := portTaken(at)
	require.True(t, taken)
	comm, err := os.ReadFile("/proc/self/comm")
	require.NoError(t, err)
	require.Equal(t, strings.TrimSpace(string(comm)), program)
	_, taken = portTaken(netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), at.Port()))
	require.True(t, taken, "every address of the system has the port only when each of them has")
	_, taken = portTaken(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), at.Port()))
	require.False(t, taken, "another address of the router")
	end()
	_, taken = portTaken(at)
	require.False(t, taken, "the program is gone")

	at, end = hold(t, "0.0.0.0:0")
	_, taken = portTaken(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), at.Port()))
	require.True(t, taken, "a program at every address of the system")
	end()

	// the sing-box that runs, at the address and at one of those a proxy at every address takes
	own, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	at = addressOf(t, own)
	_, taken = portTaken(at)
	require.False(t, taken, "a socket of this process")
	_, taken = portTaken(netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), at.Port()))
	require.False(t, taken, "a socket of this process at one of the addresses")

	// the listener ended its connection first, so the port has a socket in TIME_WAIT
	client, err := net.Dial("tcp", own.Addr().String())
	require.NoError(t, err)
	accepted, err := own.Accept()
	require.NoError(t, err)
	require.NoError(t, accepted.Close())
	_, _ = client.Read(make([]byte, 1))
	require.NoError(t, client.Close())
	require.NoError(t, own.Close())
	require.Eventually(t, func() bool { return inTimeWait(t, at.Port()) }, 2*time.Second, 10*time.Millisecond)
	_, taken = portTaken(at)
	require.False(t, taken, "a connection in TIME_WAIT")
	require.True(t, inTimeWait(t, at.Port()), "it was there while the port was looked at")

	_, taken = portTaken(netip.MustParseAddrPort("192.0.2.1:2080"))
	require.False(t, taken, "an address the router does not have")
	require.False(t, portFree(netip.MustParseAddrPort("192.0.2.1:2080")), "nothing can listen at it either")

	// a program at an address of IPv6 leaves 0.0.0.0 free: sing-box listens there on IPv4 alone
	at, end = hold(t, "[::1]:0")
	defer end()
	_, taken = portTaken(netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), at.Port()))
	require.False(t, taken, "a program at an address of IPv6")
	require.False(t, portFree(at))
	require.True(t, portFree(netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), at.Port())))
}

// inTimeWait tells whether a connection of a local port is in TIME_WAIT (state 06 of /proc/net/tcp).
func inTimeWait(t *testing.T, port uint16) bool {
	content, err := os.ReadFile("/proc/net/tcp")
	require.NoError(t, err)
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 3 && fields[3] == "06" && strings.HasSuffix(fields[1], ":"+strings.ToUpper(hex4(port))) {
			return true
		}
	}
	return false
}

func hex4(port uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[port>>12], digits[port>>8&15], digits[port>>4&15], digits[port&15]})
}

// A mixed proxy whose port another program has is left out and told, and the rest runs: at a start, at
// an apply. The regular check makes it once the port is free, and does nothing before.
func TestMixedProxyPortTaken(t *testing.T) {
	s, fake, system, settings := fakeFixture(t)
	withProxy := func(ttl string) {
		settings("one.lab.example", ttl)
		content, err := os.ReadFile(s.options.SettingsPath)
		require.NoError(t, err)
		content = append(content, "\toption mixed_proxy_enabled '1'\n\toption mixed_proxy_port '8088'\n"...)
		require.NoError(t, os.WriteFile(s.options.SettingsPath, content, 0o644))
	}
	left := []notice.Notice{{Code: notice.MixedProxyPortTaken, Section: "main", Field: "mixed_proxy_port", Args: []string{"8088, uhttpd"}}}
	system.portsTaken = map[string]string{"127.0.0.1:8088": "uhttpd"}
	withProxy("60")
	require.True(t, s.Boot().OK)
	require.NotContains(t, string(fake.built[0].config), "mixed")
	require.Equal(t, left, s.leftOut())
	require.Equal(t, stateRunning, state(t, s))

	s.keepProxies()
	require.Len(t, fake.built, 1, "the port is not free yet")
	withProxy("61")
	require.True(t, s.Apply().OK)
	require.Len(t, fake.built, 2)
	require.NotContains(t, string(fake.built[1].config), "mixed")
	require.Equal(t, left, s.leftOut())

	// the port is free: the proxy comes, and the port is its own from then on
	system.portsTaken = nil
	s.keepProxies()
	require.Len(t, fake.built, 3)
	require.Contains(t, string(fake.built[2].config), `"type": "mixed"`)
	require.Contains(t, string(fake.built[2].config), `"listen_port": 8088`)
	require.Empty(t, s.leftOut())
	s.keepProxies()
	require.Len(t, fake.built, 3)

	// an apply the settings do not take is not made again at every check
	system.portsTaken = map[string]string{"127.0.0.1:8088": ""}
	withProxy("62")
	require.True(t, s.Apply().OK)
	require.Equal(t, []string{"8088"}, s.leftOut()[0].Args, "a program that is not known")
	system.portsTaken = nil
	withProxy("63")
	fake.refuse[`"rewrite_ttl": 63`] = os.ErrInvalid
	checked := fake.checked
	s.keepProxies()
	require.Equal(t, checked+1, fake.checked)
	s.keepProxies()
	require.Equal(t, checked+1, fake.checked)
	require.Equal(t, api.OutcomeRefused, s.Status().Last.Code)
}

// Two proxies left out whose ports are free together: settings that do not take are applied once for
// them, not at every check for the one and the other in turn.
func TestTwoMixedProxyPortsFree(t *testing.T) {
	s, fake, system, settings := fakeFixture(t)
	write := func(ttl string) {
		settings("one.lab.example", ttl)
		content, err := os.ReadFile(s.options.SettingsPath)
		require.NoError(t, err)
		content = append(content, "\toption mixed_proxy_enabled '1'\n\toption mixed_proxy_port '8088'\n"+
			"\nconfig section 'second'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://203.0.113.16:1080'\n"+
			"\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'two.lab.example'\n\toption mixed_proxy_enabled '1'\n\toption mixed_proxy_port '8089'\n"...)
		require.NoError(t, os.WriteFile(s.options.SettingsPath, content, 0o644))
	}
	system.portsTaken = map[string]string{"127.0.0.1:8088": "one", "127.0.0.1:8089": "two"}
	write("60")
	require.True(t, s.Boot().OK)
	require.Len(t, s.current.result.TakenPorts, 2)
	system.portsTaken = nil
	write("61")
	fake.refuse[`"rewrite_ttl": 61`] = os.ErrInvalid
	checked := fake.checked
	for range 4 {
		s.keepProxies()
	}
	require.Equal(t, checked+1, fake.checked)
	// settings that take: both proxies at once
	write("62")
	require.True(t, s.Apply().OK)
	require.Empty(t, s.current.result.TakenPorts)
	require.Equal(t, 2, strings.Count(string(fake.built[len(fake.built)-1].config), `"type": "mixed"`))
}
