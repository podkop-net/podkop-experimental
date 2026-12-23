package supervisor

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/podkop-net/podkop-experimental/src/backend/sockets"
)

// socketsRoot is where /proc is looked for; a test may point it elsewhere.
var socketsRoot = "/"

// takenBy names who holds the address an inbound of sing-box could not listen on, for an
// error of a listen that found the address in use: the process bound to that address, or
// to every address of the system on that port (dnsmasq without nonwildcard, say). It is
// empty for any other error.
func takenBy(err error) string {
	var operation *net.OpError
	if !errors.Is(err, syscall.EADDRINUSE) || !errors.As(err, &operation) || operation.Op != "listen" || operation.Addr == nil {
		return ""
	}
	at, parseErr := netip.ParseAddrPort(operation.Addr.String())
	if parseErr != nil {
		return ""
	}
	protocol := strings.TrimRight(operation.Net, "46")
	listeners, _ := sockets.List(socketsRoot)
	holding := sockets.Holding(listeners, protocol, at)
	if len(holding) == 0 {
		return at.String() + " (" + protocol + ") is taken, by a socket not found in /proc/net"
	}
	return at.String() + " (" + protocol + ") is taken: " + sockets.Describe(holding)
}

// portTaken tells whether another program has the TCP address a mixed proxy is to listen on, and
// names that program, "" when it is not known. The address is listened on for a moment, as sing-box
// will: /proc/net does not tell whether a socket on [::] takes IPv4 too, nor what a program that has
// ended left behind. A connection that only waits for its end (TIME_WAIT) does not hold a port
// unless that program did without SO_REUSEADDR, and then sing-box cannot listen there either.
//
// The sockets of this process do not count: they are those of the sing-box that runs, which lets go
// of them before the next one starts. An address the router does not have, or an error of another
// kind, is not told: it is no other program's doing.
func portTaken(at netip.AddrPort) (program string, taken bool) {
	if !errors.Is(listenAt(at), syscall.EADDRINUSE) {
		return "", false
	}
	listeners, _ := sockets.List(socketsRoot)
	holding := sockets.Holding(listeners, "tcp", at)
	own := func(listener sockets.Listener) bool { return listener.PID == os.Getpid() }
	if slices.ContainsFunc(holding, func(listener sockets.Listener) bool { return own(listener) && listener.Address == at }) {
		return "", false
	}
	others := slices.DeleteFunc(slices.Clone(holding), own)
	if len(holding) > 0 && len(others) == 0 {
		return "", false
	}
	for _, other := range others {
		if other.Program != "" {
			return other.Program, true
		}
	}
	return "", true
}

// portFree tells whether sing-box could listen on a TCP address now. An address that went away with its
// interface is not free: nothing can listen there. It costs one listen, and does not read whose the
// sockets of the router are, which the regular check leaves out for what it costs (keepDataplane).
func portFree(at netip.AddrPort) bool { return listenAt(at) == nil }

// listenAt listens on a TCP address for a moment, as sing-box does for an inbound: at 0.0.0.0 on IPv4
// alone, where "tcp" would take every address of IPv6 with it.
func listenAt(at netip.AddrPort) error {
	network := "tcp"
	if at.Addr().Is4() {
		network = "tcp4"
	}
	listener, err := net.Listen(network, at.String())
	if err != nil {
		return err
	}
	listener.Close()
	return nil
}

// keepProxies makes the mixed proxies left out for a port another program had (plan.Result.
// TakenPorts) once their port is free: the settings are applied again. The regular check asks, so
// a proxy is back within checkInterval. An apply that fails is not tried again for the same ports
// until something else applies the settings.
func (s *Supervisor) keepProxies() {
	current := s.current
	if current == nil {
		return
	}
	var free []string
	for _, at := range current.result.TakenPorts {
		if s.options.System.PortFree(at) {
			free = append(free, at.String())
		}
	}
	change := "the port of a mixed proxy is free: " + strings.Join(free, ", ")
	if len(free) == 0 || change == s.unapplied {
		return
	}
	s.log("info", change, ": the settings are applied again")
	result := s.apply(false)
	s.unapplied = ""
	if !result.Code.Taken() {
		s.unapplied = change
	}
}
