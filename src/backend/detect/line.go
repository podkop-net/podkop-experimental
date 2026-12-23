package detect

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Whether the line of the router carries anything, for a test of a server that failed: in an outage of
// the provider every server fails, and that says nothing of any of them.

// lineSecondSYN is how long the addresses of the uplink check are waited for before servers are asked
// too: the kernel sends the second SYN of a connection then (RFC 6298: a second).
const lineSecondSYN = time.Second

// UplinkAnswers tells whether an address of the uplink check takes a connection past every proxy. They
// are asked at once. Their silence alone says little: a provider may let neither through.
func UplinkAnswers(ctx context.Context, prober Prober) bool { return LineCarries(ctx, prober, nil) }

// LineCarries tells whether anything takes a connection past every proxy within the time limit of a
// connect: an address of the uplink check, or one of servers, which are asked a second later, as a
// provider may let them through and not those addresses. Up to othersAsked of them, each destination
// once, only those reached over TCP, without another outbound, and with an address for a destination: in
// an outage no lookup is answered, and after two of them in a row the engine takes the DNS server for
// silent and has the next query to it fail at once.
func LineCarries(ctx context.Context, prober Prober, servers []Server) bool {
	ctx, cancel := context.WithTimeout(ctx, tcpTimeout)
	defer cancel()
	others := lineServers(servers)
	answers := make(chan bool, len(uplinkAddresses)+len(others))
	asked := 0
	ask := func(addresses []string) {
		for _, address := range addresses {
			asked++
			go func() {
				up := false
				// as in burst: a fault here is out of reach of the guard of who asks
				defer func() {
					_ = recover()
					answers <- up
				}()
				up = prober.Reachable(ctx, address)
			}()
		}
	}
	ask(uplinkAddresses)
	second := time.NewTimer(lineSecondSYN)
	defer second.Stop()
	for asked > 0 {
		select {
		case up := <-answers:
			if up {
				return true
			}
			asked--
		case <-second.C:
			ask(others)
			others = nil
		}
		if asked == 0 {
			// refused at once, as without a way out: no second to wait for
			ask(others)
			others = nil
		}
	}
	return false
}

func lineServers(servers []Server) []string {
	var addresses []string
	seen := make(map[string]bool)
	for _, server := range servers {
		if len(addresses) == othersAsked {
			break
		}
		if server.Kind == KindUDP || server.Kind == KindNone || server.Detour != "" || seen[server.Destination] {
			continue
		}
		host, _, err := net.SplitHostPort(server.Destination)
		if err != nil {
			continue
		}
		if _, err = netip.ParseAddr(host); err != nil {
			continue
		}
		seen[server.Destination] = true
		addresses = append(addresses, server.Destination)
	}
	return addresses
}
