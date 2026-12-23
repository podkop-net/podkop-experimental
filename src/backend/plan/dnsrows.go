package plan

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
)

// errNoPort is what dnsPort says of a number that is no port.
var errNoPort = errors.New("is not a number from 1 to 65535")

// dnsPort reads the port in the address of a DNS server, standard for an address without one.
func dnsPort(text string, standard int) (int, error) {
	if text == "" {
		return standard, nil
	}
	port, err := strconv.Atoi(text)
	switch {
	case errors.Is(err, strconv.ErrSyntax):
		return 0, errors.New("is not a number")
	case err != nil, port < 1, port > 65535:
		return 0, errNoPort
	}
	return port, nil
}

// OwnDNSRows are the rows of the DNS server list, from 1, that are the router itself while podkop sets
// up its dnsmasq: a UDP server at port 53 of an address dnsmasq answers at (Facts.DNSAtRouter), in any
// form of the address. dnsmasq asks podkop for every name, and podkop would ask dnsmasq again. What
// listens at another port of the router (AdGuard Home at 5353) is a server as any other, and so is a
// dnsmasq that podkop leaves alone (dont_touch_dhcp).
func OwnDNSRows(settings *model.Settings, atRouter []netip.Prefix) []int {
	if settings.DontTouchDHCP {
		return nil
	}
	var rows []int
	for index, upstream := range settings.DNSUpstreams {
		if upstream.Type != "udp" {
			continue
		}
		host, portText, _ := splitServer(upstream.Server)
		if port, err := dnsPort(portText, 53); err != nil || port != 53 {
			continue
		}
		address, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		address = address.WithZone("").Unmap()
		if slices.ContainsFunc(atRouter, func(own netip.Prefix) bool { return own.Contains(address) }) {
			rows = append(rows, index+1)
		}
	}
	return rows
}
