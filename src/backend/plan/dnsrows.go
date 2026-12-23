package plan

import (
	"net/netip"
	"slices"
	"strconv"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
)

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
		if port, err := strconv.Atoi(portText); portText != "" && (err != nil || port != 53) {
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
