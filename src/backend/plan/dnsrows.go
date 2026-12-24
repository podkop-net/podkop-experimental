package plan

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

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

// NoDNSPort tells whether the port in the address of a row of the DNS server list is a number and no port.
// Such a row is left out of the list (buildDNSServers).
func NoDNSPort(upstream model.DNSUpstream) bool {
	_, port, _ := splitServer(upstream.Server)
	_, err := dnsPort(port, 0)
	return upstream.Type != model.DNSTypeProvider && errors.Is(err, errNoPort)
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

// ProviderFallback tells whether sing-box can ask the DNS servers of the internet provider when none
// of upstreams answers, by the rules podkop-engine has for it (dns/client_fallback.go: fallbackExclusion,
// dns/transport_group.go: decideNet): no row is the provider itself, and one at least is a server of the
// internet. The questions for resolvers of the LAN (a filter, a server behind a VPN) are never sent to
// the provider. Whether the fallback is on at all is another matter (engine.DNSFallback).
func ProviderFallback(upstreams []model.DNSUpstream) bool {
	ofInternet := false
	for _, upstream := range upstreams {
		if upstream.Type == model.DNSTypeProvider {
			return false
		}
		host, _, _ := splitServer(upstream.Server)
		ofInternet = ofInternet || publicServer(host)
	}
	return ofInternet
}

// not public for the engine, besides what netip reports: the addresses shared by the customers of a
// provider (Tailscale has them too), "this network", and the names of local zones
var (
	sharedAddresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8")}
	localZones      = []string{".localhost", ".local", ".lan", ".home.arpa", ".internal"}
)

func publicServer(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		return address.IsGlobalUnicast() && !address.IsPrivate() &&
			!slices.ContainsFunc(sharedAddresses, func(shared netip.Prefix) bool { return shared.Contains(address) })
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.Contains(name, ".") && !slices.ContainsFunc(localZones, func(zone string) bool { return strings.HasSuffix(name, zone) })
}
