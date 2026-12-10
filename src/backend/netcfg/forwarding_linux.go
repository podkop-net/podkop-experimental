package netcfg

import (
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
)

// firewallSettings are the settings of fw4.
const firewallSettings = "/etc/config/firewall"

// ForwardingDevices are the devices of the networks whose zone of fw4 forwards to a zone that
// holds an uplink (an interface that is up with a default route): the firewall lets what a
// device there sends go out to the internet. podkop takes the FakeIP traffic of such a network
// that is no source and sends it out directly, as it would go without podkop (F26). A network
// that may not reach an uplink (an isolated one, one whose zone forwards only to a VPN zone) is
// left to its zone, and so is the segment of an uplink (the zone of the WAN forwards to no
// uplink zone). It tells false when the settings of the firewall or netifd could not be read; a
// router without the settings of fw4 has no such network.
func ForwardingDevices() ([]string, bool) {
	firewall, err := uci.ReadFile(firewallSettings)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	interfaces, err := dumpInterfaces()
	if err != nil {
		return nil, false
	}
	return forwardingDevicesOf(firewall, interfaces), true
}

// forwardingDevicesOf finds the devices of ForwardingDevices in the settings of fw4 and what
// netifd reports: the devices of layer 3 of the networks of a zone that are up, and the devices
// a zone names itself ("list device"; a name with a wildcard, "tun+", is left out). A forwarding
// that is off, or of IPv6 alone, does not count.
func forwardingDevicesOf(firewall *uci.Package, interfaces []netifdInterface) []string {
	type zone struct{ networks, devices []string }
	zones := make(map[string]*zone)
	for _, section := range firewall.SectionsOfType("zone") {
		name := section.Get("name")
		if name == "" || !section.Bool("enabled", true) {
			continue
		}
		if zones[name] == nil {
			zones[name] = &zone{}
		}
		// fw4 takes "option network 'lan wan6'" as well as a list
		zones[name].networks = append(zones[name].networks, strings.Fields(section.Get("network"))...)
		zones[name].devices = append(zones[name].devices, strings.Fields(section.Get("device"))...)
	}
	uplinkZones := make(map[string]bool)
	for name, zone := range zones {
		for _, networkInterface := range interfaces {
			if !hasDefaultRoute(networkInterface) {
				continue
			}
			if slices.Contains(zone.networks, networkInterface.Interface) ||
				networkInterface.L3Device != "" && slices.Contains(zone.devices, networkInterface.L3Device) {
				uplinkZones[name] = true
			}
		}
	}
	var devices []string
	add := func(device string) {
		if device != "" && !strings.ContainsAny(device, "+*") && !slices.Contains(devices, device) {
			devices = append(devices, device)
		}
	}
	for _, forwarding := range firewall.SectionsOfType("forwarding") {
		source := forwarding.Get("src")
		if !forwarding.Bool("enabled", true) || !uplinkZones[forwarding.Get("dest")] || uplinkZones[source] || zones[source] == nil {
			continue
		}
		switch forwarding.Get("family") {
		case "ipv6", "inet6", "6":
			continue
		}
		for _, network := range zones[source].networks {
			for _, networkInterface := range interfaces {
				if networkInterface.Interface == network && networkInterface.Up {
					add(networkInterface.L3Device)
				}
			}
		}
		for _, device := range zones[source].devices {
			add(device)
		}
	}
	slices.Sort(devices)
	return devices
}
