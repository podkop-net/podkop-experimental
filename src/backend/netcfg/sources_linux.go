package netcfg

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// sourceDevice is what the kernel has of a device the LAN is expected behind.
type sourceDevice struct {
	exists bool
	// tunnel: traffic may come through it though it has no address of its own
	tunnel bool
	// addressed: it has an address, IPv4 or IPv6, that is not of the loopback and not link-local
	addressed bool
}

// SourcesWithoutAddress are the source interfaces of the settings (names, as they are written there)
// when the LAN is behind none of them any more: each is a device without an address that no interface of
// the network uses. So it is after VLAN filtering moved the LAN from br-lan to br-lan.1. None when one of them
// has an address, and when that is not certain (sourcesWithoutAddress). now are the devices the names
// stood for when the settings were applied: netifd is asked only when none of those has an address.
func SourcesWithoutAddress(names []string, now []string) []string {
	if slices.ContainsFunc(now, func(device string) bool { found, err := lookAtSource(device); return err != nil || found.addressed }) {
		return nil
	}
	interfaces, err := dumpInterfaces()
	if err != nil {
		return nil
	}
	settings, err := uci.ReadFile(networkSettings)
	if err != nil {
		return nil
	}
	return sourcesWithoutAddress(names, append(interfaces, interfacesOf(settings)...), lookAtSource)
}

// networkSettings is the file of the network's settings.
const networkSettings = "/etc/config/network"

// interfacesOf are the interfaces of the network's settings: netifd does not report one that is switched
// off (option disabled), such as a guest network that is not needed now.
func interfacesOf(settings *uci.Package) (result []netifdInterface) {
	for _, section := range settings.SectionsOfType("interface") {
		if device := section.Get("device"); device != "" {
			result = append(result, netifdInterface{Interface: section.Name, Device: device})
		}
	}
	return result
}

// sourcesWithoutAddress is SourcesWithoutAddress of the interfaces of the network. A device that one of
// them uses is not told, whatever it has: the interface is down or switched off, or starting, or waits for
// its prefix of IPv6, and gets its address by itself. Nor is a tunnel, nor a device that is not there but for a
// bridge (br-...): a tunnel that a program makes is gone while it is down, but netifd makes the
// bridges, and keeps them.
func sourcesWithoutAddress(names []string, interfaces []netifdInterface, look func(device string) (sourceDevice, error)) []string {
	if len(names) == 0 || len(interfaces) == 0 {
		return nil
	}
	for _, name := range names {
		if slices.ContainsFunc(interfaces, func(candidate netifdInterface) bool {
			return candidate.Interface == strings.TrimPrefix(name, "@") || candidate.Device == name || candidate.L3Device == name
		}) {
			return nil
		}
		found, err := look(name)
		if err != nil || found.addressed || found.tunnel || !found.exists && !strings.HasPrefix(name, "br-") {
			return nil
		}
	}
	return names
}

func lookAtSource(device string) (sourceDevice, error) {
	link, err := netlink.LinkByName(device)
	if err != nil {
		if errors.As(err, new(netlink.LinkNotFoundError)) {
			return sourceDevice{}, nil
		}
		return sourceDevice{}, err
	}
	// (tun is the kind of a tap too: ZeroTier has one)
	attributes := link.Attrs()
	found := sourceDevice{exists: true, tunnel: link.Type() == "tun" || attributes.Flags&net.FlagPointToPoint != 0 || len(attributes.HardwareAddr) == 0}
	addresses, err := netlink.AddrList(link, unix.AF_UNSPEC)
	if err != nil {
		return found, err
	}
	found.addressed = slices.ContainsFunc(addresses, func(address netlink.Addr) bool {
		parsed, isAddress := netip.AddrFromSlice(address.IP)
		return isAddress && !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() && !parsed.IsUnspecified()
	})
	return found, nil
}
