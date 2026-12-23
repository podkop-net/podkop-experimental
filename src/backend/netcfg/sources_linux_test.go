package netcfg

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// The LAN is behind none of the source interfaces only when that is certain: a wrong alarm would stand
// in red over a dashboard whose rules work.
func TestSourcesWithoutAddress(t *testing.T) {
	const (
		moved = `{"interface": "lan", "up": true, "proto": "static", "device": "br-lan.1", "l3_device": "br-lan.1", "ipv4-address": [{"address": "192.168.1.1", "mask": 24}]}`
		// ifdown lan, or the seconds of a boot before the interface is up
		down     = `{"interface": "lan", "up": false, "pending": true, "proto": "static", "device": "br-lan"}`
		guest    = `{"interface": "guest", "up": false, "proto": "static", "device": "br-guest"}`
		vpn      = `{"interface": "wg0", "up": false, "proto": "wireguard"}`
		vpnUp    = `{"interface": "wg0", "up": true, "proto": "wireguard", "l3_device": "wg0"}`
		onlyIPv6 = `{"interface": "lan", "up": true, "proto": "static", "device": "br-lan", "l3_device": "br-lan", "ipv4-address": []}`
		wan      = `{"interface": "wan", "up": true, "proto": "dhcp", "device": "eth1", "l3_device": "eth1", "ipv4-address": [{"address": "203.0.113.7", "mask": 24}]}`
	)
	bare, addressed, tunnel, gone := sourceDevice{exists: true}, sourceDevice{exists: true, addressed: true}, sourceDevice{exists: true, tunnel: true}, sourceDevice{}
	for name, test := range map[string]struct {
		names   []string
		netifd  string
		devices map[string]sourceDevice
		told    bool
	}{
		"VLAN filtering moved the LAN to br-lan.1":      {[]string{"br-lan"}, moved, map[string]sourceDevice{"br-lan": bare, "br-lan.1": addressed}, true},
		"the bridge of the LAN has another name":        {[]string{"br-lan"}, `{"interface": "lan", "up": true, "device": "br-home", "l3_device": "br-home"}`, map[string]sourceDevice{"br-lan": gone, "br-home": addressed}, true},
		"a port of the bridge is no source":             {[]string{"lan1", "br-lan"}, moved, map[string]sourceDevice{"lan1": bare, "br-lan": bare}, true},
		"the LAN moved, a second source has an address": {[]string{"br-lan", "wg0"}, moved, map[string]sourceDevice{"br-lan": bare, "wg0": addressed}, false},
		"the name of the interface of netifd":           {[]string{"lan"}, moved, map[string]sourceDevice{"lan": gone}, false},
		"the same as LuCI writes it":                    {[]string{"@lan"}, moved, map[string]sourceDevice{"@lan": gone}, false},
		"the LAN is as it should be":                    {[]string{"br-lan"}, onlyIPv6, map[string]sourceDevice{"br-lan": addressed}, false},
		"the interface starts, or is down for a moment": {[]string{"br-lan"}, down, map[string]sourceDevice{"br-lan": bare}, false},
		"the same, the bridge is not made yet":          {[]string{"br-lan"}, down, map[string]sourceDevice{"br-lan": gone}, false},
		"IPv6 alone, its prefix has not come yet":       {[]string{"br-lan"}, onlyIPv6, map[string]sourceDevice{"br-lan": bare}, false},
		"only a guest network that is down":             {[]string{"br-guest"}, guest + "," + moved, map[string]sourceDevice{"br-guest": gone}, false},
		"only a VPN of netifd that is down":             {[]string{"wg0"}, vpn + "," + moved, map[string]sourceDevice{"wg0": gone}, false},
		"only a VPN of netifd without an address":       {[]string{"wg0"}, vpnUp + "," + moved, map[string]sourceDevice{"wg0": tunnel}, false},
		"only a VPN of a program that is down":          {[]string{"tun0"}, moved, map[string]sourceDevice{"tun0": gone}, false},
		"only a VPN of a program without an address":    {[]string{"tun0"}, moved, map[string]sourceDevice{"tun0": tunnel}, false},
		"the devices cannot be read":                    {[]string{"broken"}, moved, nil, false},
		"netifd has no interfaces yet":                  {[]string{"br-lan"}, "", map[string]sourceDevice{"br-lan": gone}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var interfaces []netifdInterface
			text := "[" + test.netifd + "]"
			if test.netifd != "" {
				text = "[" + test.netifd + "," + wan + "]"
			}
			require.NoError(t, json.Unmarshal([]byte(text), &interfaces))
			told := sourcesWithoutAddress(test.names, interfaces, func(device string) (sourceDevice, error) {
				found, known := test.devices[device]
				if !known {
					return found, errors.New("no answer")
				}
				return found, nil
			})
			if test.told {
				require.Equal(t, test.names, told)
			} else {
				require.Nil(t, told)
			}
		})
	}
}

// A guest network switched off on the page Network → Interfaces is not in the report of netifd: as the only
// source it is no LAN that moved.
func TestSourceOfAnInterfaceSwitchedOff(t *testing.T) {
	settings, err := uci.Parse([]byte("config interface 'lan'\n\toption device 'br-lan.1'\nconfig interface 'wg0'\n\toption proto 'wireguard'\nconfig interface 'guest'\n\toption device 'br-guest'\n\toption disabled '1'\n"))
	require.NoError(t, err)
	interfaces := interfacesOf(settings)
	require.Equal(t, []netifdInterface{{Interface: "lan", Device: "br-lan.1"}, {Interface: "guest", Device: "br-guest"}}, interfaces)
	look := func(string) (sourceDevice, error) { return sourceDevice{}, nil }
	require.Nil(t, sourcesWithoutAddress([]string{"br-guest"}, interfaces, look))
	require.Equal(t, []string{"br-lan"}, sourcesWithoutAddress([]string{"br-lan"}, interfaces, look))
}

func TestLookAtSource(t *testing.T) {
	loopback, err := lookAtSource("lo")
	require.NoError(t, err)
	require.True(t, loopback.exists)
	require.False(t, loopback.addressed)
	missing, err := lookAtSource("br-nothere")
	require.NoError(t, err)
	require.Equal(t, sourceDevice{}, missing)
}
