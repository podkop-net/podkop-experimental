package netcfg

import (
	"encoding/json"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	"github.com/stretchr/testify/require"
)

// The networks whose zone forwards to the zone of an uplink: a guest network and a network the
// zone names by its device, not an isolated network (no forwarding), not one whose zone
// forwards only to a VPN zone, not one whose forwarding is off or of IPv6 alone, not the
// segment of a second uplink (the zone of the WAN forwards to no uplink zone), not a network
// that is down; a device with a wildcard is left out (F26, the review of 0.8.25).
func TestForwardingDevicesOf(t *testing.T) {
	const dump = `{"interface": [
	{"interface": "lan", "up": true, "l3_device": "br-lan", "route": []},
	{"interface": "guest", "up": true, "l3_device": "br-guest", "route": []},
	{"interface": "iot", "up": true, "l3_device": "br-iot", "route": []},
	{"interface": "kids", "up": true, "l3_device": "br-kids", "route": []},
	{"interface": "lab", "up": true, "l3_device": "br-lab", "route": []},
	{"interface": "lab6", "up": true, "l3_device": "br-lab6", "route": []},
	{"interface": "office", "up": false, "route": []},
	{"interface": "wan", "up": true, "l3_device": "eth1", "route": [{"target": "0.0.0.0", "mask": 0}]},
	{"interface": "wanb", "up": true, "l3_device": "eth2", "route": [{"target": "0.0.0.0", "mask": 0}]},
	{"interface": "vpn", "up": true, "l3_device": "wg0", "route": [{"target": "10.8.0.0", "mask": 24}]}
]}`
	const settings = `
config zone
	option name 'lan'
	list network 'lan'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wanb'

config zone
	option name 'guest'
	option network 'guest office'
	list device 'eth3.20'
	list device 'tun+'

config zone
	option name 'iot'
	list network 'iot'

config zone
	option name 'kids'
	list network 'kids'

config zone
	option name 'vpn'
	list network 'vpn'

config zone
	option name 'lab'
	list network 'lab'

config zone
	option name 'lab6'
	list network 'lab6'

config forwarding
	option src 'lan'
	option dest 'wan'

config forwarding
	option src 'guest'
	option dest 'wan'

config forwarding
	option src 'kids'
	option dest 'vpn'

config forwarding
	option src 'lab'
	option dest 'wan'
	option enabled '0'

config forwarding
	option src 'lab6'
	option dest 'wan'
	option family 'ipv6'

config forwarding
	option src 'wan'
	option dest 'lan'
`
	var parsed struct {
		Interfaces []netifdInterface `json:"interface"`
	}
	require.NoError(t, json.Unmarshal([]byte(dump), &parsed))
	firewall, err := uci.Parse([]byte(settings))
	require.NoError(t, err)
	require.Equal(t, []string{"br-guest", "br-lan", "eth3.20"}, forwardingDevicesOf(firewall, parsed.Interfaces))

	// no uplink up: nothing forwards to one
	var down []netifdInterface
	for _, networkInterface := range parsed.Interfaces {
		if networkInterface.Interface != "wan" && networkInterface.Interface != "wanb" {
			down = append(down, networkInterface)
		}
	}
	require.Empty(t, forwardingDevicesOf(firewall, down))
}
