package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The DNS servers of the provider are those the engine asks: of every uplink, without the addresses of the
// router itself and with the interface of a link-local one; of the output interface alone when the
// configuration has one, none when that uplink has told none. An instance that is closed has none.
func TestProviderDNS(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "ubus"), []byte(`#!/bin/sh
cat <<'J'
{"interface": [
	{"interface": "lan", "up": true, "proto": "static", "l3_device": "br-lan", "route": [], "dns-server": ["192.168.1.5"]},
	{"interface": "wan", "up": true, "proto": "dhcp", "l3_device": "pdkwan0", "route": [{"target": "0.0.0.0", "mask": 0}], "dns-server": ["127.0.0.1", "192.0.2.53", "fe80::53"]},
	{"interface": "modem", "up": true, "proto": "dhcp", "l3_device": "pdkwan1", "route": [{"target": "0.0.0.0", "mask": 0, "metric": 10}], "dns-server": []}
]}
J
`), 0o755))
	t.Setenv("PATH", directory+":"+os.Getenv("PATH"))
	for output, want := range map[string][]string{"": {"192.0.2.53", "fe80::53%pdkwan0"}, "pdkwan0": {"192.0.2.53", "fe80::53%pdkwan0"}, "pdkwan1": nil} {
		bound := ""
		if output != "" {
			bound = `, "default_interface": "` + output + `"`
		}
		instance, err := Build([]byte(`{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct-out"}], "route": {"final": "direct-out"` + bound + `}}`))
		require.NoError(t, err)
		require.Equal(t, want, instance.ProviderDNS(), output)
		require.NoError(t, instance.Close(10*time.Second))
		require.Empty(t, instance.ProviderDNS())
	}
}
