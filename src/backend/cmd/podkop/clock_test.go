//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The clock asks the DoH rows of the table "DNS servers", whatever the old options beside it say;
// settings whose DNS servers are all plain still have one to ask.
func TestClockServers(t *testing.T) {
	t.Parallel()
	row := func(kind string, server string) string {
		return "config dns_server\n\toption type '" + kind + "'\n\toption server '" + server + "'\n"
	}
	// what the package ships
	const shipped = "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '77.88.8.8'\n"
	const oldDoH = "config settings 'settings'\n\toption dns_type 'doh'\n\toption dns_server 'dns.old.example'\n"
	for _, test := range []struct {
		name     string
		settings string
		want     []string
	}{
		{"the rows of the table, in their order", shipped + row("udp", "9.9.9.9") + row("doh", "dns.a.example/path") + row("dot", "dns.b.example") + row("doh", "8.8.8.8"), []string{"dns.a.example/path", "8.8.8.8"}},
		{"not the old options beside a table", oldDoH + row("doh", "8.8.8.8") + row("doh", "8.8.8.8"), []string{"8.8.8.8"}},
		{"the old options without a table", oldDoH, []string{"dns.old.example"}},
		{"the old options with a table of plain servers", oldDoH + row("udp", "9.9.9.9"), []string{"dns.old.example"}},
		{"plain servers alone", shipped + row("udp", "9.9.9.9") + row("provider", ""), []string{"1.1.1.1"}},
		{"the settings of the package", shipped, []string{"1.1.1.1"}},
		{"settings without the old options", "config settings 'settings'\n", []string{"1.1.1.1"}},
		{"no settings", "config settings 'settings", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "podkop")
			require.NoError(t, os.WriteFile(path, []byte(test.settings), 0o600))
			require.Equal(t, test.want, clockServers(path))
		})
	}
	require.Nil(t, clockServers(filepath.Join(t.TempDir(), "absent")))
}
