package plan

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"

	"github.com/stretchr/testify/require"
)

// When sing-box can ask the provider in place of silent servers, by the rules of the engine
// (dns/client_fallback.go, dns/transport_group.go): not when the provider is a row of the list already,
// and not when every row is a resolver of the LAN, whose questions are not for the provider.
func TestProviderFallback(t *testing.T) {
	t.Parallel()
	row := func(servers ...string) []model.DNSUpstream {
		var rows []model.DNSUpstream
		for _, server := range servers {
			if server == "provider" {
				rows = append(rows, model.DNSUpstream{Type: model.DNSTypeProvider})
				continue
			}
			rows = append(rows, model.DNSUpstream{Type: "udp", Server: server})
		}
		return rows
	}
	for _, test := range []struct {
		servers []string
		want    bool
	}{
		{[]string{"8.8.8.8"}, true},
		{[]string{"8.8.8.8:5353"}, true},
		{[]string{"dns.google/dns-query"}, true},
		{[]string{"[2620:fe::fe]:853"}, true},
		{[]string{"192.168.1.5", "8.8.8.8"}, true},
		{nil, false},
		{[]string{""}, false},
		{[]string{"provider"}, false},
		{[]string{"8.8.8.8", "provider"}, false},
		{[]string{"192.168.1.5"}, false},
		{[]string{"192.168.1.5:5335", "10.0.0.1"}, false},
		{[]string{"127.0.0.1:5353"}, false},
		{[]string{"100.100.100.100"}, false},
		{[]string{"[fd00::1]:53"}, false},
		{[]string{"[fe80::1]"}, false},
		{[]string{"adguard.lan"}, false},
		{[]string{"adguard"}, false},
		{[]string{"dns.home.arpa"}, false},
	} {
		require.Equal(t, test.want, ProviderFallback(row(test.servers...)), "%q", test.servers)
	}
}
