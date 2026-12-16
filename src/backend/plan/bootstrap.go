package plan

import (
	"slices"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
)

// BootstrapSource is a server that resolves the names of the DNS servers given by name.
type BootstrapSource struct {
	// Type and Server are those of a row of the DNS server list; the servers of the internet
	// provider have the type of their row (model.DNSTypeProvider) and no address
	model.DNSUpstream
	// Row is the place of the row of the list the source is (from 0, in the list without its
	// repeated rows), -1 for a source that is no row of the list
	Row int
}

// BootstrapSources are the servers that resolve the names of the DNS servers given by name (a
// row of the list, the resolver of an interface source), in the order they are asked. upstreams
// is the DNS server list, last the address of the settings (bootstrap_dns_server: 77.88.8.8
// when the option is not there).
//
// The order is that of trust:
//
//   - the rows of the list given by address, the encrypted ones first (DoH, DoT: a server that
//     proves who it is and is reached by its address cannot be impersonated), then the plain
//     ones (UDP), each kind in the order of the list;
//   - the DNS servers of the internet provider: the provider's row of the list, or a source of
//     their own;
//   - the last resort, for when nobody before it answers: last, left out when a plain row of
//     the list is that address already, or when it is empty.
//
// The server of a list of one row is no source: it is no member of a group and has the provider
// fallback of its own, which the engine takes from a member of any group.
func BootstrapSources(upstreams []model.DNSUpstream, last string) []BootstrapSource {
	// the last resort is an address, IPv6 too ("[2001:db8::1]" or bare), on port 53
	if host, _, _ := splitServer(last); model.IsIPv6(host) {
		last = host
	}
	var rows []model.DNSUpstream
	for _, upstream := range upstreams {
		if !slices.Contains(rows, upstream) {
			rows = append(rows, upstream)
		}
	}
	if len(rows) < 2 {
		rows = nil
	}
	var encrypted, plain []BootstrapSource
	provider := BootstrapSource{DNSUpstream: model.DNSUpstream{Type: model.DNSTypeProvider}, Row: -1}
	listed := false
	for index, row := range rows {
		host, port, _ := splitServer(row.Server)
		switch {
		case row.Type == model.DNSTypeProvider:
			provider.Row = index
		case !model.IsIP(host):
		case row.Type == "udp":
			plain = append(plain, BootstrapSource{DNSUpstream: row, Row: index})
			listed = listed || (host == last && (port == "" || port == "53"))
		default:
			encrypted = append(encrypted, BootstrapSource{DNSUpstream: row, Row: index})
		}
	}
	sources := append(append(encrypted, plain...), provider)
	if !listed && last != "" {
		sources = append(sources, BootstrapSource{DNSUpstream: model.DNSUpstream{Type: "udp", Server: last}, Row: -1})
	}
	return sources
}

// bootstrapServers are podkop-engine's group "bootstrap-dns-server" of the sources
// (BootstrapSources), asked in their order (a member that does not answer gives way to the
// next), and the members it does not share with the list. Nothing when no server points to the
// group, as with every server given by address.
func (b *builder) bootstrapServers() []any {
	needed := false
	for _, server := range b.dnsServers {
		fields, isObject := server.(*object)
		if !isObject {
			continue
		}
		if resolver, _ := fields.get("domain_resolver"); resolver == tagBootstrapDNSServer {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}
	var rows []model.DNSUpstream
	for _, row := range b.dnsRows {
		rows = append(rows, row.upstream)
	}
	var servers []any
	var members []string
	for _, source := range BootstrapSources(rows, b.config.Settings.BootstrapDNSServer) {
		switch {
		case source.Row >= 0:
			members = append(members, b.dnsRows[source.Row].tag)
		case source.Type == model.DNSTypeProvider:
			servers = append(servers, newObject("type", "provider", "tag", tagBootstrapProvider))
			members = append(members, tagBootstrapProvider)
		default:
			servers = append(servers, newObject("type", "udp", "tag", tagBootstrapLast, "server", source.Server, "server_port", 53))
			members = append(members, tagBootstrapLast)
		}
	}
	return append(servers, newObject("type", "group", "tag", tagBootstrapDNSServer, "servers", stringsToAny(members), "strategy", model.DNSModeOrder))
}
