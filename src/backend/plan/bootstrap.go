package plan

import (
	"slices"
	"strconv"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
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

// BootstrapLast is the address of the last resort the setting names (bootstrap_dns_server):
// an address of IPv4 or IPv6 (in brackets or bare), asked at port 53. The page of earlier
// versions let a name, a port and a path through, and the option is written by hand now: what
// is no address is not usable (a name would need a server to resolve it), and the default
// takes its place; a port or a path after an address is left out, and so are blanks around it.
// An empty setting is no last resort at all.
func BootstrapLast(setting string) (address string, usable bool) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return "", true
	}
	host, _, _ := splitServer(setting)
	if !model.IsIP(host) {
		return model.DefaultBootstrapDNSServer, false
	}
	return host, true
}

// BootstrapSources are the servers that resolve the names of the DNS servers given by name (a
// row of the list, the resolver of an interface source), in the order they are asked. upstreams
// is the DNS server list, last the setting of the last resort (bootstrap_dns_server: 77.88.8.8
// when the option is not there; BootstrapLast).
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
	last, _ = BootstrapLast(last)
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
	if setting := b.config.Settings.BootstrapDNSServer; setting != "" {
		if address, usable := BootstrapLast(setting); !usable {
			b.tell(notice.Notice{Code: notice.SettingReplaced, Section: notice.SectionSettings, Field: "bootstrap_dns_server", Args: []string{notice.UsedDefault}}, "bootstrap_dns_server ", strconv.Quote(setting), " is no address: ", address, " is used")
		}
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
