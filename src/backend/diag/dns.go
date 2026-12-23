// Package diag holds the checks the backend runs for its user interface.
package diag

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	mDNS "github.com/miekg/dns"
)

const (
	// probeName is the name every probe asks for, the one the shell backend asks for.
	probeName = "google.com."
	// probeTimeout is what the shell backend gives its DNS tool: one try of two seconds.
	probeTimeout = 2 * time.Second
	// probeRepeat is when a question over UDP goes out again: when the engine repeats one that
	// got no answer (it does so once more after 3 s, which is past probeTimeout). A packet that
	// the line lost is not a server that is silent.
	probeRepeat = time.Second
)

// DNS is what the check of the DNS found.
type DNS struct {
	// Type and Server are those of the first server of the list, as the settings have them;
	// an account in the address of a server is masked.
	Type   string
	Server string
	// Mode is how the servers of the list are asked, Upstreams what each of them did
	Mode      string
	Upstreams []DNSUpstreamReport
	// ServerAnswers and RouterAnswers tell who answered: a server of the list, the resolver of
	// the router.
	ServerAnswers bool
	RouterAnswers bool
	// Bootstrap are the servers that resolve the names of the DNS servers given by name, in the
	// order sing-box asks them (plan.BootstrapSources); none when every server is given by
	// address. Answers of one: it gave an address for every name; Refusal: the reply it gave
	// without one. Names is what was found of each name, BootstrapAnswers whether every name
	// has an address (also when there is no name).
	Bootstrap        []DNSUpstreamReport
	Names            []DNSNameReport
	BootstrapAnswers bool
	// DHCPAsksBackend tells whether dnsmasq is set up to ask the backend.
	DHCPAsksBackend bool
	// DHCPWriters are the packages that run and commit the dhcp configuration, podkop's
	// uncommitted take-over of dnsmasq with it (DHCPWriters); the caller fills it in.
	DHCPWriters []string
}

// DNSUpstreamReport is what the check found of a server of the list. Providers are the
// provider's servers netifd knows, for a row of the provider. Answers: it answered (NOERROR
// or NXDOMAIN). Refusal is the rcode of a server that replied with another one (REFUSED,
// SERVFAIL): it is there, but sing-box asks the next server, as it would of one that is not.
type DNSUpstreamReport struct {
	Type      string
	Server    string
	Providers []string
	Answers   bool
	Refusal   string
}

// DNSNameReport is what the check found of the name of a DNS server. The check asks every
// source for it at once and takes the reply sing-box would: that of the first source in the
// order that answers (NOERROR or NXDOMAIN, as the group of the engine counts an answer). By is
// the place of that source in DNS.Bootstrap, -1 when none answered; Addresses are what it
// gave; Refusal tells an answer without an address ("NXDOMAIN", or "NODATA" for no record).
type DNSNameReport struct {
	Name      string
	By        int
	Addresses []string
	Refusal   string
}

// DNSSettings is what the check needs of the settings, as written there. Providers are the DNS
// servers of the uplinks netifd knows: what a row of the provider asks, and the names of the
// DNS servers are resolved with. Resolvers are the DNS servers of the interface sources that
// have one. Bootstrap is the last server asked for the name of a DNS server
// (bootstrap_dns_server).
type DNSSettings struct {
	Upstreams []model.DNSUpstream
	Mode      string
	Providers []string
	Resolvers []string
	Bootstrap string
}

// Names are the names of the DNS servers given by name, each once: those of the rows of the
// list and of the resolvers of the interface sources. With none, nothing resolves a name of a
// DNS server and the configuration has no servers for it.
func (s DNSSettings) Names() []string {
	var names []string
	add := func(server string) {
		host, _, _ := plan.SplitServer(server)
		if host != "" && !model.IsIP(host) && !slices.Contains(names, host) {
			names = append(names, host)
		}
	}
	for _, upstream := range s.Upstreams {
		if upstream.Type != model.DNSTypeProvider {
			add(upstream.Server)
		}
	}
	for _, resolver := range s.Resolvers {
		add(resolver)
	}
	return names
}

// probe is the settings of the probes; a test replaces the trusted certificates and the
// ports the local resolver is at.
type probe struct {
	roots        *x509.CertPool
	localAddress string
}

// CheckDNS asks the DNS servers of the settings and the resolver of the router for a name,
// each from the router itself and not through the proxy, and tells whether dnsmasq is set up
// to ask the backend. When a DNS server is given by name, it also asks the servers that
// resolve such names for it (plan.BootstrapSources). The questions are asked at once: the
// check takes the time of the slowest.
//
// Where it differs from the shell backend, which runs dig: a port in the setting is used
// (dig is given "host:port" as a name and fails), and the certificate of a DoT or DoH
// server is verified as sing-box verifies it (dig does not look at it).
func CheckDNS(ctx context.Context, settings DNSSettings, dhcp *uci.Package) *DNS {
	return (&probe{localAddress: "127.0.0.1:53"}).check(ctx, settings, dhcp)
}

func (p *probe) check(ctx context.Context, settings DNSSettings, dhcp *uci.Package) *DNS {
	report := &DNS{
		Mode:            settings.Mode,
		DHCPAsksBackend: dnsmasqAsksBackend(dhcp),
	}
	for _, upstream := range settings.Upstreams {
		row := DNSUpstreamReport{Type: upstream.Type, Server: maskServer(upstream.Server)}
		if upstream.Type == model.DNSTypeProvider {
			row.Providers = settings.Providers
		}
		report.Upstreams = append(report.Upstreams, row)
	}
	if len(report.Upstreams) > 0 {
		report.Type, report.Server = report.Upstreams[0].Type, report.Upstreams[0].Server
	}
	// the servers that resolve the names of the DNS servers given by name
	names := settings.Names()
	var sources []plan.BootstrapSource
	if len(names) > 0 {
		sources = plan.BootstrapSources(settings.Upstreams, settings.Bootstrap)
	}
	for _, source := range sources {
		row := DNSUpstreamReport{Type: source.Type, Server: maskServer(source.Server)}
		if source.Type == model.DNSTypeProvider {
			row.Providers = settings.Providers
		}
		report.Bootstrap = append(report.Bootstrap, row)
	}
	// every server of the list and the router are asked at once, and each source for each name
	questions := len(settings.Upstreams) + 1 + len(sources)*len(names)
	results := make(chan func(), questions)
	for index, upstream := range settings.Upstreams {
		go func() {
			rcode := p.listed(ctx, upstream, settings.Providers)
			results <- func() {
				row := &report.Upstreams[index]
				row.Answers = answers(rcode)
				if rcode != noReply && !row.Answers {
					row.Refusal = mDNS.RcodeToString[rcode]
				}
				report.ServerAnswers = report.ServerAnswers || row.Answers
			}
		}()
	}
	go func() {
		ok := p.plain(ctx, p.localAddress)
		results <- func() { report.RouterAnswers = ok }
	}()
	replies := make([][]nameReply, len(names))
	for nameIndex, name := range names {
		replies[nameIndex] = make([]nameReply, len(sources))
		for sourceIndex, source := range sources {
			go func() {
				reply := p.resolve(ctx, source.DNSUpstream, settings.Providers, name)
				results <- func() { replies[nameIndex][sourceIndex] = reply }
			}()
		}
	}
	for range questions {
		(<-results)()
	}
	report.BootstrapAnswers = true
	for nameIndex, name := range names {
		found := DNSNameReport{Name: maskServer(name), By: -1}
		for sourceIndex, reply := range replies[nameIndex] {
			if len(reply.addresses) == 0 && reply.rcode != noReply && report.Bootstrap[sourceIndex].Refusal == "" {
				report.Bootstrap[sourceIndex].Refusal = reply.refusal()
			}
			if found.By < 0 && answers(reply.rcode) {
				found.By, found.Addresses = sourceIndex, reply.addresses
				if len(reply.addresses) == 0 {
					found.Refusal = reply.refusal()
				}
			}
		}
		report.BootstrapAnswers = report.BootstrapAnswers && len(found.Addresses) > 0
		report.Names = append(report.Names, found)
	}
	for sourceIndex := range report.Bootstrap {
		report.Bootstrap[sourceIndex].Answers = !slices.ContainsFunc(replies, func(ofName []nameReply) bool { return len(ofName[sourceIndex].addresses) == 0 })
	}
	return report
}

// nameReply is what a source replied to the question for the name of a DNS server.
type nameReply struct {
	rcode     int
	addresses []string
}

// refusal names a reply without an address: its rcode, NODATA for NOERROR with no record.
func (r nameReply) refusal() string {
	if r.rcode == mDNS.RcodeSuccess {
		return "NODATA"
	}
	return mDNS.RcodeToString[r.rcode]
}

// resolve asks a source for the addresses of a name: IPv4, and IPv6 when it answers that the
// name has none of IPv4. The provider's servers are asked at once, and the first answer taken.
func (p *probe) resolve(ctx context.Context, source model.DNSUpstream, providers []string, name string) nameReply {
	ask := func(queryType uint16) *mDNS.Msg {
		message := new(mDNS.Msg)
		message.SetQuestion(mDNS.Fqdn(name), queryType)
		if source.Type != model.DNSTypeProvider {
			return p.ask(ctx, source.Type, source.Server, message)
		}
		asked := make(chan *mDNS.Msg, len(providers))
		for _, server := range providers {
			address := server
			if _, _, err := net.SplitHostPort(server); err != nil {
				address = net.JoinHostPort(server, "53")
			}
			go func() { asked <- p.plainAsk(ctx, address, message.Copy()) }()
		}
		var best *mDNS.Msg
		for range providers {
			reply := <-asked
			if reply != nil && answers(reply.Rcode) {
				return reply
			}
			if best == nil {
				best = reply
			}
		}
		return best
	}
	addressesOf := func(reply *mDNS.Msg) []string {
		var addresses []string
		for _, record := range reply.Answer {
			switch address := record.(type) {
			case *mDNS.A:
				addresses = append(addresses, address.A.String())
			case *mDNS.AAAA:
				addresses = append(addresses, address.AAAA.String())
			}
		}
		return addresses
	}
	reply := ask(mDNS.TypeA)
	if reply == nil {
		return nameReply{rcode: noReply}
	}
	found := nameReply{rcode: reply.Rcode, addresses: addressesOf(reply)}
	if reply.Rcode == mDNS.RcodeSuccess && len(found.addresses) == 0 {
		if other := ask(mDNS.TypeAAAA); other != nil && other.Rcode == mDNS.RcodeSuccess {
			found.addresses = addressesOf(other)
		}
	}
	return found
}

// noReply is the rcode of a probe that got no reply.
const noReply = -1

// answers tells whether an rcode is an answer, as the DNS servers of the type group of the
// engine count it.
func answers(rcode int) bool {
	return rcode == mDNS.RcodeSuccess || rcode == mDNS.RcodeNameError
}

// listed asks a server of the list for the rcode of its reply; a row of the provider answers
// when one of its servers does, and refuses when none answers and one refuses.
func (p *probe) listed(ctx context.Context, upstream model.DNSUpstream, providers []string) int {
	if upstream.Type != model.DNSTypeProvider {
		return p.upstream(ctx, upstream.Type, upstream.Server)
	}
	replies := make(chan int, len(providers))
	for _, server := range providers {
		address := server
		if _, _, err := net.SplitHostPort(server); err != nil {
			address = net.JoinHostPort(server, "53")
		}
		go func() { replies <- p.plainReply(ctx, address) }()
	}
	best := noReply
	for range providers {
		rcode := <-replies
		if answers(rcode) {
			return rcode
		}
		if best == noReply {
			best = rcode
		}
	}
	return best
}

func (p *probe) upstream(ctx context.Context, serverType string, server string) int {
	return rcodeOf(p.ask(ctx, serverType, server, question()))
}

// ask sends a question to a server of the settings, "type" and "host[:port][/path]"; nil when
// no reply came, or the server is of no kind the backend knows.
func (p *probe) ask(ctx context.Context, serverType string, server string, message *mDNS.Msg) *mDNS.Msg {
	host, port, path := plan.SplitServer(server)
	if host == "" {
		return nil
	}
	switch serverType {
	case "udp":
		return p.plainAsk(ctx, net.JoinHostPort(host, cmp.Or(port, "53")), message)
	case "dot":
		return p.overTLS(ctx, host, cmp.Or(port, "853"), message)
	case "doh":
		return p.overHTTPS(ctx, host, cmp.Or(port, "443"), cmp.Or(path, "/dns-query"), message)
	}
	return nil
}

func question() *mDNS.Msg {
	message := new(mDNS.Msg)
	message.SetQuestion(probeName, mDNS.TypeA)
	return message
}

// plain asks a resolver over UDP. Any reply counts, a refusal included: the resolver of the
// router is there.
func (p *probe) plain(ctx context.Context, address string) bool {
	return p.plainReply(ctx, address) != noReply
}

// plainReply asks over UDP for the rcode of the reply.
func (p *probe) plainReply(ctx context.Context, address string) int {
	return rcodeOf(p.plainAsk(ctx, address, question()))
}

// plainAsk sends a question over UDP, and the same again from the same socket when no reply
// came within probeRepeat; nil when none came within probeTimeout. The reply to either of them
// counts, so that a server slower than probeRepeat still answers.
func (p *probe) plainAsk(ctx context.Context, address string, message *mDNS.Msg) *mDNS.Msg {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	client := &mDNS.Client{Net: "udp", Timeout: probeTimeout}
	connection, err := client.DialContext(ctx, address)
	if err != nil {
		return nil
	}
	defer connection.Close()
	packet, err := message.Pack()
	if err != nil {
		return nil
	}
	again := time.AfterFunc(probeRepeat, func() { connection.Write(packet) })
	defer again.Stop()
	reply, _, err := client.ExchangeWithConnContext(ctx, message, connection)
	if err != nil {
		return nil
	}
	return reply
}

// rcodeOf is the rcode of a reply, noReply of none.
func rcodeOf(reply *mDNS.Msg) int {
	if reply == nil {
		return noReply
	}
	return reply.Rcode
}

func (p *probe) overTLS(ctx context.Context, host string, port string, message *mDNS.Msg) *mDNS.Msg {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	client := &mDNS.Client{Net: "tcp-tls", Timeout: probeTimeout, TLSConfig: &tls.Config{ServerName: host, RootCAs: p.roots}}
	reply, _, err := client.ExchangeContext(ctx, message, net.JoinHostPort(host, port))
	if err != nil {
		return nil
	}
	return reply
}

func (p *probe) overHTTPS(ctx context.Context, host string, port string, path string, message *mDNS.Msg) *mDNS.Msg {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	packed, err := message.Pack()
	if err != nil {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(host, port)+path, bytes.NewReader(packed))
	if err != nil {
		return nil
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	transport := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: p.roots}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65535))
	if err != nil {
		return nil
	}
	reply := new(mDNS.Msg)
	if reply.Unpack(body) != nil {
		return nil
	}
	return reply
}

// maskServer hides the identifier of a NextDNS account, which is a part of the server's
// name or path: the report is shown and copied into bug reports.
func maskServer(server string) string {
	const suffix = ".dns.nextdns.io"
	const prefix = "dns.nextdns.io/"
	if strings.HasSuffix(server, suffix) {
		identifier, _, _ := strings.Cut(server, ".")
		return strings.Repeat("*", len(identifier)) + suffix
	}
	if rest, found := strings.CutPrefix(server, prefix); found {
		return prefix + strings.Repeat("*", len(rest))
	}
	return server
}

// dnsmasqAsksBackend tells whether every dnsmasq of the settings sends its questions to
// the backend and keeps no cache of its own. With no dnsmasq at all the answer is yes, as
// the shell backend has it.
func dnsmasqAsksBackend(dhcp *uci.Package) bool {
	if dhcp == nil {
		return false
	}
	for _, section := range dhcp.SectionsOfType("dnsmasq") {
		asks := false
		for _, server := range strings.Fields(section.Get("server")) {
			if server == dataplane.DNSAddress {
				asks = true
				break
			}
		}
		if section.Get("cachesize") != "0" || section.Get("noresolv") != "1" || !asks {
			return false
		}
	}
	return true
}
