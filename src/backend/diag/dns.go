// Package diag holds the checks the backend runs for its user interface.
package diag

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	checkname "github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	mDNS "github.com/miekg/dns"
)

const (
	// probeName is the name the servers are asked for, the one the shell backend asks for.
	probeName = "google.com."
	// probeTimeout is what the shell backend gives its DNS tool: one try of two seconds. A server
	// of the list has more (serverTimeout), and is told as slow when it takes longer than this.
	probeTimeout = 2 * time.Second
	// serverTimeout and memberTimeout are what a server of the list has for an answer: what the
	// engine gives it before it asks somebody else, the one server of a list of one 3.5 s
	// (fallbackPrimaryTimeout in its dns/client_fallback.go), one of several 3 s (groupAttemptMax in
	// dns/transport_group.go). A server that answers within it serves the LAN and is not silent:
	// with 2 s a server that took 2.5 s could not be told from one the provider stands in for.
	serverTimeout = 3500 * time.Millisecond
	memberTimeout = 3 * time.Second
	// providerTimeout is what the provider's servers have in place of silent servers: what the
	// engine gives them (fallbackTimeout in dns/client_fallback.go).
	providerTimeout = 3 * time.Second
	// routerTimeout is how long the resolver of the router is waited for: longer than the engine
	// takes to go on to somebody who answers when those before him are silent. It took 3.5 s with one
	// silent server, 3.0 s to the second server of a list and 6.0 s past a list of two or three
	// silent ones to the provider, for the first two names after a start and at once for those after
	// them (each 5 starts, sing-box 1.14.11-r35 in an OpenWrt 24.10.8 container,
	// lab/v0830/L/n/first.sh, 2026-12-24). With 2 s the line was red then while every name was
	// answered.
	routerTimeout = 7 * time.Second
)

// probeRepeats are when a question over UDP goes out again while no answer has come: when the engine
// repeats one (freshRetransmitAt in its dns/exchange_fresh.go), those before the timeout of the
// question. A packet that the line lost is not a server that is silent.
var probeRepeats = []time.Duration{time.Second, 3 * time.Second}

// freshZones are the domains the resolver of the router is asked for a name under that nobody has asked
// for (freshName): a cache cannot answer it, neither that of the engine nor one before or behind it. No
// such name exists; that there is none, or no record, is an answer. The operator of the DNS server sees
// the name at each check, so it is under a domain that tells nothing of podkop: example.com is there for
// such uses, and resolvers treat it as any other name (RFC 6761, 6.5). A name under .invalid or .test
// would not do: the dnsmasq of OpenWrt answers those itself (/usr/share/dnsmasq/rfc6761.conf). The
// second domain is asked when the first gets a refusal: its own servers may be out of reach, or a
// filter may block it, while names are looked up.
var freshZones = []string{"example.com.", "google.com."}

// freshName makes a name under a domain that nobody has asked for: a label of twelve letters.
func freshName(zone string) string {
	label := make([]byte, 12)
	_, _ = rand.Read(label)
	for index := range label {
		label[index] = 'a' + label[index]%26
	}
	return string(label) + "." + zone
}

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
	// State is what these findings come to: how the names of the LAN are looked up now.
	State DNSState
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
// SERVFAIL): it is there, but sing-box asks the next server, as it would of one that is not. Slow is
// how long an answer took that came late (probeTimeout), 0 for one in good time. Unusable: podkop has
// left the row out of the list, because its address cannot be used (plan.NoDNSPort).
type DNSUpstreamReport struct {
	Type      string
	Server    string
	Providers []string
	Answers   bool
	Refusal   string
	Slow      time.Duration
	Unusable  bool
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
// servers of the internet provider sing-box asks: what a row of the provider asks, and the names of the
// DNS servers are resolved with. Resolvers are the DNS servers of the interface sources that
// have one. Bootstrap is the last server asked for the name of a DNS server
// (bootstrap_dns_server). Running tells whether sing-box runs. Fallback gives the DNS servers of the
// provider that sing-box asks when no server of the list answers, nil when it does not ask them, and none
// when it knows none: it is called only when none of the list has answered, so that nobody else is asked
// while the DNS is well.
type DNSSettings struct {
	Upstreams []model.DNSUpstream
	Mode      string
	Providers []string
	Resolvers []string
	Bootstrap string
	Running   bool
	Fallback  func() []string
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

// probe is the settings of the probes; a test replaces the trusted certificates, the
// ports the local resolver is at and what looks up the name of a DNS server for this router (nil: the
// resolver of the system).
type probe struct {
	roots        *x509.CertPool
	localAddress string
	system       *net.Resolver
}

// CheckDNS asks the DNS servers of the settings and the resolver of the router for a name,
// each from the router itself and not through the proxy, and tells whether dnsmasq is set up
// to ask the backend. When a DNS server is given by name, it also asks the servers that
// resolve such names for it (plan.BootstrapSources). The questions are asked at once: the
// check takes the time of the slowest. After them, and only when no server of the list has answered, the
// provider's servers are asked in their place, when sing-box does so too (DNSSettings.Fallback), and the
// resolver of the router whether it asks podkop at all (asksPodkop).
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
		row := DNSUpstreamReport{Type: upstream.Type, Server: maskServer(upstream.Server), Unusable: plan.NoDNSPort(upstream)}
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
	// two more: the provider in place of the list, and whether the router asks podkop
	results := make(chan func(), questions+2)
	lookups := make(map[string]*lookup, len(names))
	for _, name := range names {
		lookups[name] = &lookup{found: make(chan struct{})}
	}
	timeout := serverTimeout
	if len(settings.Upstreams) > 1 {
		timeout = memberTimeout
	}
	providerAsked, providerAnswers, asksPodkop := report.listsProvider() && len(settings.Providers) > 0, false, true
	asked := len(settings.Upstreams)
	// what is asked when no server of the list has answered
	instead := func() {
		if settings.Running {
			questions++
			go func() {
				asks := p.asksPodkop(ctx)
				results <- func() { asksPodkop = asks }
			}()
		}
		if settings.Fallback == nil || !report.goesToProvider() {
			return
		}
		questions++
		go func() {
			servers := settings.Fallback()
			ok := answers(p.provider(ctx, servers, freshQuestion(freshZones[0]), providerTimeout))
			results <- func() { providerAsked, providerAnswers = len(servers) > 0, ok }
		}()
	}
	for index, upstream := range settings.Upstreams {
		go func() {
			rcode, took := noReply, time.Duration(0)
			if !report.Upstreams[index].Unusable {
				rcode, took = p.listed(ctx, upstream, settings.Providers, lookups, timeout)
			}
			results <- func() {
				row := &report.Upstreams[index]
				row.Answers = answers(rcode)
				if rcode != noReply && !row.Answers {
					row.Refusal = mDNS.RcodeToString[rcode]
				}
				if row.Answers && took >= probeTimeout {
					row.Slow = took
				}
				report.ServerAnswers = report.ServerAnswers || row.Answers
				asked--
				if asked == 0 && !report.ServerAnswers {
					instead()
				}
			}
		}()
	}
	go func() {
		ok := p.router(ctx)
		results <- func() { report.RouterAnswers = ok }
	}()
	replies := make([][]nameReply, len(names))
	for nameIndex, name := range names {
		replies[nameIndex] = make([]nameReply, len(sources))
		waited := len(sources)
		for sourceIndex, source := range sources {
			go func() {
				reply := p.resolve(ctx, source.DNSUpstream, settings.Providers, name)
				results <- func() {
					replies[nameIndex][sourceIndex] = reply
					if waited--; waited == 0 {
						lookups[name].is(replies[nameIndex])
					}
				}
			}()
		}
	}
	for ; questions > 0; questions-- {
		(<-results)()
	}
	report.State = report.state(settings.Running, asksPodkop, providerAsked, providerAnswers)
	report.BootstrapAnswers = true
	for nameIndex, name := range names {
		found := DNSNameReport{Name: maskServer(name), By: -1}
		for sourceIndex, reply := range replies[nameIndex] {
			if len(reply.addresses) == 0 && reply.rcode != noReply && report.Bootstrap[sourceIndex].Refusal == "" {
				report.Bootstrap[sourceIndex].Refusal = reply.refusal()
			}
		}
		if found.By = taken(replies[nameIndex]); found.By >= 0 {
			reply := replies[nameIndex][found.By]
			found.Addresses = reply.addresses
			if len(reply.addresses) == 0 {
				found.Refusal = reply.refusal()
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

// taken is the place of the reply sing-box takes of those of the sources of a name: the first that
// answers; -1 when none does.
func taken(replies []nameReply) int {
	return slices.IndexFunc(replies, func(reply nameReply) bool { return answers(reply.rcode) })
}

// lookup is the name of a DNS server while its sources are asked for it: its addresses, once found is
// closed.
type lookup struct {
	found     chan struct{}
	addresses []string
}

func (l *lookup) is(replies []nameReply) {
	if by := taken(replies); by >= 0 {
		l.addresses = replies[by].addresses
	}
	close(l.found)
}

// wait gives the addresses once every source has replied; none when ctx ends before.
func (l *lookup) wait(ctx context.Context) []string {
	select {
	case <-l.found:
		return l.addresses
	case <-ctx.Done():
		return nil
	}
}

// resolve asks a source for the addresses of a name: IPv4, and IPv6 when it answers that the
// name has none of IPv4. The provider's servers are asked at once, and the first answer taken.
func (p *probe) resolve(ctx context.Context, source model.DNSUpstream, providers []string, name string) nameReply {
	ask := func(queryType uint16) *mDNS.Msg {
		message := new(mDNS.Msg)
		message.SetQuestion(mDNS.Fqdn(name), queryType)
		if source.Type != model.DNSTypeProvider {
			return p.ask(ctx, source.Type, source.Server, message, probeTimeout)
		}
		asked := make(chan *mDNS.Msg, len(providers))
		for _, server := range providers {
			address := server
			if _, _, err := net.SplitHostPort(server); err != nil {
				address = net.JoinHostPort(server, "53")
			}
			go func() { asked <- p.plainAsk(ctx, address, message.Copy(), probeTimeout) }()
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

// listed asks a server of the list for the rcode of its reply and tells how long that took; a row of
// the provider answers when one of its servers does, and refuses when none answers and one refuses.
//
// The name of a server is looked up by the resolver of the router. When that gives no address (dnsmasq
// is stopped), the server is asked at the address its sources gave for the name, which is where sing-box
// asks it: a server that is well is not blamed for the DNS of the router.
func (p *probe) listed(ctx context.Context, upstream model.DNSUpstream, providers []string, lookups map[string]*lookup, timeout time.Duration) (rcode int, took time.Duration) {
	started := time.Now()
	if upstream.Type == model.DNSTypeProvider {
		return p.provider(ctx, providers, question(probeName), timeout), time.Since(started)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reply, err := p.exchange(ctx, upstream.Type, upstream.Server, "", question(probeName), timeout)
	host, _, _ := plan.SplitServer(upstream.Server)
	var unknown *net.DNSError
	if name := lookups[host]; name != nil && errors.As(err, &unknown) {
		for _, address := range name.wait(ctx) {
			started = time.Now()
			if reply, err = p.exchange(ctx, upstream.Type, upstream.Server, address, question(probeName), timeout); err == nil {
				break
			}
		}
	}
	return rcodeOf(reply), time.Since(started)
}

// provider asks the servers of the provider at once for the rcode of their reply: that of the first
// that answers, or else of one that refuses.
func (p *probe) provider(ctx context.Context, servers []string, message *mDNS.Msg, timeout time.Duration) int {
	replies := make(chan int, len(servers))
	for _, server := range servers {
		address := server
		if _, _, err := net.SplitHostPort(server); err != nil {
			address = net.JoinHostPort(server, "53")
		}
		go func() { replies <- rcodeOf(p.plainAsk(ctx, address, message.Copy(), timeout)) }()
	}
	best := noReply
	for range servers {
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

// router tells whether the resolver of the router looks names up: whether it answers for a name nobody
// has asked for. A refusal is no answer, a failure (SERVFAIL) neither: it is what a device gets while
// no DNS server answers.
func (p *probe) router(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, routerTimeout)
	defer cancel()
	for _, zone := range freshZones {
		if answers(rcodeOf(p.plainAsk(ctx, p.localAddress, freshQuestion(zone), routerTimeout))) {
			return true
		}
	}
	return false
}

// asksPodkop tells whether the resolver of the router asks podkop: a check name, which podkop alone
// answers with an address of FakeIP, and nobody else has. One nobody has asked for, so that no cache
// answers it. It goes to the DNS server of somebody else when the router asks another one, and is asked
// only when no server of the list has answered; the check of FakeIP asks for one each time.
func (p *probe) asksPodkop(ctx context.Context) bool {
	reply := p.plainAsk(ctx, p.localAddress, question(mDNS.Fqdn(checkname.Name(checkname.NewLabel()))), probeTimeout)
	if reply == nil {
		return false
	}
	return slices.ContainsFunc(reply.Answer, func(record mDNS.RR) bool {
		answer, isAddress := record.(*mDNS.A)
		if !isAddress {
			return false
		}
		address, _ := netip.AddrFromSlice(answer.A)
		return dataplane.FakeIPPrefix.Contains(address.Unmap())
	})
}

// ask sends a question to a server of the settings, "type" and "host[:port][/path]"; nil when
// no reply came, or the server is of no kind the backend knows.
func (p *probe) ask(ctx context.Context, serverType string, server string, message *mDNS.Msg, timeout time.Duration) *mDNS.Msg {
	reply, _ := p.exchange(ctx, serverType, server, "", message, timeout)
	return reply
}

var errNoServer = errors.New("not a DNS server")

// exchange is ask with the reason why no reply came. at is the address the server is asked at, "" when
// the resolver of the router is to look up its name.
func (p *probe) exchange(ctx context.Context, serverType string, server string, at string, message *mDNS.Msg, timeout time.Duration) (*mDNS.Msg, error) {
	host, port, path := plan.SplitServer(server)
	if host == "" {
		return nil, errNoServer
	}
	at = cmp.Or(at, host)
	switch serverType {
	case "udp":
		return p.plain(ctx, net.JoinHostPort(at, cmp.Or(port, "53")), message, timeout)
	case "dot":
		return p.overTLS(ctx, host, net.JoinHostPort(at, cmp.Or(port, "853")), message, timeout)
	case "doh":
		port = cmp.Or(port, "443")
		return p.overHTTPS(ctx, "https://"+net.JoinHostPort(host, port)+cmp.Or(path, "/dns-query"), net.JoinHostPort(at, port), message, timeout)
	}
	return nil, errNoServer
}

func (p *probe) dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Resolver: p.system}
}

func question(name string) *mDNS.Msg {
	message := new(mDNS.Msg)
	message.SetQuestion(name, mDNS.TypeA)
	return message
}

func freshQuestion(zone string) *mDNS.Msg {
	return question(freshName(zone))
}

// plainAsk sends a question over UDP; nil when no reply came within the timeout.
func (p *probe) plainAsk(ctx context.Context, address string, message *mDNS.Msg, timeout time.Duration) *mDNS.Msg {
	reply, _ := p.plain(ctx, address, message, timeout)
	return reply
}

// plain sends a question over UDP, and the same again from the same socket while no reply has
// come (probeRepeats). The reply to any of them counts, so that a server slower than the first repeat
// still answers.
func (p *probe) plain(ctx context.Context, address string, message *mDNS.Msg, timeout time.Duration) (*mDNS.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &mDNS.Client{Net: "udp", Timeout: timeout, Dialer: p.dialer(timeout)}
	connection, err := client.DialContext(ctx, address)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	packet, err := message.Pack()
	if err != nil {
		return nil, err
	}
	for _, after := range probeRepeats {
		if after < timeout {
			again := time.AfterFunc(after, func() { connection.Write(packet) })
			defer again.Stop()
		}
	}
	reply, _, err := client.ExchangeWithConnContext(ctx, message, connection)
	return whole(reply, err)
}

// whole is a reply without an error, or none with one: the DNS client gives some errors a message beside
// them.
func whole(reply *mDNS.Msg, err error) (*mDNS.Msg, error) {
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// rcodeOf is the rcode of a reply, noReply of none.
func rcodeOf(reply *mDNS.Msg) int {
	if reply == nil {
		return noReply
	}
	return reply.Rcode
}

// overTLS asks the server at an address (host:port) that has the certificate of host.
func (p *probe) overTLS(ctx context.Context, host string, address string, message *mDNS.Msg, timeout time.Duration) (*mDNS.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &mDNS.Client{Net: "tcp-tls", Timeout: timeout, Dialer: p.dialer(timeout), TLSConfig: &tls.Config{ServerName: host, RootCAs: p.roots}}
	reply, _, err := client.ExchangeContext(ctx, message, address)
	return whole(reply, err)
}

// overHTTPS asks the server of a URL at an address (host:port).
func (p *probe) overHTTPS(ctx context.Context, link string, address string, message *mDNS.Msg, timeout time.Duration) (*mDNS.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	packed, err := message.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, link, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	transport := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: p.roots},
		DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
			return p.dialer(timeout).DialContext(ctx, network, address)
		}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("the server answers " + response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65535))
	if err != nil {
		return nil, err
	}
	reply := new(mDNS.Msg)
	return whole(reply, reply.Unpack(body))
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
