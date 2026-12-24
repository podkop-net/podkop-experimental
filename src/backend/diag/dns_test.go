package diag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// answering answers every question with one address.
func answering(writer mDNS.ResponseWriter, request *mDNS.Msg) {
	response := new(mDNS.Msg)
	response.SetReply(request)
	record, _ := mDNS.NewRR(request.Question[0].Name + " 60 IN A 192.0.2.1")
	response.Answer = []mDNS.RR{record}
	writer.WriteMsg(response)
}

// refusing replies REFUSED to every question.
func refusing(writer mDNS.ResponseWriter, request *mDNS.Msg) {
	response := new(mDNS.Msg)
	response.SetRcode(request, mDNS.RcodeRefused)
	writer.WriteMsg(response)
}

func serveUDP(t *testing.T) string {
	return serveUDPWith(t, answering)
}

func serveUDPWith(t *testing.T, handler mDNS.HandlerFunc) string {
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &mDNS.Server{PacketConn: connection, Handler: handler}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return connection.LocalAddr().String()
}

// A server of each kind on this host, and a server that is not there.
func TestCheckDNS(t *testing.T) {
	udp := serveUDP(t)
	_, udpPort, _ := net.SplitHostPort(udp)

	// DNS over HTTPS and over TLS behind the certificate of a test server
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/dns-query" && request.URL.Path != "/custom/path" {
			http.NotFound(writer, request)
			return
		}
		body, _ := io.ReadAll(request.Body)
		question := new(mDNS.Msg)
		if question.Unpack(body) != nil {
			http.Error(writer, "no DNS message", http.StatusBadRequest)
			return
		}
		response := new(mDNS.Msg)
		response.SetReply(question)
		packed, _ := response.Pack()
		writer.Header().Set("Content-Type", "application/dns-message")
		writer.Write(packed)
	}))
	web.EnableHTTP2 = true
	web.StartTLS()
	t.Cleanup(web.Close)
	_, httpsPort, _ := net.SplitHostPort(web.Listener.Addr().String())
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	require.NoError(t, err)
	overTLS := &mDNS.Server{Listener: listener, Net: "tcp-tls", Handler: mDNS.HandlerFunc(answering)}
	go overTLS.ActivateAndServe()
	t.Cleanup(func() { overTLS.Shutdown() })
	_, tlsPort, _ := net.SplitHostPort(listener.Addr().String())

	// a port nothing listens on
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	_, closedPort, _ := net.SplitHostPort(closed.LocalAddr().String())
	closed.Close()

	trusting := &probe{roots: roots, localAddress: udp}
	// one server of the list, given by address: no name to resolve, and the last server for
	// the names of DNS servers (bootstrap) is not asked
	one := func(serverType string, server string, bootstrap string) DNSSettings {
		return DNSSettings{Upstreams: []model.DNSUpstream{{Type: serverType, Server: server}}, Mode: "order", Bootstrap: bootstrap}
	}
	for _, test := range []struct {
		settings DNSSettings
		probe    *probe
		want     DNS
	}{
		{one("udp", "127.0.0.1:"+udpPort, "127.0.0.1"), trusting, DNS{ServerAnswers: true, RouterAnswers: true}},
		{one("udp", "127.0.0.1:"+closedPort, ""), trusting, DNS{RouterAnswers: true}},
		{one("dot", "127.0.0.1:"+tlsPort, ""), trusting, DNS{ServerAnswers: true, RouterAnswers: true}},
		{one("doh", "127.0.0.1:"+httpsPort, ""), trusting, DNS{ServerAnswers: true, RouterAnswers: true}},
		{one("doh", "127.0.0.1:"+httpsPort+"/custom/path", ""), trusting, DNS{ServerAnswers: true, RouterAnswers: true}},
		{one("doh", "127.0.0.1:"+httpsPort+"/no/such/path", ""), trusting, DNS{RouterAnswers: true}},
		// the certificate of the server is not trusted: sing-box would not talk to it either
		{one("dot", "127.0.0.1:"+tlsPort, ""), &probe{localAddress: udp}, DNS{RouterAnswers: true}},
		{one("doh", "127.0.0.1:"+httpsPort, ""), &probe{localAddress: udp}, DNS{RouterAnswers: true}},
		// a kind of server the backend does not know, and no server at all
		{one("quic", "127.0.0.1:"+udpPort, ""), trusting, DNS{RouterAnswers: true}},
		{one("udp", "", ""), &probe{localAddress: "127.0.0.1:" + closedPort}, DNS{}},
	} {
		got := test.probe.check(context.Background(), test.settings, nil)
		want := test.want
		upstream := test.settings.Upstreams[0]
		want.Type, want.Server, want.Mode = upstream.Type, upstream.Server, "order"
		want.Upstreams = []DNSUpstreamReport{{Type: upstream.Type, Server: upstream.Server, Answers: want.ServerAnswers}}
		want.BootstrapAnswers = true
		require.Equal(t, want, *got, "%+v", test.settings)
	}

	// a list: each server is asked, one that answers is enough; a row of the provider asks the
	// provider's servers
	got := trusting.check(context.Background(), DNSSettings{
		Upstreams: []model.DNSUpstream{{Type: "udp", Server: "127.0.0.1:" + closedPort}, {Type: "provider"}, {Type: "doh", Server: "127.0.0.1:" + httpsPort}},
		Mode:      "fastest",
		Providers: []string{"127.0.0.1:" + closedPort, "127.0.0.1:" + udpPort},
	}, nil)
	require.Equal(t, "fastest", got.Mode)
	require.Equal(t, "udp", got.Type)
	require.True(t, got.ServerAnswers)
	require.Equal(t, []DNSUpstreamReport{
		{Type: "udp", Server: "127.0.0.1:" + closedPort},
		{Type: "provider", Providers: []string{"127.0.0.1:" + closedPort, "127.0.0.1:" + udpPort}, Answers: true},
		{Type: "doh", Server: "127.0.0.1:" + httpsPort, Answers: true},
	}, got.Upstreams)
	// the provider without servers netifd knows does not answer
	got = trusting.check(context.Background(), DNSSettings{Upstreams: []model.DNSUpstream{{Type: "provider"}}}, nil)
	require.False(t, got.ServerAnswers)

	// a server that refuses replies, but does not answer: sing-box asks the next one; a row of
	// the provider answers when one of its servers does
	refuser := serveUDPWith(t, refusing)
	got = trusting.check(context.Background(), DNSSettings{
		Upstreams: []model.DNSUpstream{{Type: "udp", Server: refuser}, {Type: "provider"}},
		Providers: []string{refuser, udp},
	}, nil)
	require.True(t, got.ServerAnswers)
	require.Equal(t, []DNSUpstreamReport{
		{Type: "udp", Server: refuser, Refusal: "REFUSED"},
		{Type: "provider", Providers: []string{refuser, udp}, Answers: true},
	}, got.Upstreams)
	got = trusting.check(context.Background(), DNSSettings{Upstreams: []model.DNSUpstream{{Type: "provider"}}, Providers: []string{refuser, "127.0.0.1:" + closedPort}}, nil)
	require.False(t, got.ServerAnswers)
	require.Equal(t, "REFUSED", got.Upstreams[0].Refusal)
	// the resolver of the router that refuses looks no name up
	got = (&probe{localAddress: refuser}).check(context.Background(), one("udp", refuser, ""), nil)
	require.False(t, got.RouterAnswers)
	require.False(t, got.ServerAnswers)
}

// A packet lost on the line does not make a server silent: the question goes out again, the
// same one from the same socket. A server slower than that still answers, one that never does
// is told as silent when it was before.
func TestCheckDNSAsksAgain(t *testing.T) {
	var access sync.Mutex
	asked := make(map[string][]time.Time)
	// it replies to the question of the given number from one socket and drops those before
	from := func(number int, wait time.Duration) string {
		return serveUDPWith(t, func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
			key := writer.LocalAddr().String() + " " + writer.RemoteAddr().String() + " " + strconv.Itoa(int(request.Id)) + " " + request.Question[0].String()
			access.Lock()
			asked[key] = append(asked[key], time.Now())
			count := len(asked[key])
			access.Unlock()
			if count != number {
				return
			}
			time.Sleep(wait)
			answering(writer, request)
		})
	}
	losing, slow, silent := from(2, 0), from(1, 1500*time.Millisecond), from(0, 0)
	var settings DNSSettings
	for _, server := range []string{losing, slow, silent} {
		settings.Upstreams = append(settings.Upstreams, model.DNSUpstream{Type: "udp", Server: server})
	}
	started := time.Now()
	got := (&probe{localAddress: serveUDP(t)}).check(context.Background(), settings, nil)
	took := time.Since(started)
	require.Equal(t, []DNSUpstreamReport{
		{Type: "udp", Server: losing, Answers: true},
		{Type: "udp", Server: slow, Answers: true},
		{Type: "udp", Server: silent},
	}, got.Upstreams)
	// a server of a list has what the engine gives it
	require.GreaterOrEqual(t, took, memberTimeout)
	require.Less(t, took, memberTimeout+time.Second)
	access.Lock()
	defer access.Unlock()
	require.Len(t, asked, 3, "both questions of a server are one, from one socket")
	for key, times := range asked {
		require.Len(t, times, 2, key)
		require.InDelta(t, probeRepeats[0].Seconds(), times[1].Sub(times[0]).Seconds(), 0.5, key)
	}
}

// replying makes a server that replies to a question for an address of IPv4 with the rcode
// and those addresses, and to one for an address of IPv6 with those of IPv6.
func replying(rcode int, ipv4 []string, ipv6 []string) mDNS.HandlerFunc {
	return func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		response := new(mDNS.Msg)
		response.SetRcode(request, rcode)
		name := request.Question[0].Name
		switch request.Question[0].Qtype {
		case mDNS.TypeA:
			for _, address := range ipv4 {
				record, _ := mDNS.NewRR(name + " 60 IN A " + address)
				response.Answer = append(response.Answer, record)
			}
		case mDNS.TypeAAAA:
			for _, address := range ipv6 {
				record, _ := mDNS.NewRR(name + " 60 IN AAAA " + address)
				response.Answer = append(response.Answer, record)
			}
		}
		writer.WriteMsg(response)
	}
}

// The names of the DNS servers given by name: who is asked for them and in which order, and
// whose reply is taken. The DNS servers given by name are not there (.invalid), only their
// names are asked for.
func TestCheckDNSNames(t *testing.T) {
	good := serveUDP(t)
	other := serveUDPWith(t, replying(mDNS.RcodeSuccess, []string{"198.51.100.7", "198.51.100.8"}, nil))
	noSuchName := serveUDPWith(t, replying(mDNS.RcodeNameError, nil, nil))
	noRecord := serveUDPWith(t, replying(mDNS.RcodeSuccess, nil, nil))
	onlyIPv6 := serveUDPWith(t, replying(mDNS.RcodeSuccess, nil, []string{"2001:db8::1"}))
	refuser := serveUDPWith(t, refusing)
	// answers for one name only
	partial := serveUDPWith(t, func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		if request.Question[0].Name == "one.invalid." {
			answering(writer, request)
			return
		}
		replying(mDNS.RcodeNameError, nil, nil)(writer, request)
	})
	closedConnection, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	closed := closedConnection.LocalAddr().String()
	closedConnection.Close()

	byName := model.DNSUpstream{Type: "doh", Server: "one.invalid"}
	row := func(server string) model.DNSUpstream { return model.DNSUpstream{Type: "udp", Server: server} }
	source := func(server string, answers bool, refusal string) DNSUpstreamReport {
		return DNSUpstreamReport{Type: "udp", Server: server, Answers: answers, Refusal: refusal}
	}
	provider := func(servers []string, answers bool, refusal string) DNSUpstreamReport {
		return DNSUpstreamReport{Type: "provider", Providers: servers, Answers: answers, Refusal: refusal}
	}
	for name, test := range map[string]struct {
		settings  DNSSettings
		bootstrap []DNSUpstreamReport
		names     []DNSNameReport
		answers   bool
	}{
		"the first source answers": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(good), row(other)}, Providers: []string{other}},
			[]DNSUpstreamReport{source(good, true, ""), source(other, true, ""), provider([]string{other}, true, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Addresses: []string{"192.0.2.1"}}},
			true,
		},
		"a source that is not there gives way to the next": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(closed), row(other)}},
			[]DNSUpstreamReport{source(closed, false, ""), source(other, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 1, Addresses: []string{"198.51.100.7", "198.51.100.8"}}},
			true,
		},
		"a source that refuses gives way to the next": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(refuser), row(good)}},
			[]DNSUpstreamReport{source(refuser, false, "REFUSED"), source(good, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 1, Addresses: []string{"192.0.2.1"}}},
			true,
		},
		"a source that tells there is no such name is taken at its word": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(noSuchName), row(good)}},
			[]DNSUpstreamReport{source(noSuchName, false, "NXDOMAIN"), source(good, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Refusal: "NXDOMAIN"}},
			false,
		},
		"a source that has no record of the name is taken at its word": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(noRecord), row(good)}},
			[]DNSUpstreamReport{source(noRecord, false, "NODATA"), source(good, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Refusal: "NODATA"}},
			false,
		},
		"an address of IPv6 when the name has none of IPv4": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(onlyIPv6)}},
			[]DNSUpstreamReport{source(onlyIPv6, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Addresses: []string{"2001:db8::1"}}},
			true,
		},
		"the provider after the rows, the first of its servers that answers": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(closed)}, Providers: []string{closed, refuser, good}},
			[]DNSUpstreamReport{source(closed, false, ""), provider([]string{closed, refuser, good}, true, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 1, Addresses: []string{"192.0.2.1"}}},
			true,
		},
		"the one row of a list is no source: the provider": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName}, Providers: []string{good}},
			[]DNSUpstreamReport{provider([]string{good}, true, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Addresses: []string{"192.0.2.1"}}},
			true,
		},
		"the row of the provider is the provider's place, the encrypted rows come first": {
			DNSSettings{Upstreams: []model.DNSUpstream{{Type: "provider"}, row(good), byName, {Type: "dot", Server: closed}}, Providers: []string{other}},
			[]DNSUpstreamReport{{Type: "dot", Server: closed}, source(good, true, ""), provider([]string{other}, true, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 1, Addresses: []string{"192.0.2.1"}}},
			true,
		},
		"the name of the DNS server of an interface source": {
			DNSSettings{Upstreams: []model.DNSUpstream{row(good)}, Resolvers: []string{"two.invalid:853", "192.0.2.9"}, Providers: []string{other}},
			[]DNSUpstreamReport{provider([]string{other}, true, "")},
			[]DNSNameReport{{Name: "two.invalid", By: 0, Addresses: []string{"198.51.100.7", "198.51.100.8"}}},
			true,
		},
		"two names, a source that knows one of them": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, {Type: "dot", Server: "two.invalid"}, row(partial), row(good)}},
			[]DNSUpstreamReport{source(partial, false, "NXDOMAIN"), source(good, true, ""), provider(nil, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: 0, Addresses: []string{"192.0.2.1"}}, {Name: "two.invalid", By: 0, Refusal: "NXDOMAIN"}},
			false,
		},
		"nobody answers": {
			DNSSettings{Upstreams: []model.DNSUpstream{byName, row(closed)}, Providers: []string{closed}},
			[]DNSUpstreamReport{source(closed, false, ""), provider([]string{closed}, false, "")},
			[]DNSNameReport{{Name: "one.invalid", By: -1}},
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := (&probe{localAddress: good}).check(context.Background(), test.settings, nil)
			require.Equal(t, test.bootstrap, got.Bootstrap)
			require.Equal(t, test.names, got.Names)
			require.Equal(t, test.answers, got.BootstrapAnswers)
		})
	}
}

// A server given by name while the resolver of the router gives no address, as when dnsmasq is stopped: it
// is asked at the address its sources gave, with its name for the certificate. It is not silent for the
// fault of the router. A name nobody has an address of leaves it silent.
func TestCheckDNSAtTheAddressOfItsSources(t *testing.T) {
	t.Parallel()
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		question := new(mDNS.Msg)
		if question.Unpack(body) != nil {
			http.Error(writer, "no DNS message", http.StatusBadRequest)
			return
		}
		packed, _ := new(mDNS.Msg).SetReply(question).Pack()
		writer.Write(packed)
	}))
	web.StartTLS()
	t.Cleanup(web.Close)
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	require.NoError(t, err)
	overTLS := &mDNS.Server{Listener: listener, Net: "tcp-tls", Handler: mDNS.HandlerFunc(answering)}
	go overTLS.ActivateAndServe()
	t.Cleanup(func() { overTLS.Shutdown() })

	noResolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}}
	local := &probe{roots: roots, localAddress: notThere(t), system: noResolver}
	source := serveUDPWith(t, replying(mDNS.RcodeSuccess, []string{"127.0.0.1"}, nil))
	for serverType, address := range map[string]string{"udp": serveUDP(t), "dot": listener.Addr().String(), "doh": web.Listener.Addr().String()} {
		_, port, _ := net.SplitHostPort(address)
		settings := DNSSettings{Upstreams: []model.DNSUpstream{{Type: serverType, Server: "example.com:" + port}}, Providers: []string{source}, Running: true}
		got := local.check(context.Background(), settings, nil)
		require.True(t, got.Upstreams[0].Answers, serverType)
		require.Equal(t, DNSNotRouter, got.State, serverType)
		settings.Providers = nil
		require.False(t, local.check(context.Background(), settings, nil).ServerAnswers, serverType)
	}
}

// The names of the DNS servers given by name, each once; an address is no name.
func TestDNSSettingsNames(t *testing.T) {
	t.Parallel()
	require.Empty(t, DNSSettings{
		Upstreams: []model.DNSUpstream{{Type: "udp", Server: "9.9.9.9"}, {Type: "doh", Server: "1.1.1.1/dns-query"}, {Type: "dot", Server: "[2620:fe::fe]:853"}, {Type: "provider"}},
		Resolvers: []string{"192.0.2.9:5353"},
	}.Names())
	require.Equal(t, []string{"dns.google", "dns.quad9.net", "resolver.example"}, DNSSettings{
		Upstreams: []model.DNSUpstream{{Type: "doh", Server: "dns.google/dns-query"}, {Type: "udp", Server: "9.9.9.9"}, {Type: "dot", Server: "dns.quad9.net:853"}, {Type: "doh", Server: "dns.google"}},
		Resolvers: []string{"resolver.example", "dns.google"},
	}.Names())
}

func TestMaskServer(t *testing.T) {
	t.Parallel()
	for server, want := range map[string]string{
		"1.1.1.1":                    "1.1.1.1",
		"dns.google/dns-query":       "dns.google/dns-query",
		"abc123.dns.nextdns.io":      "******.dns.nextdns.io",
		"dns.nextdns.io/abc123":      "dns.nextdns.io/******",
		"dns.nextdns.io/abc123/home": "dns.nextdns.io/***********",
		"dns.nextdns.io":             "dns.nextdns.io",
	} {
		require.Equal(t, want, maskServer(server))
	}
}

func TestDnsmasqAsksBackend(t *testing.T) {
	t.Parallel()
	for content, want := range map[string]bool{
		"config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n":                           true,
		"config dnsmasq\n\tlist server '9.9.9.9'\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n":  true,
		"config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '150'\n":                         false,
		"config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '0'\n\toption cachesize '0'\n":                           false,
		"config dnsmasq\n\tlist server '127.0.0.4'\n\toption noresolv '1'\n\toption cachesize '0'\n":                            false,
		"config dnsmasq\n\toption noresolv '1'\n\toption cachesize '0'\n":                                                       false,
		"config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\nconfig dnsmasq 'guest'\n": false,
		"config dhcp 'lan'\n\toption interface 'lan'\n":                                                                         true,
	} {
		parsed, err := uci.Parse([]byte(content))
		require.NoError(t, err)
		require.Equal(t, want, dnsmasqAsksBackend(parsed), content)
	}
	require.False(t, dnsmasqAsksBackend(nil))
}
