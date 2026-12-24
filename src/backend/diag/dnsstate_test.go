package diag

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/model"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// recorder keeps the names a server was asked for.
type recorder struct {
	access sync.Mutex
	names  []string
}

func (r *recorder) serve(t *testing.T, rcode int) string {
	return serveUDPWith(t, func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		r.access.Lock()
		r.names = append(r.names, request.Question[0].Name)
		r.access.Unlock()
		replying(rcode, nil, nil)(writer, request)
	})
}

func (r *recorder) asked() []string {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]string{}, r.names...)
}

// asPodkop is what the resolver of a router answers when it asks podkop: a check name from FakeIP, and
// any other name as handler does.
func asPodkop(handler mDNS.HandlerFunc) mDNS.HandlerFunc {
	return func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		if strings.HasSuffix(request.Question[0].Name, ".fakeipchecker.podkop.net.") {
			replying(mDNS.RcodeSuccess, []string{"198.19.0.7"}, nil)(writer, request)
			return
		}
		handler(writer, request)
	}
}

func notThere(t *testing.T) string {
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer connection.Close()
	return connection.LocalAddr().String()
}

// What the check finds of the servers, of the provider in their place and of the resolver of the
// router, and the state each comes to.
func TestDNSState(t *testing.T) {
	t.Parallel()
	rcode := map[string]int{"answers": mDNS.RcodeSuccess, "no such name": mDNS.RcodeNameError, "refuses": mDNS.RcodeRefused, "fails": mDNS.RcodeServerFailure}
	for _, test := range []struct {
		name string
		// what each server of the list does, those of the provider and the resolver of the router
		servers  []string
		provider string
		router   string
		want     DNSState
		// asked tells whether the provider is asked in place of the list
		asked bool
		// past: the resolver of the router does not ask podkop
		past bool
	}{
		{"all is well", []string{"answers"}, "answers", "no such name", DNSWell, false, false},
		{"every server of a list answers", []string{"answers", "answers"}, "answers", "answers", DNSWell, false, false},
		{"the second server is silent", []string{"answers", "silent"}, "answers", "no such name", DNSNextServer, false, false},
		{"the first server is silent", []string{"silent", "answers"}, "answers", "no such name", DNSNextServer, false, false},
		{"a server refuses, another answers", []string{"refuses", "answers"}, "answers", "no such name", DNSNextServer, false, false},
		{"the one server is silent, the provider answers", []string{"silent"}, "answers", "no such name", DNSByProvider, true, false},
		{"every server is silent, the provider answers", []string{"silent", "silent"}, "no such name", "answers", DNSByProvider, true, false},
		{"the one server fails, the provider answers", []string{"fails"}, "answers", "answers", DNSByProvider, true, false},
		{"nobody answers", []string{"silent"}, "silent", "fails", DNSSilent, true, false},
		{"nobody answers, the router neither", []string{"silent", "silent"}, "silent", "silent", DNSSilent, true, false},
		{"nobody answers, the provider fails", []string{"silent"}, "fails", "fails", DNSSilent, true, false},
		{"the servers are silent and the provider is not to be asked", []string{"silent"}, "", "fails", DNSNoFallback, false, false},
		{"the one server refuses: the refusal is passed on", []string{"refuses"}, "answers", "refuses", DNSNoFallback, false, false},
		{"a server fails, another is silent: the group passes the failure on", []string{"fails", "silent"}, "answers", "fails", DNSNoFallback, false, false},
		{"the servers did not answer the check, the router does", []string{"silent"}, "", "no such name", DNSLate, false, false},
		{"the servers did not answer the check, the router does without the provider", []string{"silent"}, "silent", "no such name", DNSLate, true, false},
		{"the servers answer, the router does not", []string{"answers"}, "answers", "silent", DNSNotRouter, false, false},
		{"a server answers, the router fails", []string{"silent", "answers"}, "answers", "fails", DNSNotRouter, false, false},
		{"only the provider answers, the router does not", []string{"silent"}, "answers", "fails", DNSNotRouter, true, false},
		{"the servers are silent, the router asks somebody else", []string{"silent"}, "", "no such name", DNSPastPodkop, false, true},
		{"the provider answers in their place, but the router asks somebody else", []string{"silent"}, "answers", "no such name", DNSPastPodkop, true, true},
		{"a server answers, the router asks somebody else", []string{"answers"}, "answers", "no such name", DNSWell, false, true},
		{"nobody answers, and the router asks somebody else who does not either", []string{"silent"}, "silent", "fails", DNSSilent, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			make := func(what string) string {
				if what == "silent" {
					return notThere(t)
				}
				return new(recorder).serve(t, rcode[what])
			}
			resolver := func() string {
				if test.router == "silent" {
					return notThere(t)
				}
				handler := replying(rcode[test.router], nil, nil)
				if !test.past {
					handler = asPodkop(handler)
				}
				return serveUDPWith(t, handler)
			}
			settings := DNSSettings{Mode: "order", Running: true}
			for _, server := range test.servers {
				settings.Upstreams = append(settings.Upstreams, model.DNSUpstream{Type: "udp", Server: make(server)})
			}
			calls := 0
			if test.provider != "" {
				server := make(test.provider)
				settings.Fallback = func() []string { calls++; return []string{server} }
			}
			local := &probe{localAddress: resolver()}
			got := local.check(context.Background(), settings, nil)
			require.Equal(t, test.want, got.State)
			want := 0
			if test.asked {
				want = 1
			}
			require.Equal(t, want, calls, "the provider is asked only in place of a silent list")
			// without sing-box nothing is said
			settings.Running = false
			require.Equal(t, DNSNotTold, local.check(context.Background(), settings, nil).State)
		})
	}

	// the provider as a row of the list that is silent: it is among those that do not answer, and
	// nobody else is asked
	settings := DNSSettings{Upstreams: []model.DNSUpstream{{Type: "udp", Server: notThere(t)}, {Type: "provider"}}, Running: true, Providers: []string{notThere(t)}}
	require.Equal(t, DNSSilent, (&probe{localAddress: notThere(t)}).check(context.Background(), settings, nil).State)

	// the provider has told no DNS server: nobody of it was asked, and nobody can say that it is silent
	settings.Providers = nil
	require.Equal(t, DNSNoFallback, (&probe{localAddress: notThere(t)}).check(context.Background(), settings, nil).State)
	settings.Upstreams, settings.Fallback = settings.Upstreams[:1], func() []string { return nil }
	require.Equal(t, DNSNoFallback, (&probe{localAddress: notThere(t)}).check(context.Background(), settings, nil).State)

	// a DNS server that has an address of its own for every name, as some providers do for their page, is
	// not podkop
	page := serveUDPWith(t, replying(mDNS.RcodeSuccess, []string{"192.0.2.80"}, nil))
	require.Equal(t, DNSPastPodkop, (&probe{localAddress: page}).check(context.Background(), settings, nil).State)
}

// A row whose address podkop cannot use is not asked, and says so; with no other row the names are looked
// up at the provider.
func TestCheckDNSUnusableRow(t *testing.T) {
	t.Parallel()
	good, provider := serveUDP(t), serveUDP(t)
	local := &probe{localAddress: serveUDPWith(t, asPodkop(answering))}
	settings := DNSSettings{Upstreams: []model.DNSUpstream{{Type: "udp", Server: "127.0.0.1:99999"}}, Running: true, Fallback: func() []string { return []string{provider} }}
	got := local.check(context.Background(), settings, nil)
	require.Equal(t, []DNSUpstreamReport{{Type: "udp", Server: "127.0.0.1:99999", Unusable: true}}, got.Upstreams)
	require.Equal(t, DNSByProvider, got.State)
	settings.Upstreams = append(settings.Upstreams, model.DNSUpstream{Type: "udp", Server: good})
	got = local.check(context.Background(), settings, nil)
	require.Equal(t, []DNSUpstreamReport{{Type: "udp", Server: "127.0.0.1:99999", Unusable: true}, {Type: "udp", Server: good, Answers: true}}, got.Upstreams)
	require.Equal(t, DNSNextServer, got.State)
}

// In which states names are looked up: those of a warning, and all being well.
func TestDNSStateLooksUp(t *testing.T) {
	t.Parallel()
	for state, want := range map[DNSState]bool{DNSNotTold: false, DNSWell: true, DNSNextServer: true, DNSByProvider: true, DNSLate: true, DNSPastPodkop: false, DNSSilent: false, DNSNoFallback: false, DNSNotRouter: false} {
		require.Equal(t, want, state.LooksUp(), state)
	}
}

// The resolver of the router and the provider are asked for a name nobody has asked for, another one at
// each check, which does not tell who asks. That there is no such name is an answer; a refusal and a
// failure are none, and the name is asked for under a second domain then.
func TestCheckDNSAsksFreshNames(t *testing.T) {
	t.Parallel()
	router, provider := new(recorder), new(recorder)
	routerAddress, providerAddress := router.serve(t, mDNS.RcodeNameError), provider.serve(t, mDNS.RcodeNameError)
	settings := DNSSettings{Upstreams: []model.DNSUpstream{{Type: "udp", Server: notThere(t)}}, Running: true, Fallback: func() []string { return []string{providerAddress} }}
	const checks = 3
	for range checks {
		require.True(t, (&probe{localAddress: routerAddress}).check(context.Background(), settings, nil).RouterAnswers)
	}
	names := append(router.asked(), provider.asked()...)
	require.Len(t, names, 3*checks)
	seen, ofPodkop := make(map[string]bool), 0
	for _, name := range names {
		require.False(t, seen[name], "%s was asked for twice", name)
		seen[name] = true
		// the resolver of the router alone is asked for a check name of podkop, and only because no server
		// of the list answers
		if strings.HasSuffix(name, ".fakeipchecker.podkop.net.") {
			ofPodkop++
			continue
		}
		require.Regexp(t, `^[a-z]{12}\.example\.com\.$`, name)
	}
	require.Equal(t, checks, ofPodkop)
	require.NotContains(t, strings.Join(provider.asked(), " "), "podkop")
	router = new(recorder)
	settings.Upstreams[0].Server = serveUDP(t)
	require.Equal(t, DNSWell, (&probe{localAddress: router.serve(t, mDNS.RcodeNameError)}).check(context.Background(), settings, nil).State)
	require.Len(t, router.asked(), 1)
	require.NotContains(t, router.asked()[0], "podkop")

	for rcode, want := range map[int]bool{mDNS.RcodeSuccess: true, mDNS.RcodeNameError: true, mDNS.RcodeServerFailure: false, mDNS.RcodeRefused: false} {
		asked := new(recorder)
		require.Equal(t, want, (&probe{localAddress: asked.serve(t, rcode)}).router(context.Background()), mDNS.RcodeToString[rcode])
		if want {
			require.Len(t, asked.asked(), 1)
			continue
		}
		require.Len(t, asked.asked(), 2)
		require.True(t, strings.HasSuffix(asked.asked()[1], ".google.com."), asked.asked()[1])
	}
	// a name under the first domain fails, one under the second is answered
	filtered := serveUDPWith(t, func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		rcode := mDNS.RcodeNameError
		if strings.HasSuffix(request.Question[0].Name, ".example.com.") {
			rcode = mDNS.RcodeServerFailure
		}
		replying(rcode, nil, nil)(writer, request)
	})
	require.True(t, (&probe{localAddress: filtered}).router(context.Background()))
}

// A server that takes longer than a check used to wait, and less than the engine waits, answers and is
// told as slow; the resolver of the router is waited for past the 6 s the engine takes to pass two
// silent servers.
func TestCheckDNSWaitsAsTheEngine(t *testing.T) {
	t.Parallel()
	after := func(wait time.Duration) string {
		return serveUDPWith(t, func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
			time.Sleep(wait)
			answering(writer, request)
		})
	}
	settings := DNSSettings{Upstreams: []model.DNSUpstream{{Type: "udp", Server: after(2500 * time.Millisecond)}}, Running: true}
	got := (&probe{localAddress: after(6 * time.Second)}).check(context.Background(), settings, nil)
	require.True(t, got.RouterAnswers)
	require.True(t, got.Upstreams[0].Answers)
	require.InDelta(t, 2.5, got.Upstreams[0].Slow.Seconds(), 0.4)
	require.Equal(t, DNSWell, got.State)
}
