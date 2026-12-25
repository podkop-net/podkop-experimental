package diag

import (
	"slices"

	"github.com/podkop-net/podkop-experimental/src/backend/model"

	mDNS "github.com/miekg/dns"
)

// DNSState is how the names of the LAN are looked up now: what the lines of a check of the DNS come to
// together. It is decided here alone (DNS.state); the page and the global check have a sentence for
// each state and the colour of the silent servers from it.
type DNSState string

const (
	// DNSNotTold: sing-box does not run. The names are looked up without podkop then, and nothing
	// can be said of what podkop does.
	DNSNotTold DNSState = ""
	// DNSWell: every server of the list answers, and so does the resolver of the router.
	DNSWell DNSState = "well"
	// DNSNextServer: a server of the list gives no answer, another one does.
	DNSNextServer DNSState = "next_server"
	// DNSByProvider: no server of the list answers, and sing-box asks the DNS servers of the
	// internet provider meanwhile, which answer.
	DNSByProvider DNSState = "provider"
	// DNSLate: no server of the list answered the check, and the resolver of the router answers all
	// the same, though not by the provider: a server that is slow, or a line that loses questions.
	DNSLate DNSState = "late"
	// DNSPastPodkop: no server of the list answered, and the resolver of the router answers without
	// podkop: it does not ask podkop (asksPodkop), a dnsmasq or a filter that was set up by hand.
	DNSPastPodkop DNSState = "past_podkop"
	// DNSSilent: nobody looks up names, the provider was asked too: no reply came, or a refusal.
	DNSSilent DNSState = "silent"
	// DNSNoFallback: no server of the list answers, and sing-box does not ask the provider in their
	// place: the fallback is off, no DNS server of the provider is known, the servers are resolvers of
	// the LAN, or they reply and refuse.
	DNSNoFallback DNSState = "no_fallback"
	// DNSNotRouter: a server answers, of the list or of the provider, and the resolver of the router
	// does not.
	DNSNotRouter DNSState = "router"
)

// LooksUp tells whether names are looked up in this state: a server that is silent is no fault then.
func (s DNSState) LooksUp() bool {
	switch s {
	case DNSWell, DNSNextServer, DNSByProvider, DNSLate:
		return true
	}
	return false
}

// state is the state the findings come to. asksPodkop tells whether the resolver of the router asks
// podkop, as far as that was looked at (when no server of the list answered). providerAsked tells whether
// the DNS servers of the provider were asked, by a row of the list or in place of its servers,
// providerAnswers whether they answered in place of its servers.
func (d *DNS) state(running bool, asksPodkop bool, providerAsked bool, providerAnswers bool) DNSState {
	silent := slices.ContainsFunc(d.Upstreams, func(upstream DNSUpstreamReport) bool { return !upstream.Answers })
	switch {
	case !running:
		return DNSNotTold
	case d.RouterAnswers && d.ServerAnswers && silent:
		return DNSNextServer
	case d.RouterAnswers && d.ServerAnswers:
		return DNSWell
	case d.RouterAnswers && !asksPodkop:
		return DNSPastPodkop
	case d.RouterAnswers && providerAnswers:
		return DNSByProvider
	case d.RouterAnswers:
		return DNSLate
	case d.ServerAnswers || providerAnswers:
		return DNSNotRouter
	case providerAsked:
		return DNSSilent
	}
	return DNSNoFallback
}

// goesToProvider tells whether sing-box asks the provider when the servers of the list do what the check
// found of them, none of them having answered: after silence, not after a refusal, which it passes on.
// The one server of a list of one is an exception with SERVFAIL (exchangeWithFallback of the engine).
func (d *DNS) goesToProvider() bool {
	return !slices.ContainsFunc(d.Upstreams, func(upstream DNSUpstreamReport) bool {
		return upstream.Refusal != "" && (len(d.Upstreams) > 1 || upstream.Refusal != mDNS.RcodeToString[mDNS.RcodeServerFailure])
	})
}

// listsProvider tells whether the provider's servers are a row of the list.
func (d *DNS) listsProvider() bool {
	return slices.ContainsFunc(d.Upstreams, func(upstream DNSUpstreamReport) bool { return upstream.Type == model.DNSTypeProvider })
}
