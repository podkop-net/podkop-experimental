package api

import (
	"context"
	"encoding/json"
	"net/http"
)

// RulesState is what the dashboard tells of the rules without testing anything: of each rule that
// is on where its traffic goes now and how many of its servers answered the last check. The
// configuration that runs and the memory of the engine have all of it; only netifd is asked, for
// Uplink and SourcesWithoutAddress. Times are ages, in seconds: the clock of a router jumps at its first
// synchronisation, and that of the browser is another one.
type RulesState struct {
	// Interval is how often the servers of a rule in use are checked, in seconds. A result nobody
	// renews (AtRest) that is older than FreshFor (an interval and the time a check may take) tells
	// nothing of now: the engine stops the checks of a rule nothing goes through. While they go on the
	// last result counts, also in a long round. Zero while nothing runs.
	Interval int `json:"interval_s,omitempty"`
	FreshFor int `json:"fresh_s,omitempty"`
	// RetryIn is in how many seconds a start that failed is tried again by the clock (0: any moment
	// now), with the last result "retrying"; a change of the network tries it sooner.
	RetryIn *int `json:"retry_in_s,omitempty"`
	// LineOut tells that nothing gets out though the router may have its default route: the backend found
	// at its last look that neither 1.1.1.1 and 8.8.8.8 nor a server takes a connection, and no server has
	// passed a test since. It looks for the tests of rules at rest (TestDue): with rules in use alone, and
	// while no page is open, there is none. Such a rule keeps its results from before. While it is told,
	// the two addresses are asked again at a read.
	LineOut bool `json:"line_out,omitempty"`
	// Uplink tells whether an interface of the router is up with a default route; absent when netifd
	// did not answer. A router whose way out netifd does not know has none here: a server that
	// answered lately says more.
	Uplink *bool `json:"uplink,omitempty"`
	// SourcesWithoutAddress are the source interfaces, as the settings name them, when none of them has
	// an address and no interface of netifd uses one: podkop gets no traffic of the LAN, and every rule
	// goes out directly. So it is after VLAN filtering moved the LAN from br-lan to br-lan.1. Absent
	// while one has an address, while an interface is down or starting, for a tunnel, and when it cannot
	// be told.
	SourcesWithoutAddress []string `json:"sources_without_address,omitempty"`
	// Rules are the rules that are on, in the order of the settings; none while nothing runs.
	Rules []RuleState `json:"rules"`
	// Notices are what a user has to know of the servers in use; none when there is nothing.
	Notices []Notice `json:"notices,omitempty"`
	// Tags tell what the outbounds named here are (plan.TagOf, as podkop_tags of clash_api
	// get_proxies has them): a tag is not to be taken apart.
	Tags json.RawMessage `json:"tags,omitempty"`
}

// NoticeSSHHostKey: the SSH server of a source is taken with any host key, as its outbound JSON names
// none.
const NoticeSSHHostKey = "ssh_no_host_key"

// Notice is something to know of a source, by its section.
type Notice struct {
	Code   string `json:"code"`
	Source string `json:"source"`
}

// The states of a rule that goes through servers. An answer of a server nobody tests now counts
// while it is not older than FreshFor.
const (
	// StateAnswers: a server of the rule answered.
	StateAnswers = "answers"
	// StateFallback: the rule goes through a fallback, which answered.
	StateFallback = "fallback"
	// StateSilent: nothing the rule can go through answered its last check, or its connections still
	// go to Block though something does again.
	StateSilent = "silent"
	// StatePinnedSilent: the server chosen by hand does not answer, and not every other is silent.
	StatePinnedSilent = "pinned_silent"
	// StateNoServers: its sources name no server now and it has no fallback, or only Block; its
	// connections are refused.
	StateNoServers = "no_servers"
	// StateOld: its last checks, passed or failed, were longer ago than FreshFor, and no new ones come.
	StateOld = "old"
	// StateUntested: nothing of it was checked yet.
	StateUntested = "untested"
)

// The results of a server or a fallback. Old: nobody checks it now, and the last check was longer ago
// than FreshFor.
const (
	ResultAnswer   = "answer"
	ResultSilent   = "silent"
	ResultOld      = "old"
	ResultUntested = "untested"
)

// RuleState is how a rule is now.
type RuleState struct {
	// Rule is the section of the rule, Name its name.
	Rule string `json:"rule"`
	Name string `json:"name"`
	// Exit is where it goes: servers, direct, block, or none when no row of it names a filled
	// source. Everything after TakesNothing is there for a rule that goes through servers.
	Exit string `json:"exit"`
	// TakesNothing tells that no traffic goes through the rule: no_list (no list, and nothing else
	// brings it traffic), no_device (only for devices, and none of them is one).
	TakesNothing string `json:"takes_nothing,omitempty"`
	// Selector is the outbound of the rule: a round of its URL test is asked for by it
	// (clash_api get_group_latency), a server chosen by hand through it.
	Selector string `json:"selector,omitempty"`
	State    string `json:"state,omitempty"`
	// AtRest tells that nobody checks the servers of the rule now: nothing went through its URL test
	// for 30 minutes, or since the start; it stays on a server chosen by hand; or it has one server and
	// no URL test. TestDue tells that its state is not known, or will not be in a moment, until
	// somebody asks for a test of its Selector (clash_api get_proxy_latency): the open page does.
	AtRest  bool `json:"at_rest,omitempty"`
	TestDue bool `json:"test_due,omitempty"`
	// Now is the outbound the rule has chosen for TCP; none for StateNoServers.
	Now *RuleNow `json:"now,omitempty"`
	// Pinned tells that Now was chosen by hand on the dashboard.
	Pinned bool `json:"pinned,omitempty"`
	// Mode is the server choice: fastest, loss or balance; none for a rule without a URL test, whose
	// one server is checked only when asked. Balance are the servers a balance uses now, with the
	// devices on each.
	Mode    string          `json:"mode,omitempty"`
	Balance []BalanceServer `json:"balance,omitempty"`
	// Servers count the servers of the rule, Fallbacks those of each fallback, in their order.
	Servers   *ServerCount    `json:"servers,omitempty"`
	Fallbacks []FallbackState `json:"fallbacks,omitempty"`
	// UDP tells that the UDP of the rule does not go where its TCP does, or does not get through;
	// none when nothing is wrong with it.
	UDP *RuleUDP `json:"udp,omitempty"`
}

// What becomes of the UDP of a rule whose TCP goes through a server (RuleUDP.Code).
const (
	// UDPDirect: it leaves directly, from the address of the router itself, past the proxy.
	UDPDirect = "direct"
	// UDPFallback: it goes through another server, a fallback (Server).
	UDPFallback = "fallback"
	// UDPRefused: nothing takes it; Server is the server chosen by hand, when one is.
	UDPRefused = "refused"
	// UDPLost: its server sends it through another one that carries only TCP (Lost).
	UDPLost = "lost"
	// UDPFailed: its server (Server) did not pass the test of its UDP, or does not answer at all.
	UDPFailed = "failed"
)

// Why the servers of the rule do not carry its UDP (RuleUDP.Cause).
const (
	// UDPCauseTCPOnly: none of them carries UDP.
	UDPCauseTCPOnly = "tcp_only"
	// UDPCauseAnsweringTCPOnly: those that carry UDP do not answer; those that answer do not.
	UDPCauseAnsweringTCPOnly = "answering_tcp_only"
	// UDPCauseFailed: UDP does not get through those that carry it.
	UDPCauseFailed = "failed"
)

// RuleUDP is where the UDP of a rule goes, as the engine chose it, when its TCP goes elsewhere.
type RuleUDP struct {
	Code string `json:"code"`
	// Warning tells what a user has to know of: UDP that leaves past the proxy, or is lost. That it
	// goes through another proxy or is refused is a note.
	Warning bool `json:"warning"`
	// Cause is why the servers of the rule do not carry it, for UDPDirect, UDPFallback and UDPRefused
	// without a server chosen by hand.
	Cause  string `json:"cause,omitempty"`
	Server string `json:"server,omitempty"`
	// Lost is a server whose UDP cannot get to it, and the one it goes through that carries only
	// TCP: with UDPLost, and with UDPCauseFailed when that is the reason.
	Lost *UDPLoss `json:"lost,omitempty"`
	// QUICRefused tells that the settings refuse HTTP/3 already (Disable QUIC): it does not leave
	// this way.
	QUICRefused bool `json:"quic_refused,omitempty"`
}

// UDPLoss is a server that sends its UDP as packets, and the outbound it sends them through.
type UDPLoss struct {
	Server  string `json:"server"`
	Through string `json:"through"`
}

// RuleNow is an outbound a rule goes through.
type RuleNow struct {
	Tag string `json:"tag"`
	// Kind is server, direct or block.
	Kind string `json:"kind"`
	// Tier is 0 for a server of the rule, else the number of the fallback in Fallbacks, from 1.
	Tier int `json:"tier"`
	// Result is what its last check came to, Delay what that measured, in milliseconds, and Age how
	// long ago it was; block is never checked and has none.
	Result string `json:"result,omitempty"`
	Delay  int    `json:"delay,omitempty"`
	Age    *int   `json:"age_s,omitempty"`
	// AtRest: nobody checks it now, in this rule or another.
	AtRest bool `json:"at_rest,omitempty"`
}

// BalanceServer is a server a balance uses and the devices with open connections on it.
type BalanceServer struct {
	Tag     string `json:"tag"`
	Devices int    `json:"devices"`
}

// ServerCount counts servers by the result of their last check: those that answered, those that
// did not, those whose result is old (ResultOld) and those not checked yet. Age is how long ago the
// newest of the results was.
type ServerCount struct {
	All      int  `json:"all"`
	Answer   int  `json:"answer"`
	Silent   int  `json:"silent"`
	Old      int  `json:"old"`
	Untested int  `json:"untested"`
	Age      *int `json:"age_s,omitempty"`
}

// FallbackState is a fallback of a rule: a row of the settings, or all the rows of servers as one
// with a fallback choice other than the order (pool). Direct and block have no servers; Result is
// what the last check of direct came to, and Age how long ago it was.
type FallbackState struct {
	// Kind is server, servers, pool, direct or block.
	Kind    string       `json:"kind"`
	Servers *ServerCount `json:"servers,omitempty"`
	Result  string       `json:"result,omitempty"`
	Age     *int         `json:"age_s,omitempty"`
}

// RulesBackend is a backend that tells the state of the rules.
type RulesBackend interface {
	Rules(ctx context.Context) RulesState
}

// serveRules answers the state of the rules.
func serveRules(mux *http.ServeMux, backend Backend, answer func(writer http.ResponseWriter, value any)) {
	mux.HandleFunc("GET /rule-states", func(writer http.ResponseWriter, request *http.Request) {
		answer(writer, backend.Rules(request.Context()))
	})
}

// Rules tells the state of the rules; an error when no backend runs.
func (c Client) Rules() (*RulesState, error) {
	state := new(RulesState)
	err := c.call(http.MethodGet, "/rule-states", stateWait, state)
	if err != nil {
		return nil, err
	}
	return state, nil
}

// Rules is Client.Rules.
func (d Direct) Rules() (*RulesState, error) {
	return ask(d, stateWait, func(ctx context.Context) (*RulesState, error) {
		state := d.Backend.Rules(ctx)
		return &state, nil
	})
}
