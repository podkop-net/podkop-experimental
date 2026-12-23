package detect

import (
	"context"
	"encoding/json"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

// The addresses a probe asks for through the server. Plain HTTP on purpose: nothing of the
// limit is spent on a TLS inside, and the raw bytes are the yardstick of the band.
//
// ProbeSecondTarget does not follow the server check URLs of the settings, as the delay tests
// do: it has to be plain HTTP (above), to answer 204, the one answer that clears the server
// (Stages.secondAddress), and to be of another company than ProbeTarget (Cloudflare). The check
// URLs are HTTPS, and three of the five defaults answer 200 with a body. The probe goes through
// the server, so a provider that blocks www.gstatic.com does not reach it; an exit of the server
// that blocks Google makes the verdict inconclusive, not a block.
const (
	ProbeTarget       = "http://speed.cloudflare.com/__down?bytes=64000"
	ProbeSecondTarget = "http://www.gstatic.com/generate_204"
)

// Budget is how long the probe of one server may take at most. The steps below add up to less on
// every path; it bounds a step that does not keep to its time.
const Budget = 90 * time.Second

const (
	tcpTimeout    = 5 * time.Second
	singleTimeout = 12 * time.Second
	burstTimeout  = 15 * time.Second
	burstSize     = 8
	// pooled connections are asked one after another, each through outbounds of its own
	pooledRequests = 3
	// how many other servers a server is asked through at most
	relayCandidates = 2
	// how many are asked at once whether anything gets out (othersCarry): no more than the probe opens
	// at once anyway
	othersAsked = burstSize
)

// uplinkAddresses are asked to tell a router without internet from a server without an answer.
var uplinkAddresses = []string{"1.1.1.1:443", "8.8.8.8:443"}

// ProbeRequest is one request of a probe through a throw-away copy of a server's outbound, its
// uTLS fallback off and no record of it kept: what it sends is what is asked for.
type ProbeRequest struct {
	// Fingerprint replaces the one of the server, when it has uTLS.
	Fingerprint string
	// Detour is the outbound the copy dials through.
	Detour string
	// FinalMask is the finalmask (JSON) the copy dials with in place of the server's own; none: the
	// server's own.
	FinalMask string
	// URL is what is asked for; none: only the dial, which is the handshake for most protocols.
	URL string
}

// Prober is what a probe needs of the engine, kept apart so that the daemon and a stand run the
// same runner. A method keeps to the context it is given.
type Prober interface {
	// TCP connects to the server through the dialer of its outbound, and tells what it met.
	TCP(ctx context.Context, server Server) ErrorClass
	// Fetch makes one request through a throw-away copy of the server's outbound.
	Fetch(ctx context.Context, server Server, request ProbeRequest) Attempt
	// Control makes one request through the outbound of the tag as it runs.
	Control(ctx context.Context, tag string, url string) Attempt
	// Reachable connects to an address past every proxy, as direct connections of the router go.
	Reachable(ctx context.Context, address string) bool
}

// RunOptions are what a probe knows of the configuration.
type RunOptions struct {
	// Hello is which hello the connections of podkop to the server send (HelloOf).
	Hello Hello
	// Relays are the servers to ask through, the first ones first (RelayCandidates).
	Relays []Server
	// Others are the servers asked whether anything gets out when the addresses of the uplink check
	// do not answer, the first ones first (OtherServers).
	Others []Server
	// CutMask is the finalmask of the treatment hello_cut: a hello drop of a server it acts on
	// (Server.HelloCut) is asked once more with it. None: not asked.
	CutMask string
}

// Run probes a server and names its block. It sends real connections, a burst among them, which
// may freeze the server for a while: it runs on demand only.
func Run(ctx context.Context, prober Prober, server Server, options RunOptions) Verdict {
	policy := DefaultPolicy
	stages := &Stages{Kind: server.Kind, Hello: options.Hello, Reality: server.Reality, LazyDial: server.LazyDial, UpgradeInDial: server.UpgradeInDial,
		Framed: server.Framed, DownloadLeg: server.DownloadLeg, CutApplies: server.HelloCut && options.CutMask != "", CutOn: hasMask(server, options.CutMask)}
	if server.Fingerprint != "" {
		stages.Fingerprint = ProbeFingerprint(server.Fingerprint)
		stages.Alternate = AlternateFingerprint(stages.Fingerprint)
		stages.StandIn = stages.Fingerprint != server.Fingerprint
	}
	for {
		stages.CutRoom = roomFor(ctx, singleTimeout)
		verdict, step := ClassifyStages(stages, policy)
		if step == StepDone {
			verdict.Burst = stages.burstSent()
			if stages.Others != nil && *stages.Others {
				verdict.Why += "; the addresses of the uplink check do not answer, another server carries a request"
			}
			return verdict
		}
		runStep(ctx, prober, server, &options, stages, step)
		if ctx.Err() != nil && step == StepHelloCutAgain {
			// the second request with the cut comes only in the time left (CutRoom), and a
			// request that gets no answer takes all of it: one the budget cut short is left out,
			// and the verdict is that of the steps before it (the loop asks no step after the
			// budget, CutRoom is false)
			stages.CutAgain = nil
			continue
		}
		if ctx.Err() != nil {
			// what an attempt cut by the budget met says nothing of the server
			verdict := inconclusive("the probe ran out of time")
			verdict.Burst = stages.burstSent()
			return verdict
		}
	}
}

// hasMask tells that the connections of a server go out with this finalmask already.
func hasMask(server Server, mask string) bool {
	var outbound struct {
		FinalMask json.RawMessage `json:"finalmask"`
	}
	if mask == "" || json.Unmarshal(server.Content, &outbound) != nil {
		return false
	}
	var own, wanted any
	return json.Unmarshal(outbound.FinalMask, &own) == nil && json.Unmarshal([]byte(mask), &wanted) == nil && reflect.DeepEqual(own, wanted)
}

func runStep(ctx context.Context, prober Prober, server Server, options *RunOptions, stages *Stages, step Step) {
	switch step {
	case StepTCP:
		attemptCtx, cancel := context.WithTimeout(ctx, tcpTimeout)
		defer cancel()
		class := prober.TCP(attemptCtx, server)
		stages.TCP = &class
	case StepSingle:
		attempt := fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Fingerprint, URL: ProbeTarget}, singleTimeout)
		stages.Single = &attempt
	case StepSecond:
		attempt := fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Fingerprint, URL: ProbeSecondTarget}, singleTimeout)
		stages.Second = &attempt
	case StepBurst:
		if stages.Kind == KindPooled {
			stages.Burst = make([]Attempt, 0, pooledRequests)
			for range pooledRequests {
				stages.Burst = append(stages.Burst, fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Fingerprint, URL: ProbeTarget}, singleTimeout))
			}
			return
		}
		stages.Burst = burst(ctx, prober, server, stages.Fingerprint)
	case StepAlternateBurst:
		stages.AlternateBurst = burst(ctx, prober, server, stages.Alternate)
	case StepAlternateSingle:
		attempt := fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Alternate, URL: ProbeTarget}, singleTimeout)
		stages.AlternateSingle = &attempt
	case StepUplink:
		up := uplinkUp(ctx, prober)
		stages.Uplink = &up
	case StepOthers:
		carrier := othersCarry(ctx, prober, options.Others)
		carried := carrier != nil
		stages.Others = &carried
		if carried && canRelay(server, *carrier) {
			// it answered a moment ago: the first of its rank to ask the server through
			relays := slices.DeleteFunc(slices.Clone(options.Relays), func(known Server) bool { return known.Tag == carrier.Tag })
			options.Relays = sortRelays(server, append([]Server{*carrier}, relays...))
		}
	case StepRelay:
		// without TLS (ServerName is set exactly with it) what goes through a relay is the secret of
		// the server in the clear, in the hands of another operator: the base verdict stands
		result := RelayResult{}
		if server.ServerName != "" {
			result = relay(ctx, prober, server, stages.Fingerprint, options.Relays)
		}
		stages.Relay = &result
	case StepHelloCut:
		attempt := fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Fingerprint, URL: ProbeTarget, FinalMask: options.CutMask}, singleTimeout)
		stages.Cut = &attempt
	case StepHelloCutAgain:
		attempt := fetchWithin(ctx, prober, server, ProbeRequest{Fingerprint: stages.Fingerprint, URL: ProbeTarget, FinalMask: options.CutMask}, singleTimeout)
		stages.CutAgain = &attempt
	case StepControl:
		attemptCtx, cancel := context.WithTimeout(ctx, singleTimeout)
		defer cancel()
		attempt := prober.Control(attemptCtx, server.Tag, ProbeSecondTarget)
		stages.Control = &attempt
	}
}

// burstSent tells that a burst went out (the requests of a pooled server one after another too).
func (s *Stages) burstSent() bool {
	return s.Burst != nil || s.AlternateBurst != nil
}

// roomFor tells that the context leaves at least need before its deadline (none: always); an
// ended context leaves none.
func roomFor(ctx context.Context, need time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	deadline, has := ctx.Deadline()
	return !has || time.Until(deadline) >= need
}

func fetchWithin(ctx context.Context, prober Prober, server Server, request ProbeRequest, timeout time.Duration) Attempt {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return prober.Fetch(ctx, server, request)
}

// burst makes the requests of a burst at once.
func burst(ctx context.Context, prober Prober, server Server, fingerprint string) []Attempt {
	ctx, cancel := context.WithTimeout(ctx, burstTimeout)
	defer cancel()
	attempts := make([]Attempt, burstSize)
	var group sync.WaitGroup
	for index := range attempts {
		group.Add(1)
		go func() {
			defer group.Done()
			// these goroutines are out of reach of the worker's guard: a fault in what a server
			// sent is one attempt that came to nothing, not the end of the backend
			defer func() {
				if recover() != nil {
					attempts[index] = Attempt{Class: ClassOther}
				}
			}()
			attempts[index] = prober.Fetch(ctx, server, ProbeRequest{Fingerprint: fingerprint, URL: ProbeTarget})
		}()
	}
	group.Wait()
	return attempts
}

func uplinkUp(ctx context.Context, prober Prober) bool {
	for _, address := range uplinkAddresses {
		attemptCtx, cancel := context.WithTimeout(ctx, tcpTimeout)
		up := prober.Reachable(attemptCtx, address)
		cancel()
		if up {
			return true
		}
	}
	return false
}

// othersCarry is the first of the other servers of the user a request went through, nil when none
// carried it: the provider may let another address through, or another protocol of the same one. They
// are asked at once: one that answers is enough, and a router without internet waits for one of them,
// not for each.
func othersCarry(ctx context.Context, prober Prober, others []Server) *Server {
	ctx, cancel := context.WithTimeout(ctx, singleTimeout)
	defer cancel()
	candidates := others[:min(len(others), othersAsked)]
	answers := make(chan *Server, len(candidates))
	for index := range candidates {
		go func() {
			var carrier *Server
			// as in burst: a fault here is out of reach of the worker's guard
			defer func() {
				_ = recover()
				answers <- carrier
			}()
			if prober.Control(ctx, candidates[index].Tag, ProbeSecondTarget).Bytes > 0 {
				carrier = &candidates[index]
			}
		}()
	}
	for range candidates {
		if carrier := <-answers; carrier != nil {
			return carrier
		}
	}
	return nil
}

// relay asks the server through other ones. Only an answer of the server proves anything: most
// protocols dial lazily, so a connection through B says nothing of A, and a request of a pooled
// transport is the one thing that goes out. First each candidate carries a request of its own, or
// its silence would say nothing of A.
func relay(ctx context.Context, prober Prober, server Server, fingerprint string, relays []Server) RelayResult {
	var result RelayResult
	for _, candidate := range relays[:min(len(relays), relayCandidates)] {
		controlCtx, cancel := context.WithTimeout(ctx, singleTimeout)
		control := prober.Control(controlCtx, candidate.Tag, ProbeSecondTarget)
		cancel()
		if control.Bytes == 0 {
			continue
		}
		request := ProbeRequest{Fingerprint: fingerprint, Detour: candidate.Tag}
		if server.Kind == KindPooled {
			request.URL = ProbeTarget
		}
		attempt := fetchWithin(ctx, prober, server, request, singleTimeout)
		// a verification that failed is an answer of the server as well
		if attempt.Bytes > 0 || (attempt.Handshake && request.URL == "") || attempt.Class == ClassVerify || attempt.Class == ClassClock {
			result.Proven, result.Via = true, candidate.Tag
			return result
		}
		// only what reached out and got no answer says that A is silent: a copy that could not be
		// built, or a detour it refuses, never asked A
		switch attempt.Class {
		case ClassNoTCP, ClassNoHello, ClassCut:
			result.Tested++
		}
	}
	return result
}

// canRelay tells that a probe of server may ask it through the candidate: one with no detour of its
// own, of another host.
func canRelay(server Server, candidate Server) bool {
	return candidate.Tag != server.Tag && candidate.Kind != KindNone && candidate.Detour == "" && hostOf(candidate.Destination) != hostOf(server.Destination)
}

// RelayCandidates are the servers a probe of server may ask through: those works tells of, with
// no detour of their own, of another host. Servers of the same source go first: the operator of a
// relay sees the address of the server.
func RelayCandidates(server Server, servers []Server, works func(Server) bool) []Server {
	var candidates []Server
	for _, candidate := range servers {
		if canRelay(server, candidate) && works(candidate) {
			candidates = append(candidates, candidate)
		}
	}
	return sortRelays(server, candidates)
}

// sortRelays puts the servers of the source of server first, and leaves their order otherwise.
func sortRelays(server Server, relays []Server) []Server {
	source := sourceOf(server.Tag)
	slices.SortStableFunc(relays, func(left, right Server) int {
		return rank(left.Tag, source) - rank(right.Tag, source)
	})
	return relays
}

// OtherServers are the servers a request may go through to tell that something gets out of the router:
// the relays of server, then the others works tells of (another protocol of the same host, a server
// reached another way), then those no URL test asks (the one server of a rule), of which nothing is
// known: the request is their test. One whose URL test fails is not among them.
func OtherServers(server Server, servers []Server, works func(Server) bool) []Server {
	others := RelayCandidates(server, servers, works)
	relays := others
	var untested []Server
	for _, candidate := range servers {
		switch {
		case candidate.Tag == server.Tag || slices.ContainsFunc(relays, func(relay Server) bool { return relay.Tag == candidate.Tag }):
		case works(candidate):
			others = append(others, candidate)
		case candidate.TestInterval == 0:
			untested = append(untested, candidate)
		}
	}
	return append(others, untested...)
}

func rank(tag string, source string) int {
	if sourceOf(tag) == source {
		return 0
	}
	return 1
}

// sourceOf is the source of a server by its tag, "<source>: <name>" (plan.numberedTags).
func sourceOf(tag string) string {
	source, _, found := strings.Cut(tag, ": ")
	if !found {
		return tag
	}
	return source
}

func hostOf(destination string) string {
	host, _, err := net.SplitHostPort(destination)
	if err != nil {
		return destination
	}
	return host
}

// ProbeFingerprint is the fingerprint a probe sends for the one configured: as it is, or chrome
// for one a freeze says nothing of. A classic one has no key share to freeze, and random is a
// choice of the process the probe cannot name. The connections of safari begin with its hello
// without the key share (podkop-engine r35); a copy with the fallback off sends the whole one, and
// a burst of those froze servers that worked for 62 to 350 s (the owner's line, 2026-12-23).
func ProbeFingerprint(configured string) string {
	switch configured {
	case "", "edge", "ios", "qq", "360", "android", "random", "randomized", "safari":
		return "chrome"
	}
	return configured
}

// AlternateFingerprint is the one compared with the fingerprint probed.
func AlternateFingerprint(fingerprint string) string {
	if fingerprint == "firefox" {
		return "chrome"
	}
	return "firefox"
}

// Report is the answer of the method detect of the backend: the verdicts by tag, passive ones with
// active ones over them while those hold; a server with nothing to say has no entry.
type Report struct {
	Verdicts map[string]Verdict `json:"verdicts"`
	// Servers is the stable id, the way (via) and the applied cure of every live server, by tag
	// and parallel to Verdicts: a server with a stored cure has an entry even with no verdict, so
	// the dashboard shows its treatment badge, and the page joins a tag to its stable id here.
	Servers map[string]Identity `json:"servers,omitempty"`
	// StaleCures counts the stored treatments that name no live server, and the rows this build
	// cannot read; the dashboard offers to remove them (drop_stale_cures)
	StaleCures int `json:"stale_cures,omitempty"`
	// Probing is the server a probe runs on now, Queued those waiting.
	Probing string   `json:"probing"`
	Queued  []string `json:"queued"`
	// NoProbe are the servers a probe does not apply to.
	NoProbe []string `json:"noprobe"`
}

// The states of an answer of the method force_detect.
const (
	ForceStarted    = "started"
	ForceQueued     = "queued"
	ForceRunning    = "running"
	ForceThrottled  = "throttled"
	ForceUnknown    = "unknown"
	ForceNotRunning = "not_running"
	ForceCanceled   = "canceled"
)

// ForceAnswer is the answer of the method force_detect.
type ForceAnswer struct {
	State string `json:"state"`
	// RetryAfter is how many seconds a server throttled has to wait.
	RetryAfter int `json:"retry_after,omitempty"`
}
