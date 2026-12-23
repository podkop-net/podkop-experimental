package detect

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeProber answers a probe from functions of the test and remembers what was asked.
type fakeProber struct {
	access    sync.Mutex
	tcp       ErrorClass
	fetch     func(server Server, request ProbeRequest) Attempt
	control   map[string]Attempt
	reachable bool
	requests  []ProbeRequest
	controls  []string
	uplinks   int
}

func (p *fakeProber) TCP(ctx context.Context, server Server) ErrorClass { return p.tcp }

func (p *fakeProber) Fetch(ctx context.Context, server Server, request ProbeRequest) Attempt {
	p.access.Lock()
	p.requests = append(p.requests, request)
	p.access.Unlock()
	return p.fetch(server, request)
}

func (p *fakeProber) Control(ctx context.Context, tag string, url string) Attempt {
	p.access.Lock()
	defer p.access.Unlock()
	p.controls = append(p.controls, tag)
	return p.control[tag]
}

func (p *fakeProber) Reachable(ctx context.Context, address string) bool {
	p.access.Lock()
	defer p.access.Unlock()
	p.uplinks++
	return p.reachable
}

// count is how many requests were made with a fingerprint, through a detour, of an address.
func (p *fakeProber) count(fingerprint string, detour string, url string) int {
	total := 0
	for _, request := range p.requests {
		if request.Fingerprint == fingerprint && request.Detour == detour && request.URL == url {
			total++
		}
	}
	return total
}

var (
	probeFull  = Attempt{Handshake: true, Bytes: 64400, Status: 200}
	probeCut   = Attempt{Handshake: true, Bytes: 18 << 10, Status: 200, Class: ClassNoHello}
	probeZero  = Attempt{Class: ClassNoHello}
	probeClose = Attempt{Handshake: true, Class: ClassCut}
	testA      = Server{Tag: "sub: a", Kind: KindFingerprint, Fingerprint: "chrome", ServerName: "a.example", Destination: "192.0.2.1:443"}
	relayOne   = Server{Tag: "sub: b", Kind: KindFingerprint, Fingerprint: "chrome", Destination: "192.0.2.2:443"}
	relayTwo   = Server{Tag: "sub: c", Kind: KindPlain, Destination: "192.0.2.3:443"}
	relayThree = Server{Tag: "sub: d", Kind: KindPlain, Destination: "192.0.2.4:443"}
)

func runAll(prober *fakeProber, server Server, relays ...Server) Verdict {
	return runHello(prober, server, HelloUnknown, relays...)
}

func runHello(prober *fakeProber, server Server, hello Hello, relays ...Server) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), Budget)
	defer cancel()
	return Run(ctx, prober, server, RunOptions{Hello: hello, Relays: relays, Others: relays})
}

func always(attempt Attempt) func(Server, ProbeRequest) Attempt {
	return func(Server, ProbeRequest) Attempt { return attempt }
}

func TestRunHealthy(t *testing.T) {
	prober := &fakeProber{fetch: always(probeFull)}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockNone, verdict.Block)
	require.Empty(t, verdict.Notes)
	require.Equal(t, 1+burstSize, prober.count("chrome", "", ProbeTarget))
	require.Len(t, prober.requests, 1+burstSize, "no firefox when the burst is full")
}

func TestRunStopsOnVerification(t *testing.T) {
	reality := testA
	reality.Reality = true
	for _, class := range []ErrorClass{ClassVerify, ClassClock} {
		prober := &fakeProber{fetch: always(Attempt{Class: class})}
		verdict := runAll(prober, reality, relayOne)
		require.Equal(t, BlockWrongParams, verdict.Block)
		require.NotContains(t, verdict.Notes, NoteTLSCert)
		require.Len(t, prober.requests, 1, "no burst after a verification that failed")
		require.Equal(t, []string{reality.Tag}, prober.controls, "one request through the running outbound, no relay")

		prober = &fakeProber{fetch: always(Attempt{Class: class})}
		require.Contains(t, runAll(prober, testA, relayOne).Notes, NoteTLSCert, "without REALITY it is a certificate")
	}
}

// A hello of the probe an old server refuses, while the running outbound passes: nothing is wrong
// with the settings. No burst here either.
func TestRunProbeHelloRefused(t *testing.T) {
	for _, class := range []ErrorClass{ClassVerify, ClassClock} {
		prober := &fakeProber{fetch: always(Attempt{Class: class}), control: map[string]Attempt{testA.Tag: {Handshake: true, Bytes: 200, Status: 204}}}
		verdict := runAll(prober, testA, relayOne)
		require.Equal(t, BlockUnknown, verdict.Block)
		require.Equal(t, []string{NoteProbeHelloRefused}, verdict.Notes)
		require.Len(t, prober.requests, 1)
		require.Equal(t, []string{testA.Tag}, prober.controls)
	}
	// the same after the alternate got as far
	prober := &fakeProber{control: map[string]Attempt{testA.Tag: {Handshake: true, Bytes: 200, Status: 204}}, fetch: func(server Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "firefox" {
			return Attempt{Class: ClassVerify}
		}
		return probeZero
	}}
	verdict := runAll(prober, testA)
	require.Equal(t, []string{NoteProbeHelloRefused}, verdict.Notes)
	require.Len(t, prober.requests, 2)
}

// A pooled control may go over a live connection, which sends no hello: a certificate that changed
// under a warm pool is not "nothing needs changing".
func TestRunPooledControlProvesNothing(t *testing.T) {
	pooled := Server{Tag: "p", Kind: KindPooled, Fingerprint: "chrome", ServerName: "p.example", Destination: "192.0.2.5:443"}
	for _, class := range []ErrorClass{ClassVerify, ClassClock} {
		prober := &fakeProber{fetch: always(Attempt{Class: class}), control: map[string]Attempt{pooled.Tag: {Handshake: true, Bytes: 46, Status: 204}}}
		verdict := runAll(prober, pooled, relayOne)
		require.Equal(t, BlockUnknown, verdict.Block)
		require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
		require.Equal(t, []string{pooled.Tag}, prober.controls)

		prober = &fakeProber{fetch: always(Attempt{Class: class})}
		require.Equal(t, BlockWrongParams, runAll(prober, pooled, relayOne).Block)
	}
}

// The running hello verified and the exit gave no answer: an old server with an ML-KEM cover, not a
// wrong key.
func TestRunControlHandshakeWithoutBytes(t *testing.T) {
	reality := testA
	reality.Reality = true
	prober := &fakeProber{fetch: always(Attempt{Class: ClassVerify}), control: map[string]Attempt{reality.Tag: {Handshake: true, Class: ClassCut}}}
	verdict := runAll(prober, reality, relayOne)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
	require.Len(t, prober.requests, 1)
}

func TestRunFreezeUnderBurst(t *testing.T) {
	var access sync.Mutex
	chromes := 0
	prober := &fakeProber{fetch: func(server Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "firefox" {
			return probeFull
		}
		access.Lock()
		defer access.Unlock()
		chromes++
		if chromes > 3 {
			return probeZero
		}
		return probeFull
	}}
	verdict := runHello(prober, testA, HelloConfigured)
	require.Equal(t, BlockFreeze, verdict.Block)
	require.Equal(t, []string{NoteHelloInUse}, verdict.Notes, "a single connection passes, so the engine stays with this hello: nothing gets around the freeze")
	require.Equal(t, "chrome", verdict.Fingerprint)
	require.Equal(t, burstSize, prober.count("firefox", "", ProbeTarget))
}

func TestRunFreezeAtOnce(t *testing.T) {
	prober := &fakeProber{fetch: func(server Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "firefox" {
			return probeFull
		}
		return probeZero
	}}
	verdict := runHello(prober, testA, HelloOther, relayOne)
	require.Equal(t, BlockFreeze, verdict.Block)
	require.Equal(t, []string{NoteCured}, verdict.Notes, "the engine went on to another hello")
	require.Len(t, prober.requests, 2, "a lone request each, no burst at a frozen server")
	require.Empty(t, prober.controls)
}

func TestRunLimit(t *testing.T) {
	prober := &fakeProber{fetch: always(probeCut)}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockLimit, verdict.Block)
	require.Equal(t, int64(18), verdict.KB)
	require.Zero(t, prober.count("firefox", "", ProbeTarget))
}

func TestRunRejected(t *testing.T) {
	prober := &fakeProber{fetch: always(probeClose)}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockRejected, verdict.Block)
	require.Equal(t, 1, prober.count("chrome", "", ProbeTarget))
	require.Equal(t, 1, prober.count("chrome", "", ProbeSecondTarget))
	require.Len(t, prober.requests, 2)
}

func TestRunTargetFailed(t *testing.T) {
	prober := &fakeProber{fetch: func(server Server, request ProbeRequest) Attempt {
		if request.URL == ProbeSecondTarget {
			return Attempt{Handshake: true, Bytes: 200, Status: 204}
		}
		return probeClose
	}}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteTargetFailed}, verdict.Notes)
}

// An address of the check that refuses is asked about through the other one first.
func TestRunTargetStatus(t *testing.T) {
	answers := func(second Attempt) func(Server, ProbeRequest) Attempt {
		return func(server Server, request ProbeRequest) Attempt {
			if request.URL == ProbeSecondTarget {
				return second
			}
			return Attempt{Handshake: true, Bytes: 66, Status: 400}
		}
	}
	prober := &fakeProber{fetch: answers(Attempt{Handshake: true, Bytes: 200, Status: 204})}
	require.Equal(t, []string{NoteTargetFailed}, runAll(prober, testA).Notes)
	require.Len(t, prober.requests, 2)
	prober = &fakeProber{fetch: answers(Attempt{Handshake: true, Bytes: 66, Status: 400})}
	require.Equal(t, []string{NoteInconclusive}, runAll(prober, testA).Notes)
	require.Len(t, prober.requests, 2)
}

// A single in full and a burst in the band: a limit cuts every flow, so it is no limit.
func TestRunFullSingleIsNoLimit(t *testing.T) {
	var access sync.Mutex
	first := true
	prober := &fakeProber{fetch: func(Server, ProbeRequest) Attempt {
		access.Lock()
		defer access.Unlock()
		if first {
			first = false
			return probeFull
		}
		return probeCut
	}}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
}

// A dial that sends nothing: a request closed may be a hello closed, and nothing more is asked.
func TestRunLazyDial(t *testing.T) {
	lazy := Server{Tag: "g", Kind: KindPooled, Fingerprint: "chrome", ServerName: "g.example", Destination: "192.0.2.5:443", LazyDial: true}
	prober := &fakeProber{fetch: always(probeClose)}
	verdict := runAll(prober, lazy, relayOne)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
	require.Len(t, prober.requests, 1)
}

// A freeze of chrome that stands in for a fingerprint of the link: what the connections send is not
// what froze, and the note tells so.
func TestRunStandIn(t *testing.T) {
	server := testA
	server.Fingerprint = "edge"
	frozen := func(server Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "firefox" {
			return probeFull
		}
		return probeZero
	}
	for _, hello := range []Hello{HelloUnknown, HelloConfigured, HelloOther} {
		verdict := runHello(&fakeProber{fetch: frozen}, server, hello)
		require.Equal(t, BlockFreeze, verdict.Block)
		require.Equal(t, "chrome", verdict.Fingerprint)
		require.Equal(t, []string{NoteStandIn}, verdict.Notes)
	}
	server.Fingerprint = "chrome"
	require.Empty(t, runAll(&fakeProber{fetch: frozen}, server).Notes)
}

// A check sends no hello of safari: a burst of whole ones froze servers that worked.
func TestRunSendsNoHelloOfSafari(t *testing.T) {
	server := testA
	server.Fingerprint = "safari"
	for _, answer := range []Attempt{probeFull, probeCut, probeZero, probeClose, {Class: ClassVerify}} {
		prober := &fakeProber{fetch: always(answer), control: map[string]Attempt{relayOne.Tag: probeFull}}
		runAll(prober, server, relayOne)
		require.NotEmpty(t, prober.requests)
		for _, request := range prober.requests {
			require.Contains(t, []string{"chrome", "firefox"}, request.Fingerprint)
		}
	}
}

// A server, or a line, that lets only safari through: chrome stands in for it and gets no answer. The
// running outbound, which sends that of the link, tells that the server works; without it the verdict
// is that of a hello drop, as before.
func TestRunServerThatTakesOnlySafari(t *testing.T) {
	server := testA
	server.Fingerprint = "safari"
	works := Attempt{Handshake: true, Bytes: 200, Status: 204}
	prober := &fakeProber{fetch: always(probeZero), control: map[string]Attempt{server.Tag: works, relayOne.Tag: works}}
	verdict := runAll(prober, server, relayOne)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteProbeHelloRefused}, verdict.Notes, verdict.Why)
	require.False(t, verdict.Burst)
	require.Equal(t, []string{relayOne.Tag, server.Tag}, prober.controls, "after the relays, once")

	// through another server it answers the probe: that is no block of the path while it works
	throughRelay := func(_ Server, request ProbeRequest) Attempt {
		if request.Detour != "" {
			return Attempt{Handshake: true}
		}
		return probeZero
	}
	prober = &fakeProber{fetch: throughRelay, control: prober.control}
	require.Equal(t, []string{NoteProbeHelloRefused}, runAll(prober, server, relayOne).Notes)

	// a line that drops the hello of chrome and lets that of firefox through: no freeze is said of a
	// server that works
	noChrome := func(_ Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "firefox" {
			return probeFull
		}
		return probeZero
	}
	prober = &fakeProber{fetch: noChrome, control: prober.control}
	require.Equal(t, []string{NoteProbeHelloRefused}, runAll(prober, server, relayOne).Notes)
	require.Equal(t, BlockFreeze, runAll(&fakeProber{fetch: noChrome}, server, relayOne).Block)

	silent := map[string]Attempt{relayOne.Tag: works}
	require.Equal(t, BlockHelloDrop, runAll(&fakeProber{fetch: always(probeZero), control: silent}, server, relayOne).Block)
	require.Equal(t, BlockPathBlock, runAll(&fakeProber{fetch: throughRelay, control: silent}, server, relayOne).Block)

	// the pool of a pooled one may have a connection from before: that says nothing of a hello
	pooled := server
	pooled.Kind = KindPooled
	verdict = runAll(&fakeProber{fetch: always(probeZero), control: map[string]Attempt{server.Tag: works}}, pooled)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes, verdict.Why)

	// the fingerprint of the link itself was asked: nothing more is
	prober = &fakeProber{fetch: always(probeZero), control: map[string]Attempt{testA.Tag: works}}
	require.Equal(t, BlockHelloDrop, runAll(prober, testA).Block)
	require.Empty(t, prober.controls)
}

// ws or httpupgrade over TLS: the silence may be of the upgrade.
func TestRunUpgradeInDial(t *testing.T) {
	server := Server{Tag: "w", Kind: KindTLS, ServerName: "w.example", Destination: "192.0.2.5:443", UpgradeInDial: true}
	verdict := runAll(&fakeProber{fetch: always(probeZero)}, server)
	require.Equal(t, BlockHelloDrop, verdict.Block)
	require.Equal(t, []string{NoteUpgradeInDial}, verdict.Notes)
}

// A fingerprint configured that a freeze says nothing of: chrome goes out in its place, and
// firefox is what it is compared with; a configured firefox is compared with chrome.
func TestRunFingerprints(t *testing.T) {
	server := testA
	server.Fingerprint = "edge"
	prober := &fakeProber{fetch: always(probeFull)}
	runAll(prober, server)
	require.Equal(t, 1+burstSize, prober.count("chrome", "", ProbeTarget))

	server.Fingerprint = "firefox"
	prober = &fakeProber{fetch: func(server Server, request ProbeRequest) Attempt {
		if request.Fingerprint == "chrome" {
			return probeFull
		}
		return probeZero
	}}
	verdict := runAll(prober, server)
	require.Equal(t, BlockFreeze, verdict.Block)
	require.Equal(t, "firefox", verdict.Fingerprint)
}

// What a server without a burst of ClientHellos, or without any, gets.
func TestRunKinds(t *testing.T) {
	pooled := Server{Tag: "p", Kind: KindPooled, Fingerprint: "chrome", Destination: "192.0.2.5:443"}
	prober := &fakeProber{fetch: always(probeFull)}
	require.Equal(t, BlockNone, runAll(prober, pooled).Block)
	require.Len(t, prober.requests, 1+pooledRequests)

	// a limit near the end of the band: what comes through after TLS and the frames of the transport
	framed := pooled
	framed.Framed = true
	prober = &fakeProber{fetch: always(Attempt{Handshake: true, Bytes: 6 << 10, Status: 200, Class: ClassNoHello})}
	verdict := runAll(prober, framed)
	require.Equal(t, BlockLimit, verdict.Block, verdict.Why)
	require.EqualValues(t, 6, verdict.KB)
	require.Len(t, prober.requests, 1+pooledRequests, "one after another, no other fingerprint")
	require.Zero(t, prober.count("firefox", "", ProbeTarget))

	// multiplex is pooled, but a probe goes without it: nothing to widen the band for
	prober = &fakeProber{fetch: always(Attempt{Handshake: true, Bytes: 6 << 10, Status: 200, Class: ClassNoHello})}
	verdict = runAll(prober, pooled)
	require.Equal(t, BlockUnknown, verdict.Block, verdict.Why)
	require.Contains(t, verdict.Notes, NoteInconclusive)

	// no answer on a transport whose download has a leg of its own: no relay is asked
	split := pooled
	split.Fingerprint, split.DownloadLeg = "", true
	prober = &fakeProber{reachable: true, fetch: always(Attempt{Class: ClassNoHello}), control: map[string]Attempt{relayOne.Tag: probeFull}}
	verdict = runAll(prober, split, relayOne)
	require.Equal(t, BlockUnknown, verdict.Block, verdict.Why)
	require.Contains(t, verdict.Notes, NoteInconclusive)
	require.Len(t, prober.requests, 1)

	udp := Server{Tag: "u", Kind: KindUDP, Destination: "192.0.2.6:443"}
	prober = &fakeProber{tcp: ClassNoTCP, fetch: always(probeFull)}
	require.Equal(t, BlockNone, runAll(prober, udp).Block, "UDP asks nothing of TCP")
	require.Len(t, prober.requests, 1)

	via := Server{Tag: "v", Kind: KindNone, Destination: "192.0.2.7:443"}
	prober = &fakeProber{fetch: always(probeFull)}
	verdict = runAll(prober, via)
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteNotApplicable}, verdict.Notes)
	require.Empty(t, prober.requests)

	plain := Server{Tag: "s", Kind: KindPlain, Destination: "192.0.2.8:443"}
	prober = &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}}
	require.Equal(t, BlockUnreachable, runAll(prober, plain, relayOne).Block)
	require.Empty(t, prober.controls, "nothing through a relay can prove a server without TLS")
}

func TestRunRelay(t *testing.T) {
	proof := func(detourAnswers Attempt) func(Server, ProbeRequest) Attempt {
		return func(server Server, request ProbeRequest) Attempt {
			if request.Detour != "" {
				return detourAnswers
			}
			return probeZero
		}
	}
	t.Run("no uplink and no other server that carries a request end it", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: false}
		verdict := runAll(prober, testA, relayOne, relayTwo, relayThree)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Equal(t, []string{NoteUplinkDown}, verdict.Notes)
		require.Equal(t, len(uplinkAddresses), prober.uplinks)
		require.ElementsMatch(t, []string{relayOne.Tag, relayTwo.Tag, relayThree.Tag}, prober.controls, "each once")
		require.Empty(t, prober.requests, "nothing goes through a server that carries nothing")
	})
	// a whitelist: 1.1.1.1 and 8.8.8.8 do not answer, a server at an address it allows does
	t.Run("an address of the uplink check does not answer, another server does", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{relayTwo.Tag: probeFull}, fetch: proof(Attempt{Handshake: true})}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockPathBlock, verdict.Block)
		require.Equal(t, relayTwo.Tag, verdict.Via)
		require.Empty(t, verdict.Notes)
		require.Contains(t, verdict.Why, "the addresses of the uplink check do not answer, another server carries a request")

		prober = &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull}, fetch: proof(Attempt{Class: ClassNoHello})}
		require.Equal(t, BlockDead, runAll(prober, testA, relayOne, relayTwo).Block)

		plain := Server{Tag: "s", Kind: KindPlain, Destination: "192.0.2.8:8388"}
		prober = &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{relayOne.Tag: probeFull}}
		verdict = runAll(prober, plain, relayOne)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes, "the router has internet")
		require.Empty(t, prober.requests, "a server without TLS is not asked for through another one")

		udp := Server{Tag: "u", Kind: KindUDP, Destination: "192.0.2.9:443"}
		prober = &fakeProber{reachable: false, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: always(probeZero)}
		verdict = runAll(prober, udp, relayOne)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes)

		prober = &fakeProber{tcp: ClassDNS, reachable: false, control: map[string]Attempt{relayOne.Tag: probeFull}}
		require.Equal(t, []string{NoteDNSFailed}, runAll(prober, testA, relayOne).Notes)
	})
	// no relay is known: the other server is the one server of its rule, which no URL test asks, or of
	// the same host as the one probed (REALITY and Hysteria2 of one VPS)
	t.Run("the other server is no relay", func(t *testing.T) {
		others := func(prober *fakeProber, server Server, others ...Server) Verdict {
			ctx, cancel := context.WithTimeout(context.Background(), Budget)
			defer cancel()
			return Run(ctx, prober, server, RunOptions{Others: others})
		}
		prober := &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{relayTwo.Tag: probeFull}, fetch: proof(Attempt{Handshake: true})}
		verdict := others(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockPathBlock, verdict.Block, "it answered: the server is asked through it")
		require.Equal(t, relayTwo.Tag, verdict.Via)

		// two relays that answered before and do not now: the one that did is asked through first
		prober = &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{relayThree.Tag: probeFull}, fetch: proof(Attempt{Handshake: true})}
		ctx, cancel := context.WithTimeout(context.Background(), Budget)
		defer cancel()
		verdict = Run(ctx, prober, testA, RunOptions{Relays: []Server{relayOne, relayTwo}, Others: []Server{relayOne, relayTwo, relayThree}})
		require.Equal(t, BlockPathBlock, verdict.Block)
		require.Equal(t, relayThree.Tag, verdict.Via)
		// but not before a relay of the server's own source
		foreign := Server{Tag: "other: x", Kind: KindPlain, Destination: "192.0.2.30:443"}
		require.Equal(t, []Server{relayTwo, relayOne, foreign}, sortRelays(testA, []Server{foreign, relayTwo, relayOne}))

		sameHost := Server{Tag: "sub: tcp", Kind: KindFingerprint, ServerName: "a.example", Destination: "192.0.2.9:443"}
		udp := Server{Tag: "sub: udp", Kind: KindUDP, ServerName: "a.example", Destination: "192.0.2.9:443"}
		prober = &fakeProber{reachable: false, control: map[string]Attempt{sameHost.Tag: probeFull}, fetch: always(probeZero)}
		verdict = others(prober, udp, sameHost)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes, "the router has internet")

		prober = &fakeProber{tcp: ClassNoTCP, reachable: false, control: map[string]Attempt{sameHost.Tag: probeFull}, fetch: proof(Attempt{Handshake: true})}
		reality := testA
		reality.Destination = "192.0.2.9:8443"
		verdict = others(prober, reality, sameHost)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes)
		require.Empty(t, prober.requests, "a server is not asked through its own host")

		many := make([]Server, 20)
		for index := range many {
			many[index] = Server{Tag: "s" + strconv.Itoa(index), Kind: KindPlain, Destination: "192.0.2.50:443"}
		}
		prober = &fakeProber{tcp: ClassNoTCP, reachable: false}
		require.Equal(t, []string{NoteUplinkDown}, others(prober, testA, many...).Notes)
		require.Len(t, prober.controls, othersAsked)
	})
	t.Run("the name does not resolve", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassDNS, reachable: true}
		verdict := runAll(prober, testA, relayOne)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Equal(t, []string{NoteDNSFailed}, verdict.Notes)
		require.Equal(t, 1, prober.uplinks, "the uplink is asked first")
		require.Empty(t, prober.controls)
	})
	// an outage silences the resolver too: the verdict tells of the router, and is over in minutes
	t.Run("the name does not resolve, the uplink is down", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassDNS, reachable: false}
		verdict := runAll(prober, testA, relayOne)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Equal(t, []string{NoteUplinkDown}, verdict.Notes)
		require.Equal(t, len(uplinkAddresses), prober.uplinks)
		require.Equal(t, []string{relayOne.Tag}, prober.controls)
		require.Empty(t, prober.requests)
	})
	t.Run("the name does not resolve for the dial, the uplink is down", func(t *testing.T) {
		udp := Server{Tag: "u", Kind: KindUDP, Destination: "h.example:443"}
		prober := &fakeProber{reachable: false, fetch: always(Attempt{Class: ClassDNS})}
		require.Equal(t, []string{NoteUplinkDown}, runAll(prober, udp).Notes)
		prober = &fakeProber{reachable: true, fetch: always(Attempt{Class: ClassDNS})}
		require.Equal(t, []string{NoteDNSFailed}, runAll(prober, udp).Notes)
		require.Len(t, prober.requests, 1)
	})
	t.Run("proof: a handshake through the relay", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull},
			fetch: proof(Attempt{Handshake: true})}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockPathBlock, verdict.Block)
		require.Equal(t, []string{relayOne.Tag}, prober.controls, "the first that proves it is enough")
		require.Equal(t, relayOne.Tag, verdict.Via, "the verdict names the server it answered through")
		require.Equal(t, 1, prober.count("chrome", relayOne.Tag, ""))
		require.Equal(t, 1, prober.uplinks)
	})
	t.Run("proof: a server that answers with what does not verify", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull},
			fetch: proof(Attempt{Class: ClassVerify})}
		require.Equal(t, BlockPathBlock, runAll(prober, testA, relayOne).Block)
	})
	t.Run("silent through every working relay", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull, relayThree.Tag: probeFull},
			fetch: proof(Attempt{Class: ClassNoHello})}
		verdict := runAll(prober, testA, relayOne, relayTwo, relayThree)
		require.Equal(t, BlockDead, verdict.Block)
		require.Equal(t, 2, verdict.N)
		require.Equal(t, []string{relayOne.Tag, relayTwo.Tag}, prober.controls, "two at most")
	})
	t.Run("a relay whose control fails counts for nothing", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayTwo.Tag: {Handshake: true, Bytes: 200, Status: 204}},
			fetch: proof(Attempt{Class: ClassNoHello})}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockUnreachable, verdict.Block, "one working relay is too few for dead")
		require.Equal(t, []string{NoteRelaySilent}, verdict.Notes)
		require.Equal(t, 1, verdict.N)
		require.Zero(t, prober.count("chrome", relayOne.Tag, ""), "nothing goes through a relay whose control failed")
	})
	t.Run("all controls fail", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{}, fetch: proof(Attempt{Handshake: true})}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes, "no relay was asked")
		require.Zero(t, verdict.N)
	})
	t.Run("no candidates", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, fetch: proof(Attempt{Handshake: true})}
		verdict := runAll(prober, testA)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Empty(t, verdict.Notes)
		require.Zero(t, verdict.N)
	})
	t.Run("a hello drop goes to the relays without the check of the uplink", func(t *testing.T) {
		prober := &fakeProber{reachable: false, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: proof(Attempt{Handshake: true})}
		require.Equal(t, BlockPathBlock, runAll(prober, testA, relayOne).Block)
		require.Zero(t, prober.uplinks)
	})
	t.Run("a hello drop stays one without relays", func(t *testing.T) {
		prober := &fakeProber{reachable: true, fetch: proof(Attempt{Class: ClassNoHello})}
		require.Equal(t, BlockHelloDrop, runAll(prober, testA).Block)
	})
	t.Run("a pooled server has to answer a request", func(t *testing.T) {
		pooled := Server{Tag: "p", Kind: KindPooled, Fingerprint: "chrome", ServerName: "p.example", Destination: "192.0.2.5:443"}
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull},
			fetch: proof(Attempt{Handshake: true, Class: ClassCut})}
		verdict := runAll(prober, pooled, relayOne)
		require.Equal(t, BlockUnreachable, verdict.Block, "a dial of a pooled transport proves nothing")
		require.Equal(t, []string{NoteRelaySilent}, verdict.Notes)
		require.Equal(t, 1, prober.count("chrome", relayOne.Tag, ProbeTarget))
		prober = &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull},
			fetch: proof(Attempt{Handshake: true, Class: ClassCut})}
		require.Equal(t, BlockDead, runAll(prober, pooled, relayOne, relayTwo).Block)

		prober = &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull},
			fetch: proof(Attempt{Handshake: true, Bytes: 100})}
		require.Equal(t, BlockPathBlock, runAll(prober, pooled, relayOne).Block)
	})
	t.Run("without TLS nothing goes through a relay: it would carry the secret", func(t *testing.T) {
		noTLS := Server{Tag: "p", Kind: KindPooled, Destination: "192.0.2.5:443"}
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: proof(Attempt{Handshake: true, Bytes: 100})}
		require.Equal(t, BlockUnreachable, runAll(prober, noTLS, relayOne).Block)
		require.Empty(t, prober.controls)
		for _, request := range prober.requests {
			require.Empty(t, request.Detour)
		}
	})
	t.Run("a hello drop silent through relays stays one", func(t *testing.T) {
		prober := &fakeProber{reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull}, fetch: proof(Attempt{Class: ClassNoHello})}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteRelaySilent}, verdict.Notes)
		require.Equal(t, 2, verdict.N)
	})
	t.Run("a copy that never asked the server does not count", func(t *testing.T) {
		for _, class := range []ErrorClass{ClassOther, ClassCanceled, ClassDNS} {
			prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: proof(Attempt{Class: class})}
			verdict := runAll(prober, testA, relayOne)
			require.Equal(t, BlockUnreachable, verdict.Block, class)
			require.Empty(t, verdict.Notes, class)
			require.Zero(t, verdict.N, class)
		}
	})
	t.Run("every class of silence counts", func(t *testing.T) {
		for _, class := range []ErrorClass{ClassNoTCP, ClassNoHello, ClassCut} {
			prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: proof(Attempt{Class: class})}
			verdict := runAll(prober, testA, relayOne)
			require.Equal(t, BlockUnreachable, verdict.Block, class)
			require.Equal(t, []string{NoteRelaySilent}, verdict.Notes, class)
			require.Equal(t, 1, verdict.N)

			prober = &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull}, fetch: proof(Attempt{Class: class})}
			verdict = runAll(prober, testA, relayOne, relayTwo)
			require.Equal(t, BlockDead, verdict.Block, class)
			require.Equal(t, 2, verdict.N)
		}
	})
	// an unstable relay: the server is live through nobody but it did not answer through this one
	t.Run("one relay of two that works names nobody dead", func(t *testing.T) {
		prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull, relayTwo.Tag: probeFull},
			fetch: func(server Server, request ProbeRequest) Attempt {
				if request.Detour == relayOne.Tag {
					return Attempt{Class: ClassNoHello}
				}
				return Attempt{Class: ClassOther}
			}}
		verdict := runAll(prober, testA, relayOne, relayTwo)
		require.Equal(t, BlockUnreachable, verdict.Block)
		require.Equal(t, []string{NoteRelaySilent}, verdict.Notes)
		require.Equal(t, 1, verdict.N)
		require.Contains(t, verdict.Why, "1 working server")
	})
}

// A probe that ran out of its budget concludes nothing from attempts the budget cut.
func TestRunBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	prober := &fakeProber{fetch: func(Server, ProbeRequest) Attempt {
		cancel()
		return probeZero
	}}
	verdict := Run(ctx, prober, testA, RunOptions{})
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
	require.Len(t, prober.requests, 1)
}

// The budget ends in the relay step: what it left is no silence of the server, whatever was counted.
func TestRunBudgetInTheRelays(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	prober := &fakeProber{tcp: ClassNoTCP, reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: func(Server, ProbeRequest) Attempt {
		cancel()
		return Attempt{Class: ClassNoHello}
	}}
	verdict := Run(ctx, prober, testA, RunOptions{Relays: []Server{relayOne}})
	require.Equal(t, BlockUnknown, verdict.Block)
	require.Equal(t, []string{NoteInconclusive}, verdict.Notes)
}

// A fault in one attempt of a burst is that attempt.
func TestRunBurstSurvivesAFault(t *testing.T) {
	var access sync.Mutex
	calls := 0
	prober := &fakeProber{fetch: func(Server, ProbeRequest) Attempt {
		access.Lock()
		defer access.Unlock()
		calls++
		if calls == 2 {
			panic("what a server sent")
		}
		return probeFull
	}}
	verdict := runAll(prober, testA)
	require.Equal(t, BlockNone, verdict.Block)
	require.Equal(t, []string{NoteSomeLost}, verdict.Notes)
}

func TestRelayCandidates(t *testing.T) {
	a := Server{Tag: "sub: a", Kind: KindFingerprint, Destination: "192.0.2.1:443"}
	servers := []Server{
		a,
		{Tag: "other: first", Kind: KindFingerprint, Destination: "192.0.2.2:443"},
		{Tag: "sub: same", Kind: KindFingerprint, Destination: "192.0.2.3:443"},
		{Tag: "sub: same host", Kind: KindFingerprint, Destination: "192.0.2.1:8443"},
		{Tag: "sub: idle", Kind: KindFingerprint, Destination: "192.0.2.4:443"},
		{Tag: "sub: via", Kind: KindNone, Destination: "192.0.2.5:443", Detour: "x"},
		{Tag: "sub: second", Kind: KindUDP, Destination: "[2001:db8::1]:443"},
		{Tag: "sub: detour", Kind: KindFingerprint, Destination: "192.0.2.6:443", Detour: "wan2"},
	}
	candidates := RelayCandidates(a, servers, func(server Server) bool { return server.Tag != "sub: idle" })
	tags := make([]string, len(candidates))
	for index, candidate := range candidates {
		tags[index] = candidate.Tag
	}
	require.Equal(t, []string{"sub: same", "sub: second", "other: first"}, tags)
}

// The servers asked whether anything gets out: the relays, the others that work, those nothing is
// known of; not the one probed and not one whose URL test fails.
func TestOtherServers(t *testing.T) {
	a := Server{Tag: "sub: a", Kind: KindUDP, Destination: "192.0.2.1:443", TestInterval: time.Minute}
	servers := []Server{
		{Tag: "one", Kind: KindPlain, Destination: "192.0.2.7:443"},
		{Tag: "sub: fails", Kind: KindFingerprint, Destination: "192.0.2.4:443", TestInterval: time.Minute},
		a,
		{Tag: "sub: same host", Kind: KindFingerprint, Destination: "192.0.2.1:443", TestInterval: time.Minute},
		{Tag: "sub: wan2", Kind: KindFingerprint, Destination: "192.0.2.6:443", Detour: "wan2", TestInterval: time.Minute},
		{Tag: "sub: relay", Kind: KindFingerprint, Destination: "192.0.2.3:443", TestInterval: time.Minute},
	}
	others := OtherServers(a, servers, func(server Server) bool { return server.Tag != "sub: fails" && server.Tag != "one" })
	tags := make([]string, len(others))
	for index, other := range others {
		tags[index] = other.Tag
	}
	require.Equal(t, []string{"sub: relay", "sub: same host", "sub: wan2", "one"}, tags)
	require.Empty(t, OtherServers(a, []Server{a}, func(Server) bool { return true }))
}

func TestProbeTimesFitTheBudget(t *testing.T) {
	require.GreaterOrEqual(t, relayCandidates, deadRelays, "a probe asks enough relays to name a server dead")
	// the longest paths: both bursts; a hello drop and its relays; no TCP, the uplink and the relays
	relays := time.Duration(relayCandidates) * (singleTimeout + singleTimeout)
	require.Less(t, tcpTimeout+singleTimeout+2*burstTimeout, Budget)
	require.Less(t, tcpTimeout+singleTimeout+singleTimeout+relays, Budget)
	// a hello drop: the single, the alternate, the cut, and the relays
	require.Less(t, tcpTimeout+singleTimeout+singleTimeout+singleTimeout+relays, Budget)
	// the second try of the cut and the control of a stand-in come only in the time left (cutAgainDue,
	// controlDue, CutRoom)
	// a single, the alternate, the control of a verification that failed
	require.Less(t, tcpTimeout+singleTimeout+singleTimeout+singleTimeout, Budget)
	// no answer of the uplink check: the other servers, asked at once
	require.Less(t, tcpTimeout+time.Duration(len(uplinkAddresses))*tcpTimeout+singleTimeout+relays, Budget)
	// the same after a server that took the TCP of the first step and not that of the request
	require.Less(t, tcpTimeout+singleTimeout+time.Duration(len(uplinkAddresses))*tcpTimeout+singleTimeout+relays, Budget)
}

// A hello drop is asked once more with the hello cut, the server's own fingerprint, before the
// relays; the verdict tells what the cut came to, and the probe sent no burst.
func TestRunHelloCut(t *testing.T) {
	const mask = `{"tcp": [{"type": "fragment", "packets": "tlshello", "length": "11-24", "delay": "0"}]}`
	cuttable := testA
	cuttable.HelloCut = true
	run := func(prober *fakeProber, server Server, options RunOptions) Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), Budget)
		defer cancel()
		return Run(ctx, prober, server, options)
	}
	cutAnswers := func(cut Attempt, detour Attempt) func(Server, ProbeRequest) Attempt {
		return func(server Server, request ProbeRequest) Attempt {
			switch {
			case request.FinalMask != "":
				return cut
			case request.Detour != "":
				return detour
			}
			return probeZero
		}
	}
	t.Run("the cut passes, no relay", func(t *testing.T) {
		prober := &fakeProber{reachable: true, fetch: cutAnswers(probeFull, probeZero)}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask})
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteCutPasses}, verdict.Notes)
		require.False(t, verdict.Burst)
		var cuts []ProbeRequest
		for _, request := range prober.requests {
			if request.FinalMask != "" {
				cuts = append(cuts, request)
			}
		}
		require.Len(t, cuts, 1, "one request with the cut")
		require.Equal(t, ProbeRequest{Fingerprint: "chrome", URL: ProbeTarget, FinalMask: mask}, cuts[0])
	})
	t.Run("the cut passes and a relay proves the path", func(t *testing.T) {
		prober := &fakeProber{reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: cutAnswers(probeFull, Attempt{Handshake: true})}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
		require.Equal(t, BlockPathBlock, verdict.Block)
		require.Equal(t, []string{NoteHelloDrop, NoteCutPasses}, verdict.Notes)
		require.Equal(t, relayOne.Tag, verdict.Via)
	})
	// the switch of the source or the treatment: the page recommended it once more, to a user who had it on
	t.Run("the hello is cut already", func(t *testing.T) {
		cut := testA
		cut.Content = []byte(`{"type":"vless","tls":{"enabled":true},"finalmask":{"tcp":[{"packets":"tlshello","type":"fragment","length":"11-24","delay":"0"}]}}`)
		prober := &fakeProber{reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: cutAnswers(probeFull, probeZero)}
		verdict := run(prober, cut, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteRelaySilent, NoteCutOn}, verdict.Notes)
		require.Contains(t, verdict.Why, "; its hello is cut already")
		for _, request := range prober.requests {
			require.Empty(t, request.FinalMask)
		}
		prober.fetch = cutAnswers(probeFull, Attempt{Handshake: true})
		verdict = run(prober, cut, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
		require.Equal(t, []string{NoteHelloDrop, NoteCutOn}, verdict.Notes)
		// a finalmask of the provider's is another one, and no mask is none
		for _, content := range []string{`{"finalmask":{"tcp":[{"type":"noise"}]}}`, `{"finalmask":null}`, `{}`, ``} {
			cut.Content = []byte(content)
			verdict = run(prober, cut, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
			require.Equal(t, []string{NoteHelloDrop}, verdict.Notes, content)
		}
	})
	t.Run("the cut fails", func(t *testing.T) {
		prober := &fakeProber{reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: cutAnswers(probeZero, probeZero)}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteRelaySilent, NoteCutFails}, verdict.Notes)
	})
	t.Run("the first cut is lost, the second passes, after the relays", func(t *testing.T) {
		cuts := 0
		prober := &fakeProber{reachable: true, control: map[string]Attempt{relayOne.Tag: probeFull}, fetch: func(server Server, request ProbeRequest) Attempt {
			switch {
			case request.FinalMask != "":
				cuts++
				if cuts == 1 {
					return probeZero
				}
				return probeFull
			case request.Detour != "":
				return Attempt{Handshake: true}
			}
			return probeZero
		}}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask, Relays: []Server{relayOne}})
		require.Equal(t, BlockPathBlock, verdict.Block)
		require.Equal(t, []string{NoteHelloDrop, NoteCutPasses}, verdict.Notes)
		require.Equal(t, 2, cuts)
		require.Contains(t, verdict.Why, "; with the hello cut: TCP, no answer to the hello, then answered")
		// the relay was asked between the two
		var order []string
		for _, request := range prober.requests {
			switch {
			case request.FinalMask != "":
				order = append(order, "cut")
			case request.Detour != "":
				order = append(order, "relay")
			}
		}
		require.Equal(t, []string{"cut", "relay", "cut"}, order)
	})
	t.Run("no TCP for the cut: not tried, told apart", func(t *testing.T) {
		prober := &fakeProber{reachable: true, fetch: cutAnswers(Attempt{Class: ClassNoTCP}, probeZero)}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask})
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteCutUntested}, verdict.Notes)
		require.Contains(t, verdict.Why, "; with the hello cut: no TCP, then no TCP")
	})
	t.Run("no room in the budget: one cut", func(t *testing.T) {
		prober := &fakeProber{reachable: true, fetch: cutAnswers(probeZero, probeZero)}
		ctx, cancel := context.WithTimeout(context.Background(), singleTimeout-time.Second)
		defer cancel()
		verdict := Run(ctx, prober, cuttable, RunOptions{CutMask: mask})
		require.Equal(t, []string{NoteCutFails}, verdict.Notes)
		cuts := 0
		for _, request := range prober.requests {
			if request.FinalMask != "" {
				cuts++
			}
		}
		require.Equal(t, 1, cuts)
	})
	t.Run("the budget ends during the second cut: the verdict of the first stands", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cuts := 0
		prober := &fakeProber{reachable: true, fetch: func(server Server, request ProbeRequest) Attempt {
			if request.FinalMask != "" {
				cuts++
				if cuts == 2 {
					cancel()
					return Attempt{Class: ClassCanceled}
				}
			}
			return probeZero
		}}
		verdict := Run(ctx, prober, cuttable, RunOptions{CutMask: mask})
		require.Equal(t, 2, cuts)
		require.Equal(t, BlockHelloDrop, verdict.Block)
		require.Equal(t, []string{NoteCutFails}, verdict.Notes)
		require.NotContains(t, verdict.Why, "then")
	})
	t.Run("not asked of a server it does not act on, nor without a mask", func(t *testing.T) {
		for _, options := range []struct {
			server Server
			mask   string
		}{{testA, mask}, {cuttable, ""}} {
			prober := &fakeProber{reachable: true, fetch: cutAnswers(probeFull, probeZero)}
			verdict := run(prober, options.server, RunOptions{CutMask: options.mask})
			require.Equal(t, BlockHelloDrop, verdict.Block)
			require.Empty(t, verdict.Notes)
			for _, request := range prober.requests {
				require.Empty(t, request.FinalMask)
			}
		}
	})
	t.Run("a burst is told", func(t *testing.T) {
		prober := &fakeProber{fetch: always(probeCut)}
		verdict := run(prober, cuttable, RunOptions{CutMask: mask})
		require.True(t, verdict.Burst)
	})
}
