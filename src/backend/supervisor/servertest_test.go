package supervisor

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"

	"github.com/stretchr/testify/require"
)

// What a test of a server came to, in the codes of the page, with the check URLs of the settings for a
// server no URL test asks with its own.
func TestTestServer(t *testing.T) {
	const n1 = "own: n1"
	s, fake := testedRule(t, "own: n2", "")
	for name, test := range map[string]struct {
		found engine.ServerTest
		want  api.ServerTest
	}{
		"passed":       {engine.ServerTest{Tag: n1, End: engine.TestPassed, Delay: 54}, api.ServerTest{Result: "passed", Tag: n1, Delay: 54}},
		"failed":       {engine.ServerTest{Tag: n1, End: engine.TestFailed}, api.ServerTest{Result: "failed", Tag: n1}},
		"not finished": {engine.ServerTest{Tag: n1, End: engine.TestUnfinished}, api.ServerTest{Result: "not_finished", Tag: n1}},
		"not tested":   {engine.ServerTest{Tag: n1, End: engine.TestLeft}, api.ServerTest{Result: "not_tested", Tag: n1}},
		"with its URLs": {engine.ServerTest{Tag: n1, End: engine.TestPassed, Delay: 9, Asked: "https://check.example/2", Silent: []string{"https://check.example/1"}},
			api.ServerTest{Result: "passed", Tag: n1, Delay: 9, Asked: "https://check.example/2", Silent: []string{"https://check.example/1"}}},
	} {
		fake.tests = map[string]engine.ServerTest{n1: test.found}
		got, running := s.TestServer(n1, time.Minute)
		require.True(t, running, name)
		require.Equal(t, test.want, got, name)
	}
	require.Equal(t, n1+" https://check.example/1 https://check.example/2", fake.tested[0])
	got, running := s.TestServer("gone", time.Minute)
	require.True(t, running)
	require.Equal(t, api.ServerTest{Result: "unknown"}, got)
	require.Empty(t, fake.rounds, "no rule goes through it")
	s.Stop()
	_, running = s.TestServer(n1, time.Minute)
	require.False(t, running)
	_, running = s.ServerStates()
	require.False(t, running)
}

// Which test asks for a round of the rule: one of the server its connections go to; of a rule that
// chooses by itself unless a server of its own passed it (the engine makes one while none of the servers
// answers), of one on a server chosen by hand after a failure, and never again for it.
func TestTestServerAsksForARound(t *testing.T) {
	const n1, n2, s1, test = "own: n1", "own: n2", "spare: s1", "Video-urltest-out"
	failed, passed := engine.ServerTest{End: engine.TestFailed}, engine.ServerTest{End: engine.TestPassed, Delay: 5}
	for name, c := range map[string]struct {
		goes, chosen, tag string
		found             engine.ServerTest
		want              []string
	}{
		"its server failed":                     {goes: n1, tag: n1, found: failed, want: []string{test + " repeat"}},
		"its server passed":                     {goes: n1, tag: n1, found: passed},
		"by the selector of the rule":           {goes: n1, tag: "Video-out", found: failed, want: []string{test + " repeat"}},
		"by its URL test":                       {goes: n1, tag: test, found: failed, want: []string{test + " repeat"}},
		"a server the rule does not go through": {goes: n1, tag: n2, found: failed},
		"on a fallback":                         {goes: "Video-fallback-1-out", tag: s1, found: passed, want: []string{test + " repeat"}},
		"on Block":                              {goes: "block", tag: "Video-out", found: engine.ServerTest{}, want: []string{test + " repeat"}},
		"chosen by hand, failed":                {goes: n1, chosen: n2, tag: n2, found: failed, want: []string{test}},
		"chosen by hand, passed":                {goes: n1, chosen: n2, tag: n2, found: passed},
		"chosen by hand, another failed":        {goes: n1, chosen: n2, tag: n1, found: failed},
	} {
		t.Run(name, func(t *testing.T) {
			s, fake := testedRule(t, c.goes, c.chosen)
			fake.tests = map[string]engine.ServerTest{c.tag: c.found}
			fake.roundTests = []string{test}
			got, running := s.TestServer(c.tag, time.Minute)
			require.True(t, running)
			require.Equal(t, c.want, fake.rounds)
			require.Equal(t, len(c.want) > 0, got.Round)
		})
	}
}

// uplinkProber is a line that works or not, and counts how often it is looked at.
type uplinkProber struct {
	hungProber
	down  atomic.Bool
	looks atomic.Int64
}

func (p *uplinkProber) Reachable(context.Context, string) bool {
	p.looks.Add(1)
	return !p.down.Load()
}

// bothAsked waits until each of the two addresses was asked: the first that answers ends a look, and the
// other one may be asked, and counted, after it.
func (p *uplinkProber) bothAsked(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return p.looks.Load() == 2 }, 5*time.Second, time.Millisecond)
}

// lineKnown waits until the addresses of the uplink check were asked.
func lineKnown(t *testing.T, s *Supervisor) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.line.access.Lock()
		defer s.line.access.Unlock()
		return !s.line.asking && !s.line.asked.IsZero()
	}, 5*time.Second, time.Millisecond)
}

// lineForgotten makes what is known of the line an hour old.
func lineForgotten(s *Supervisor) {
	s.line.access.Lock()
	defer s.line.access.Unlock()
	s.line.at, s.line.asked = s.line.at.Add(-time.Hour), s.line.asked.Add(-time.Hour)
}

// In an outage of the line the test of a server fails and says nothing of it: no server of a rule at rest is
// tested, and one that was, as the line went in the middle of it, keeps the result it had; no round is made.
// The open page asks for such a test once an interval, and a rule with Block lost every server to the round
// after it: the first connection after the return was refused.
func TestTestServerWithTheLineOut(t *testing.T) {
	const n1, n2, selector, test = "own: n1", "own: n2", "Video-out", "Video-urltest-out"
	failure, pass := map[string]engine.ServerTest{selector: {Tag: n1, End: engine.TestFailed}}, map[string]engine.ServerTest{selector: {Tag: n1, End: engine.TestPassed, Delay: 54}}
	notTested := api.ServerTest{Result: api.TestNotTested, Tag: n1}
	fixture := func(t *testing.T, chosen string, seen bool) (*Supervisor, *fakeEngine, *uplinkProber) {
		s, fake := testedRule(t, n1, chosen)
		prober := new(uplinkProber)
		prober.down.Store(!seen)
		fake.states[n1], fake.states[n2] = passed(2*time.Minute, 54), passed(time.Hour, 80)
		fake.prober = prober
		s.learnLine()
		lineKnown(t, s)
		prober.bothAsked(t)
		require.Equal(t, seen, s.line.seen)
		lineForgotten(s)
		fake.tested, fake.rounds, fake.roundTests = nil, nil, []string{test}
		return s, fake, prober
	}
	for name, chosen := range map[string]string{"by itself": "", "by hand": n1} {
		t.Run(name, func(t *testing.T) {
			s, fake, prober := fixture(t, chosen, true)
			fake.tests = pass
			looked := prober.looks.Load()
			got, running := s.TestServer(selector, time.Minute)
			require.True(t, running)
			require.Equal(t, api.ServerTest{Result: "passed", Tag: n1, Delay: 54}, got)
			_, _ = s.TestServer(selector, time.Minute)
			require.LessOrEqual(t, prober.looks.Load()-looked, int64(2), "a look, and a server that passed, tell of the next seconds too")
			require.Len(t, fake.tested, 2)

			prober.down.Store(true)
			lineForgotten(s)
			fake.tests, fake.tested = failure, nil
			for range 2 {
				got, _ = s.TestServer(selector, time.Minute)
				require.Equal(t, notTested, got)
			}
			require.Empty(t, fake.tested, "a test of it would have the group leave it")
			require.Empty(t, fake.rounds)

			// the line is back, and the server is really dead
			prober.down.Store(false)
			lineForgotten(s)
			got, _ = s.TestServer(selector, time.Minute)
			require.Equal(t, api.ServerTest{Result: "failed", Tag: n1, Round: true}, got)
			require.Len(t, fake.tested, 1)
			require.Empty(t, fake.givenBack)
			require.Len(t, fake.rounds, 1)
		})
	}
	t.Run("the line goes in the middle of the test", func(t *testing.T) {
		s, fake, prober := fixture(t, "", true)
		fake.tests = failure
		fake.hold = func(string) { prober.down.Store(true) }
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, notTested, got)
		require.Equal(t, []string{n1}, fake.givenBack)
		require.Empty(t, fake.rounds)
	})
	t.Run("a server silent already", func(t *testing.T) {
		s, fake, prober := fixture(t, "", true)
		prober.down.Store(true)
		fake.states[n1] = failed(time.Minute)
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, notTested, got)
		require.Empty(t, fake.tested)
		require.Empty(t, fake.rounds)
	})
	t.Run("a server no rule goes through", func(t *testing.T) {
		s, fake, prober := fixture(t, "", true)
		prober.down.Store(true)
		got, _ := s.TestServer(n2, time.Minute)
		require.Equal(t, api.ServerTest{Result: api.TestNotTested, Tag: n2}, got)
		require.Empty(t, fake.tested)
	})
	t.Run("the addresses never answered", func(t *testing.T) {
		s, fake, _ := fixture(t, "", false)
		fake.tests = failure
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, api.ServerTest{Result: "failed", Tag: n1, Round: true}, got)
		require.Empty(t, fake.givenBack)
	})
	t.Run("a rule in use", func(t *testing.T) {
		s, fake, prober := fixture(t, "", true)
		prober.down.Store(true)
		looked := prober.looks.Load()
		fake.states[test], fake.states[n1], fake.tests = renewed(groupOf(n1)), renewed(fake.states[n1]), failure
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, "failed", got.Result)
		require.Empty(t, fake.givenBack)
		require.Equal(t, looked, prober.looks.Load())
	})
}

// A look asks the server that is to be tested first, then those whose last test passed: it takes no more than
// the first ones.
func TestLineServers(t *testing.T) {
	s, fake := testedRule(t, "own: n1", "")
	fake.states["own: n1"], fake.states["spare: s2"], fake.states["one"] = failed(time.Minute), passed(time.Hour, 80), passed(time.Minute, 54)
	var tags []string
	for _, server := range s.lineServers(s.live, "own: n2") {
		tags = append(tags, server.Tag)
	}
	require.Len(t, tags, 5)
	require.Equal(t, "own: n2", tags[0])
	require.ElementsMatch(t, []string{"spare: s2", "one"}, tags[1:3])
}

// The state of the rules tells that the line is out, and has it looked at again, until something gets
// through: the results of a rule nobody uses are from before the outage, and tell nothing of it.
func TestRulesTellThatTheLineIsOut(t *testing.T) {
	const n1, n2, selector = "own: n1", "own: n2", "Video-out"
	s, fake := testedRule(t, n1, "")
	prober := new(uplinkProber)
	fake.states[n1], fake.states[n2], fake.prober = passed(2*time.Minute, 54), passed(time.Hour, 80), prober
	told := func() bool { return s.Rules(t.Context()).LineOut }
	out := func() {
		prober.down.Store(true)
		lineForgotten(s)
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, api.TestNotTested, got.Result)
	}
	s.learnLine()
	lineKnown(t, s)
	prober.bothAsked(t)
	looked := prober.looks.Load()
	require.False(t, told())
	require.Equal(t, looked, prober.looks.Load(), "nothing is asked while the line works")

	out()
	looked = prober.looks.Load()
	require.True(t, told())
	require.Equal(t, looked, prober.looks.Load(), "it was looked at just now")
	s.line.access.Lock()
	s.line.at = s.line.at.Add(-lineMemory)
	s.line.access.Unlock()
	require.True(t, told())
	require.Eventually(t, func() bool { return prober.looks.Load() == looked+2 }, 5*time.Second, time.Millisecond, "the two addresses are asked again")
	lineKnown(t, s)
	require.True(t, told())

	// the line is back: the read after it asks, the next one tells
	prober.down.Store(false)
	s.line.access.Lock()
	s.line.at, s.line.asked = s.line.at.Add(-lineMemory), s.line.asked.Add(-lineMemory)
	s.line.access.Unlock()
	require.True(t, told())
	require.Eventually(t, func() bool { return !told() }, 5*time.Second, time.Millisecond)

	// a server that passed a test tells the same
	out()
	require.True(t, told())
	fake.access.Lock()
	fake.states[n2] = passed(0, 80)
	fake.access.Unlock()
	require.False(t, told())

	// an outage of a page closed long ago is no news
	fake.states[n2] = passed(time.Hour, 80)
	out()
	lineForgotten(s)
	require.False(t, told())
}

// Whether the addresses of the uplink check answer at all is learned without the page, once a server passed
// a test, and where neither does it is asked for ever more seldom.
func TestLearnLine(t *testing.T) {
	const n1 = "own: n1"
	s, fake := testedRule(t, n1, "")
	prober := new(uplinkProber)
	prober.down.Store(true)
	fake.prober = prober
	s.learnLine()
	require.True(t, s.line.unknown())
	require.Zero(t, prober.looks.Load(), "no server passed a test: the line may be out")
	for index, pause := range []time.Duration{checkInterval, 2 * checkInterval, 4 * checkInterval} {
		fake.states[n1] = passed(0, 54)
		s.learnLine()
		require.Eventually(t, func() bool { return prober.looks.Load() == int64(2*index+2) }, 5*time.Second, time.Millisecond)
		lineKnown(t, s)
		require.False(t, s.line.unknown())
		require.Equal(t, pause, s.line.pause)
		s.learnLine()
		s.line.access.Lock()
		s.line.asked = s.line.asked.Add(-pause)
		s.line.access.Unlock()
		require.True(t, s.line.unknown())
		fake.states[n1] = passed(2*pause, 54)
		s.learnLine()
		require.True(t, s.line.unknown(), "no server passed a test since")
	}
	require.EqualValues(t, 6, prober.looks.Load())
	prober.down.Store(false)
	fake.states[n1] = passed(0, 54)
	s.learnLine()
	lineKnown(t, s)
	require.True(t, s.line.seen)
	require.False(t, s.line.unknown())
}

// A rule of one server with check URLs of its own has a URL test and nothing a round of it could find that
// the test of the server did not.
func TestTestServerOfARuleOfOneServer(t *testing.T) {
	s, fake, _, _ := fakeFixture(t)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n"+
		"\toption cache_path '"+t.TempDir()+"/cache.db'\n\toption yacd_secret_key 'k'\n"+
		"\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.1:1#n1'\n"+
		"\nconfig section 'main'\n\toption label 'Video'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n\tlist check_url 'https://site.example/'\n"+
		"\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source 'own'\n"), 0o600))
	require.True(t, s.Boot().OK)
	defer s.Stop()
	names := s.liveRules.tags.Rules["main"]
	require.NotEmpty(t, names.Test)
	server := names.Only
	fake.states = map[string]engine.OutboundState{names.Selector: groupOf(names.Test), names.Test: groupOf(server)}
	fake.tests = map[string]engine.ServerTest{names.Selector: {Tag: server, End: engine.TestFailed}}
	fake.roundTests = []string{names.Test}
	got, running := s.TestServer(names.Selector, time.Minute)
	require.True(t, running)
	require.Equal(t, api.ServerTest{Result: "failed", Tag: server}, got)
	require.Empty(t, fake.rounds)
}

// A server that is silent for longer than the call of the page may take: the answer says so, and the test
// goes on, with the round after it.
func TestTestServerGoesOnAfterItsWait(t *testing.T) {
	const n1 = "own: n1"
	s, fake := testedRule(t, n1, "")
	release := make(chan struct{})
	fake.tests = map[string]engine.ServerTest{"Video-out": {Tag: n1, End: engine.TestFailed}}
	fake.hold = func(string) { <-release }
	start := time.Now()
	got, running := s.TestServer("Video-out", 20*time.Millisecond)
	require.Less(t, time.Since(start), 2*time.Second)
	require.True(t, running)
	require.Equal(t, api.ServerTest{Result: "not_finished", Tag: n1}, got)
	rounds := func() int {
		fake.access.Lock()
		defer fake.access.Unlock()
		return len(fake.rounds)
	}
	require.Zero(t, rounds())
	close(release)
	require.Eventually(t, func() bool { return rounds() == 1 }, 5*time.Second, 5*time.Millisecond)
}

// After a probe the engine tests the server when its delay says something else than the verdict, and
// then only: "Check problem servers" picks servers without a delay, and a test of a silent one takes
// 30 s. No test after a burst, without a way out of the router, nor after a name without a reply.
func TestTestAfterProbe(t *testing.T) {
	a := probed("a", "192.0.2.1:443")
	s, fake, _ := diagnoseFixture(t, a)
	fake.tests = map[string]engine.ServerTest{"a": {Tag: "a", End: engine.TestFailed}}
	limit, none := detect.Verdict{Block: detect.BlockLimit}, detect.Verdict{Block: detect.BlockNone}
	with := func(verdict detect.Verdict, burst bool, notes ...string) detect.Verdict {
		verdict.Burst, verdict.Notes = burst, notes
		return verdict
	}
	for name, test := range map[string]struct {
		delay   uint16
		verdict detect.Verdict
		tests   bool
	}{
		"a delay and a fault":                  {100, limit, true},
		"a delay and a silent server":          {100, with(detect.Verdict{Block: detect.BlockUnknown}, false, detect.NoteServerSilent), true},
		"no delay and it works":                {0, none, true},
		"no delay and it works after a burst":  {0, with(none, true), true},
		"both say it works":                    {100, none, false},
		"both say it does not":                 {0, limit, false},
		"it works but for a burst of ours":     {100, with(none, true, detect.NoteSomeLost), false},
		"a fault after a burst":                {100, with(limit, true), false},
		"no way out of the router":             {100, with(detect.Verdict{Block: detect.BlockUnknown}, false, detect.NoteUplinkDown), false},
		"a name without a reply":               {100, with(detect.Verdict{Block: detect.BlockUnknown}, false, detect.NoteDNSSilent), false},
		"no delay, a name without a reply too": {0, with(none, false, detect.NoteDNSSilent), false},
	} {
		fake.tested, fake.delays = nil, map[string]uint16{}
		if test.delay > 0 {
			fake.delays["a"] = test.delay
		}
		got := s.detector.testAfterProbe(s.detectSnapshot(), a, test.verdict, time.Now())
		require.Equal(t, test.tests, got != nil, name)
		require.Len(t, fake.tested, map[bool]int{true: 1}[test.tests], name)
		if test.tests {
			require.Equal(t, detect.AfterTest{Result: "failed"}, *got, name)
			require.Contains(t, fake.tested[0], " after a probe", name)
		}
	}
}

// The verdict of a pressed check comes with the end of the test after it, on the page and in the log.
func TestDiagnosisTellsTheTestAfterIt(t *testing.T) {
	a := probed("a", "192.0.2.1:443")
	s, fake, _ := diagnoseFixture(t, a)
	var access sync.Mutex
	var lines []string
	s.options.Log = func(level string, message string) {
		access.Lock()
		defer access.Unlock()
		lines = append(lines, level+" "+message)
	}
	fake.access.Lock()
	fake.prober = hungProber{}
	fake.delays = map[string]uint16{"a": 100}
	fake.tests = map[string]engine.ServerTest{"a": {Tag: "a", End: engine.TestPassed, Delay: 54}}
	fake.access.Unlock()
	require.Equal(t, detect.ForceStarted, s.ForceDetect("a", false).State)
	waitIdle(t, s)
	require.Equal(t, &detect.AfterTest{Result: "passed", Delay: 54}, s.Detect().Verdicts["a"].Test)
	access.Lock()
	defer access.Unlock()
	require.Contains(t, lines, "info diagnosis of server a: unknown (server_silent): handshake completed, a request got no answer in time; the server check after it: passed, 54 ms")
}
