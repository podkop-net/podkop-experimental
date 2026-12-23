package supervisor

import (
	"slices"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
)

// The tests of one server (engine.TestServer): for who asks for one, and after a probe of the block
// detector. The result is where that of the rounds is; the answer tells what happened.

// TestServer tests a server of what runs, or the one the connections of a rule go to by the selector of
// the rule (api.OutboundBackend). wait is how long it is waited for: a server that takes a connection
// and stays silent takes longer than a call of the page may, and the test goes on after it.
//
// When the server in use of a rule at rest does not answer, a round of the rule is worth its cost: it
// tells whether the others would do. The engine holds the limit (ExtraRound): once when the server turns
// silent, and for a rule that chooses by itself also once an interval while none of its servers answers,
// on a fallback too, as it learns no other way that they are back. A rule on a server chosen by hand
// stays there whatever a round finds, and has that one round until the user asks for another. After a
// server of the rule itself answered there is none: the rule goes through it.
//
// With the line of the provider out (lineRuntime) no server of a rule at rest is tested, nor one no rounds
// test, or what the test found is taken back, and the rule keeps what it knew.
func (s *Supervisor) TestServer(tag string, wait time.Duration) (api.ServerTest, bool) {
	live, rules := s.liveRuleSet()
	if live == nil {
		return api.ServerTest{}, false
	}
	look, err := rules.look(live)
	if err != nil {
		return api.ServerTest{}, false
	}
	// before the test: a group leaves a server that fails it
	through, server := rules.through(tag, look), tag
	for state := look(server); state.Group && state.Now != ""; state = look(server) {
		server = state.Now
	}
	type answer struct {
		test    api.ServerTest
		running bool
	}
	ended := make(chan answer, 1)
	rest, before, passed := atRest(through, server, look), look(server), rules.lastPassed(look)
	go func() {
		var got answer
		defer func() { ended <- got }()
		defer s.survive("the test of a server", nil)
		notTested := answer{api.ServerTest{Result: api.TestNotTested, Tag: server}, true}
		s.line.works(passed)
		out := func(since time.Time) bool {
			return rest && s.line.isOut(live, func() []detect.Server { return s.lineServers(live, server) }, since)
		}
		if out(time.Now().Add(-lineMemory)) {
			got = notTested
			return
		}
		tested, err := live.TestServer(tag, rules.links, time.Time{})
		s.detector.testEnded()
		switch {
		case err == engine.ErrNoOutbound:
			got = answer{api.ServerTest{Result: api.TestUnknown}, true}
			return
		case err != nil:
			return
		}
		switch {
		case tested.End == engine.TestPassed:
			now := time.Now()
			s.line.works(now)
			s.line.learn(live, now, s.survive)
		case tested.End == engine.TestFailed && out(time.Now()):
			live.GiveBack(server, before)
			got = notTested
			return
		}
		got = answer{serverTestOf(tested), true}
		for _, rule := range through {
			if tested.End == engine.TestFailed || !rule.pinned && (rule.fallback || tested.End != engine.TestPassed) {
				got.test.Round = live.ExtraRound(rule.test, !rule.pinned) || got.test.Round
			}
		}
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case got := <-ended:
		return got.test, got.running
	case <-timer.C:
		return api.ServerTest{Result: api.TestNotFinished, Tag: server}, true
	}
}

func serverTestOf(tested engine.ServerTest) api.ServerTest {
	answer := api.ServerTest{Result: api.TestNotTested, Tag: tested.Tag, Delay: int(tested.Delay), Asked: tested.Asked, Silent: tested.Silent}
	switch tested.End {
	case engine.TestPassed:
		answer.Result = api.TestPassed
	case engine.TestFailed:
		answer.Result = api.TestFailed
	case engine.TestUnfinished:
		answer.Result = api.TestNotFinished
	}
	return answer
}

// throughRule is a rule whose connections go to a server: its URL test, whether that server was chosen by
// hand, and whether it is one of a fallback.
type throughRule struct {
	test             string
	pinned, fallback bool
}

// through are the rules with a URL test whose connections go to the server of a tag, or the rule the tag
// is the selector or the URL test of. A rule of one server and no fallback is left out: the test of that
// server is all a round of it could find.
func (r *ruleSet) through(tag string, look func(tag string) engine.OutboundState) []throughRule {
	var found []throughRule
	for _, exit := range r.rules {
		names, known := r.tags.Rules[exit.Section]
		if !known || names.Test == "" || len(exit.Servers) < 2 && len(exit.Tiers) == 0 {
			continue
		}
		view := &ruleView{ruleSet: r, exit: exit, names: names, look: look}
		goes := view.goes(false)
		if tag == names.Selector || tag == names.Test || goes.tag == tag {
			found = append(found, throughRule{test: names.Test, pinned: view.pinned(), fallback: goes.tier > 0})
		}
	}
	return found
}

// testAfterProbe has the engine test a server after a probe of it whose verdict its delay contradicts:
// it has one and the probe found a fault, or it has none and the probe found it working. A dead server
// at rest kept its delay beside the verdict for hours (chat 1844842). The verdict itself is no result:
// with an open connection of gRPC or of Hysteria2, or a DNS server that is slow, the probe finds a
// fault of a server everything goes through. ended is when the probe did.
//
// Nothing is learned without harm, and nothing is tested, after a burst (the server may be frozen by it),
// with no way out of the router, and after a name no DNS server replied to: the test would be the second
// lookup in a row without a reply, and the engine then lets every query to that DNS server fail at once.
func (r *detectorRuntime) testAfterProbe(snapshot detectSnapshot, server detect.Server, verdict detect.Verdict, ended time.Time) *detect.AfterTest {
	works := verdict.Block == detect.BlockNone
	hasDelay := r.options.Engine.Delays([]string{server.Tag})[server.Tag] > 0
	if works == hasDelay || !works && verdict.Burst || snapshot.checkLinks == nil {
		return nil
	}
	if slices.Contains(verdict.Notes, detect.NoteUplinkDown) || slices.Contains(verdict.Notes, detect.NoteDNSSilent) {
		return nil
	}
	tested, err := snapshot.instance.TestServer(server.Tag, snapshot.checkLinks, ended)
	if err != nil {
		return nil
	}
	answer := serverTestOf(tested)
	return &detect.AfterTest{Result: answer.Result, Delay: answer.Delay}
}
