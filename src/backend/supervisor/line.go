package supervisor

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
)

// What the backend knows of the line of the provider, for the tests of a rule at rest and for the first
// line of the dashboard. While the page is open it has the server such a rule goes to tested once an
// interval. In an outage of the line that test failed, and the round after it found every other server
// silent too: the rule lost all it knew. With Block as its fallback it stayed there, and the first
// connection after the return was refused; without one the page showed its servers as silent until a
// connection came. While the page is closed nothing tests such a rule, and its first connection goes to
// the server it was on.
//
// So the line is looked at before such a test, and again after one that failed: a connect to the two
// addresses of the uplink check, a second later to servers of the user (detect.LineCarries). When nothing
// takes one, nothing is tested, or what the test found is taken back (engine.GiveBack), no round is made,
// and the page is told that nothing was tested. Before the test, because the group leaves a server the
// moment it fails, and would not always come back to it. The rounds of a rule in use are not touched: they
// go on in an outage, and find the servers when it ends.

const (
	// lineMemory is how long a look, or a server that passed, tells of the line: a look takes up to 5 s
	// itself (tcpTimeout of package detect), so what it tells may be that old when it ends. The tests of
	// many rules, one after another, and of several open pages share one look.
	lineMemory = 5 * time.Second
	// lineTold is how long the page is told of an outage after the last look at it: two of its reads
	// (RULES_IDLE_MS of rulesWatch.ts, 15 s), each of which has the line looked at again.
	lineTold = 30 * time.Second
)

type lineRuntime struct {
	access sync.Mutex
	// seen tells that an address of the uplink check took a connection once. Where none ever did (a
	// provider that lets neither through) their silence tells nothing, and the line counts as working.
	seen bool
	// out is what is known of the line, at is since when: the end of the last look, or of a test that
	// passed. looking is closed at the end of the look that runs.
	out     bool
	at      time.Time
	looking chan struct{}
	// asking is set while the two addresses alone are asked (ask), asked is when that last ended, pause
	// how long they are left alone after it while neither ever answered
	asking bool
	asked  time.Time
	pause  time.Duration
}

// wasOut tells that the line was out when something was last known of it.
func (l *lineRuntime) wasOut() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.out
}

// works notes when a server last passed a test: the line worked then.
func (l *lineRuntime) works(passed time.Time) {
	l.access.Lock()
	defer l.access.Unlock()
	if passed.After(l.at) {
		l.out, l.at = false, passed
	}
}

// unknown tells that it is time to ask whether the addresses of the uplink check answer at all.
func (l *lineRuntime) unknown() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return !l.seen && !l.asking && time.Since(l.asked) >= l.pause
}

// learn is called with the time a server last passed a test: the line worked then, and an address of the
// uplink check that is silent now is one the provider lets nothing through to. They are asked until one
// took a connection once, at first at the next look of the backend and then after twice the time before,
// so that they are not asked for ever where neither answers. It answers at once.
func (l *lineRuntime) learn(live Instance, passed time.Time, survive func(what string, answer func())) {
	if !l.unknown() {
		return
	}
	l.access.Lock()
	defer l.access.Unlock()
	if l.asking || !passed.After(l.asked) {
		return
	}
	l.pause = max(checkInterval, 2*l.pause)
	l.ask(live, survive)
}

// ask asks the two addresses in the background; the lock is held. An answer tells that the line works,
// their silence alone nothing: a server may take a connection.
func (l *lineRuntime) ask(live Instance, survive func(what string, answer func())) {
	l.asking = true
	go func() {
		up := false
		defer func() {
			l.access.Lock()
			defer l.access.Unlock()
			l.asking, l.asked = false, time.Now()
			if up {
				l.seen, l.out, l.at = true, false, l.asked
			}
		}()
		defer survive("a look at the line", nil)
		up = detect.UplinkAnswers(context.Background(), live.Prober())
	}()
}

// isOut tells whether the line is out: neither an address of the uplink check nor a server of the user
// takes a connection. What is known since a time will do, and a look that runs is waited for; else the
// line is looked at. servers are those to ask, the first ones of them (detect.LineCarries).
func (l *lineRuntime) isOut(live Instance, servers func() []detect.Server, since time.Time) bool {
	for {
		l.access.Lock()
		if !l.seen || !l.at.Before(since) {
			defer l.access.Unlock()
			return l.seen && l.out
		}
		running := l.looking
		if running == nil {
			l.looking = make(chan struct{})
			l.access.Unlock()
			return l.look(live, servers)
		}
		l.access.Unlock()
		<-running
	}
}

func (l *lineRuntime) look(live Instance, servers func() []detect.Server) bool {
	out, told := false, false
	defer func() {
		l.access.Lock()
		defer l.access.Unlock()
		if told {
			l.out, l.at = out, time.Now()
		}
		close(l.looking)
		l.looking = nil
	}()
	out = !detect.LineCarries(context.Background(), live.Prober(), servers())
	told = true
	return out
}

// told tells the page whether the line is out; passed is when a server last passed a test. While it is, the
// two addresses are asked again at each read of the page, so that it hears of the return at the next one:
// the next test of a rule may be an interval away.
func (l *lineRuntime) told(live Instance, passed time.Time, survive func(what string, answer func())) bool {
	l.works(passed)
	l.access.Lock()
	defer l.access.Unlock()
	if !l.out {
		return false
	}
	last := l.at
	if l.asked.After(last) {
		last = l.asked
	}
	if time.Since(last) >= lineMemory && !l.asking && l.looking == nil {
		l.ask(live, survive)
	}
	return time.Since(last) < lineTold
}

// learnLine asks the addresses of the uplink check while nobody looks at the page, once a server has
// passed a test: opened for the first time in an outage, the page could not tell their silence from that of
// a provider that lets neither through. It is called at every regular check of the backend (checkInterval),
// and has nothing to do once one of them took a connection.
func (s *Supervisor) learnLine() {
	if !s.line.unknown() {
		return
	}
	live, rules := s.liveRuleSet()
	if live == nil {
		return
	}
	if look, err := rules.look(live); err == nil {
		s.line.learn(live, rules.lastPassed(look), s.survive)
	}
}

// lineServers are the servers a look at the line asks, the likely ones first: the one that is to be
// tested, then those whose last test passed.
func (s *Supervisor) lineServers(live Instance, tested string) []detect.Server {
	servers := slices.Clone(s.detectSnapshot().servers)
	tags := make([]string, len(servers))
	for index, server := range servers {
		tags[index] = server.Tag
	}
	states, _ := live.OutboundStates(tags)
	place := func(server detect.Server) int {
		switch state := states[server.Tag]; {
		case server.Tag == tested:
			return 0
		case !state.Passed.IsZero() && state.Failed.IsZero():
			return 1
		}
		return 2
	}
	slices.SortStableFunc(servers, func(a, b detect.Server) int { return place(a) - place(b) })
	return servers
}

// lastPassed is when an outbound the rules go through last passed a test, zero for never.
func (r *ruleSet) lastPassed(look func(tag string) engine.OutboundState) (last time.Time) {
	for _, tag := range r.outbounds() {
		if passed := look(tag).Passed; passed.After(last) {
			last = passed
		}
	}
	return last
}

// atRest tells whether one of the rules, or the server itself, is at rest: no rounds test it. A server of
// a rule at rest may be tested by the rounds of another rule.
func atRest(rules []throughRule, server string, look func(tag string) engine.OutboundState) bool {
	rests := func(tag string) bool {
		state := look(tag)
		return !state.Rounds && !state.NoNetwork
	}
	return rests(server) || slices.ContainsFunc(rules, func(rule throughRule) bool { return rests(rule.test) })
}
