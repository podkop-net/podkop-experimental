package supervisor

import (
	"context"
	"sync"

	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
)

// What the backend knows of the line of the provider, for the tests of a rule at rest. While the page is
// open it has the server such a rule goes to tested once an interval. In an outage of the line that test
// failed, and the round after it found every other server silent too: the rule lost all it knew. With
// Block as its fallback it stayed there, and the first connection after the return was refused; without
// one the page showed its servers as silent until a connection came. While the page is closed nothing
// tests such a rule, and its first connection goes to the server it was on.
//
// So the line is looked at after such a failure, and while it is out before every such test: a connect to
// the two addresses of the uplink check, a second later to servers of the user (detect.LineCarries). When
// nothing takes one, the test says nothing of the server: its result is given back (engine.GiveBack), no
// round is made, and the page is told that nothing was tested. The rounds of a rule in use are not
// touched: they go on in an outage, and find the servers when it ends.
type lineRuntime struct {
	access sync.Mutex
	// seen tells that an address of the uplink check took a connection once. Where none ever did (a
	// provider that lets neither through) their silence tells nothing, and the line counts as working.
	// looking is set while they are asked for it.
	seen, looking bool
	// out is what the last look found.
	out bool
}

// wasOut tells that the last look found the line out.
func (l *lineRuntime) wasOut() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.out
}

// learn is called when a server answered: the line works. It asks the addresses of the uplink check, until
// one took a connection once. It answers at once.
func (l *lineRuntime) learn(live Instance, survive func(what string, answer func())) {
	l.access.Lock()
	l.out = false
	ask := !l.seen && !l.looking
	l.looking = l.looking || ask
	l.access.Unlock()
	if !ask {
		return
	}
	go func() {
		up := false
		defer func() {
			l.access.Lock()
			l.seen, l.looking = up, false
			l.access.Unlock()
		}()
		defer survive("a look at the line", nil)
		up = detect.UplinkAnswers(context.Background(), live.Prober())
	}()
}

// isOut looks at the line, and tells whether it is out: neither an address of the uplink check nor a
// server of the user takes a connection.
func (l *lineRuntime) isOut(live Instance, servers []detect.Server) bool {
	l.access.Lock()
	seen := l.seen
	l.access.Unlock()
	if !seen {
		return false
	}
	out := !detect.LineCarries(context.Background(), live.Prober(), servers)
	l.access.Lock()
	l.out = out
	l.access.Unlock()
	return out
}

// atRest tells whether one of the rules is at rest: no rounds test its servers.
func atRest(rules []throughRule, look func(tag string) engine.OutboundState) bool {
	for _, rule := range rules {
		if state := look(rule.test); !state.Rounds && !state.NoNetwork {
			return true
		}
	}
	return false
}
