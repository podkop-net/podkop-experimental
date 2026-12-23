package supervisor

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lineInstance is an instance of the engine whose line is that of the test.
type lineInstance struct {
	*engine.Instance
	prober detect.Prober
}

func (i lineInstance) Prober() detect.Prober { return i.prober }

// With the URL test of the engine: the line goes, the open page has the server of a rule at rest tested,
// the line comes back, and the first connection of the rule goes through a server. The rule lost every
// server to the round after that test and was left on Block. The page was open before, and the line went
// just after a test, so that the next one is made and taken back; or it is opened in the outage, for the
// first time since the start.
func TestRuleAtRestAfterAnOutage(t *testing.T) {
	for name, before := range map[string]bool{"the page open before": true, "opened in the outage": false} {
		t.Run(name, func(t *testing.T) { ruleAtRestAfterAnOutage(t, name, before) })
	}
}

func ruleAtRestAfterAnOutage(t *testing.T, name string, before bool) {
	const selector, test = "Line-out", "Line-urltest-out"
	n1, n2 := name+": n1", name+": n2"
	var silent atomic.Bool
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if silent.Load() {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(2 * time.Millisecond)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	instance, err := engine.Build([]byte(fmt.Sprintf(`{
  "log": {"disabled": true},
  "outbounds": [
    {"type": "direct", "tag": "direct-out"}, {"type": "block", "tag": "block"}, {"type": "direct", "tag": %q}, {"type": "direct", "tag": %q},
    {"type": "urltest", "tag": %q, "outbounds": [%q, %q], "fallbacks": ["block"], "urls": [%q, %q], "interval": "2s", "idle_timeout": "2h"},
    {"type": "selector", "tag": %q, "outbounds": [%q, %q, %q]}
  ],
  "route": {"final": "direct-out"}
}`, n1, n2, test, n1, n2, site.URL+"/a", site.URL+"/b", selector, test, n1, n2)))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close(10 * time.Second)
	require.Eventually(t, func() bool { return len(engine.Delays([]string{n1, n2})) == 2 }, 20*time.Second, 10*time.Millisecond)

	s, _, _, _ := fakeFixture(t)
	prober := new(uplinkProber)
	s.live, s.liveRules = lineInstance{instance, prober}, &ruleSet{interval: 2 * time.Second, rules: []plan.RuleExit{{Section: "line", Name: "Line", Exit: "servers", Servers: []string{n1, n2}, Tiers: []plan.RuleTier{{Tag: "block"}}}},
		tags: plan.Tags{Rules: map[string]plan.RuleTags{"line": {Name: "Line", Selector: selector, Test: test}}}}
	// the regular check of the backend
	s.learnLine()
	lineKnown(t, s)
	if before {
		got, _ := s.TestServer(selector, time.Minute)
		require.Equal(t, api.TestPassed, got.Result)
	} else {
		// what passed at the start tells of the line no more
		time.Sleep(lineMemory)
	}
	// a round of its own is let to it an interval after the last
	time.Sleep(2100 * time.Millisecond)
	states, err := instance.OutboundStates([]string{test})
	require.NoError(t, err)
	server := states[test].Now

	silent.Store(true)
	prober.down.Store(true)
	for range 2 {
		got, _ := s.TestServer(selector, time.Minute)
		assert.Equal(t, api.ServerTest{Result: api.TestNotTested, Tag: got.Tag}, got)
		if got.Round {
			// two URLs of the other server, 2 s apart
			time.Sleep(5 * time.Second)
		}
	}
	silent.Store(false)
	prober.down.Store(false)
	require.Len(t, engine.Delays([]string{n1, n2}), 2, "the rule knows its servers")
	if !before {
		states, err = instance.OutboundStates([]string{test})
		require.NoError(t, err)
		require.Equal(t, server, states[test].Now, "the rule stayed on its server")
	}
	conn, err := instance.Dial(context.Background(), selector, strings.TrimPrefix(site.URL, "http://"))
	require.NoError(t, err)
	conn.Close()
}

// flappingLine is a line that comes and goes: a connection takes 20 ms while it works, else it is tried again
// after 1 and 3 s and given up when the context ends, as the kernel does.
type flappingLine struct {
	Instance
	hungProber
	access        sync.Mutex
	out           bool
	changed       time.Time
	running, most int
	asked         int
}

func (l *flappingLine) Prober() detect.Prober { return l }

func (l *flappingLine) state() (bool, time.Time) {
	l.access.Lock()
	defer l.access.Unlock()
	return l.out, l.changed
}

func (l *flappingLine) Reachable(ctx context.Context, address string) bool {
	if address == "1.1.1.1:443" {
		l.access.Lock()
		l.running++
		l.asked++
		l.most = max(l.most, l.running)
		l.access.Unlock()
		defer func() {
			l.access.Lock()
			defer l.access.Unlock()
			l.running--
		}()
	}
	for _, wait := range []time.Duration{time.Second, 2 * time.Second, time.Hour} {
		if out, _ := l.state(); !out {
			time.Sleep(20 * time.Millisecond)
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	return false
}

// Many who ask at once, for a test of a rule, for one that failed and for the page, on a line that comes and
// goes: each is told how the line is, they share the looks, and none waits for ever.
func TestLineAskedByMany(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live, line := &flappingLine{changed: time.Now()}, new(lineRuntime)
		survive := func(string, func()) {}
		line.learn(live, time.Now(), survive)
		time.Sleep(time.Second)
		require.False(t, line.unknown())

		stop := make(chan struct{})
		var work sync.WaitGroup
		loop := func(pause time.Duration, each func()) {
			work.Go(func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(1 + time.Duration(rand.Int63n(int64(pause)))):
						each()
					}
				}
			})
		}
		var right atomic.Int64
		for index := range 8 {
			loop(3*time.Second, func() {
				was, changed := live.state()
				began := time.Now()
				got := line.isOut(live, func() []detect.Server { return nil }, began.Add(-time.Duration(index%2)*lineMemory))
				assert.LessOrEqual(t, time.Since(began), 2*lineMemory)
				// the line was as it is for as long as a look takes, and what is remembered of it is worth
				if _, now := live.state(); now.Equal(changed) && began.Sub(changed) > 2*lineMemory {
					assert.Equal(t, was, got)
					right.Add(1)
				}
			})
		}
		loop(15*time.Second, func() { line.told(live, time.Time{}, survive) })
		loop(15*time.Second, func() { line.learn(live, time.Now(), survive) })
		for range 60 {
			time.Sleep(time.Duration(rand.Int63n(int64(time.Minute))))
			live.access.Lock()
			live.out, live.changed = !live.out, time.Now()
			live.access.Unlock()
		}
		close(stop)
		work.Wait()
		time.Sleep(time.Minute)
		require.Greater(t, right.Load(), int64(1000))
		require.LessOrEqual(t, live.most, 2, "one look at a time, and one question to the two addresses alone")
	})
}
