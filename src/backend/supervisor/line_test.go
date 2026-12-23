package supervisor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
