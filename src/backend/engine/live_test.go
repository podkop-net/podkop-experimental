package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// liveFixture is an instance with a rule of a selector over a URL test of a server that works (an
// outbound of its own without a proxy) and one that does not (a proxy nobody listens at), a site
// that answers their tests, and its Clash API. The site holds an answer to /hang until the test
// ends, and counts what was asked.
type liveFixture struct {
	instance *Instance
	site     string
	api      string
	access   sync.Mutex
	asked    map[string]int
}

func newLive(t *testing.T) *liveFixture {
	live := &liveFixture{asked: make(map[string]int), api: fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		live.access.Lock()
		live.asked[request.URL.Path]++
		live.access.Unlock()
		if request.URL.Path == "/hang" {
			<-request.Context().Done()
			return
		}
		// a delay under a millisecond is 0, which the engine takes for no answer
		time.Sleep(3 * time.Millisecond)
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(site.Close)
	live.site = site.URL
	instance, err := Build([]byte(fmt.Sprintf(`{
  "log": {"disabled": true},
  "outbounds": [
    {"type": "direct", "tag": "direct-out"},
    {"type": "block", "tag": "block"},
    {"type": "direct", "tag": "live works"},
    {"type": "socks", "tag": "live dead", "server": "127.0.0.1", "server_port": %d},
    {"type": "http", "tag": "live http", "server": "127.0.0.1", "server_port": %d},
    {"type": "urltest", "tag": "live-urltest-out", "outbounds": ["live works", "live dead"], "fallbacks": ["live http", "block"], "urls": [%q], "interval": "1h", "idle_timeout": "2h"},
    {"type": "selector", "tag": "live-out", "outbounds": ["live-urltest-out", "live works", "live dead"], "default": "live-urltest-out"}
  ],
  "route": {"final": "direct-out"},
  "experimental": {"clash_api": {"external_controller": %q, "secret": "k"}}
}`, freePort(t), freePort(t), site.URL+"/round", live.api)))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { _ = instance.Close(10 * time.Second) })
	live.instance = instance
	// the round of the start
	require.Eventually(t, func() bool {
		_, failed := history.storage.LoadURLTestFailure("live dead")
		return failed && history.storage.LoadURLTestHistory("live works") != nil
	}, 10*time.Second, 10*time.Millisecond)
	return live
}

func (l *liveFixture) count(path string) int {
	l.access.Lock()
	defer l.access.Unlock()
	return l.asked[path]
}

// The list is what the Clash API of the same instance answers, letter for letter: the page reads
// both alike, and a version of the engine that tells more has it here too.
func TestOutboundsAsTheClashAPI(t *testing.T) {
	live := newLive(t)
	request, err := http.NewRequest(http.MethodGet, "http://"+live.api+"/proxies", nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer k")
	var answered, listed []byte
	// a test still running may store its result between the two
	require.Eventually(t, func() bool {
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		defer response.Body.Close()
		answered, err = io.ReadAll(response.Body)
		require.NoError(t, err)
		listed, err = live.instance.Outbounds()
		require.NoError(t, err)
		return string(answered) == string(listed)
	}, 5*time.Second, 50*time.Millisecond)
	require.Equal(t, string(answered), string(listed))
	require.Contains(t, string(listed), `"live-urltest-out":{"type":"URLTest"`)
	require.Contains(t, string(listed), `"fallbacks":["live http","block"]`)

	require.NoError(t, live.instance.Close(10*time.Second))
	_, err = live.instance.Outbounds()
	require.ErrorIs(t, err, ErrClosed)
}

// The state of outbounds is what the URL tests found, with when, and what the groups chose for TCP
// and for UDP: a proxy of HTTP takes only TCP, and the choice for UDP passes over it.
func TestOutboundStates(t *testing.T) {
	live := newLive(t)
	states, err := live.instance.OutboundStates([]string{"live works", "live dead", "live http", "live-urltest-out", "live-out", "live works", "no such"})
	require.NoError(t, err)
	require.Len(t, states, 5, "one the instance does not have is not there")

	works, dead := states["live works"], states["live dead"]
	require.Equal(t, "direct", works.Type)
	require.WithinDuration(t, time.Now(), works.Passed, 15*time.Second)
	require.NotZero(t, works.Delay)
	require.True(t, works.Failed.IsZero())
	require.True(t, works.UDP)
	require.WithinDuration(t, time.Now(), dead.Failed, 15*time.Second)
	require.True(t, dead.Passed.IsZero())
	require.False(t, states["live http"].UDP, "a proxy of HTTP takes only TCP")

	test, selector := states["live-urltest-out"], states["live-out"]
	require.True(t, test.Group)
	require.Equal(t, []string{"live works", "live works", "fastest"}, []string{test.Now, test.NowUDP, test.Mode})
	require.Equal(t, works.Passed, test.Passed, "what a test found is of the server the group chose")
	require.True(t, selector.Group)
	require.Equal(t, []string{"live-urltest-out", "live-urltest-out", ""}, []string{selector.Now, selector.NowUDP, selector.Mode})

	require.NoError(t, live.instance.Choose("live-out", "live dead"))
	states, err = live.instance.OutboundStates([]string{"live-out"})
	require.NoError(t, err)
	require.Equal(t, "live dead", states["live-out"].Now)
	require.Equal(t, dead.Failed, states["live-out"].Failed)

	require.NoError(t, live.instance.Close(10*time.Second))
	_, err = live.instance.OutboundStates([]string{"live works"})
	require.ErrorIs(t, err, ErrClosed)
}

// Whether anybody renews the result of an outbound: the rounds of a URL test begin with a connection
// through it and end when it rests; what no URL test holds, or none is used of, stays as it was found.
func TestOutboundStatesTellTheRounds(t *testing.T) {
	live := newLive(t)
	rounds := func() (tested []string) {
		states, err := live.instance.OutboundStates([]string{"live works", "live dead", "live http", "live-urltest-out", "live-out", "direct-out"})
		require.NoError(t, err)
		for _, tag := range []string{"live works", "live dead", "live http", "live-urltest-out", "live-out", "direct-out"} {
			require.False(t, states[tag].NoNetwork)
			if states[tag].Rounds {
				tested = append(tested, tag)
			}
		}
		return tested
	}
	require.Empty(t, rounds(), "tested once at the start, and not since")
	require.NoError(t, live.instance.Choose("live-out", "live works"))
	pinned, err := live.instance.Dial(context.Background(), "live-out", strings.TrimPrefix(live.site, "http://"))
	require.NoError(t, err)
	defer pinned.Close()
	require.Empty(t, rounds(), "a server chosen by hand takes the connections past the URL test")
	require.NoError(t, live.instance.Choose("live-out", "live-urltest-out"))
	conn, err := live.instance.Dial(context.Background(), "live-out", strings.TrimPrefix(live.site, "http://"))
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, []string{"live works", "live dead", "live http", "live-urltest-out"}, rounds())
}

// A test takes the URL it is given, an http:// one that no group tests with too, and keeps what it
// found, so that the groups choose by it.
func TestTestOutbound(t *testing.T) {
	live := newLive(t)
	require.Zero(t, live.count("/by-hand"))
	delay, err := live.instance.TestOutbound("live works", live.site+"/by-hand", 5*time.Second)
	require.NoError(t, err)
	require.NotZero(t, delay)
	require.Equal(t, 1, live.count("/by-hand"), "the URL that was given is the one that is asked")
	require.Equal(t, delay, history.storage.LoadURLTestHistory("live works").Delay)

	_, err = live.instance.TestOutbound("live dead", live.site+"/by-hand", 5*time.Second)
	require.ErrorIs(t, err, ErrTestFailed)
	_, err = live.instance.TestOutbound("no such", live.site+"/by-hand", 5*time.Second)
	require.ErrorIs(t, err, ErrNoOutbound)

	start := time.Now()
	_, err = live.instance.TestOutbound("live works", live.site+"/hang", 300*time.Millisecond)
	require.ErrorIs(t, err, ErrTestTimeout)
	require.Less(t, time.Since(start), 3*time.Second)
	_, failed := history.storage.LoadURLTestFailure("live works")
	require.True(t, failed, "a server that does not answer is known to be down")
}

// The end of the instance ends a test, and says nothing of the server: the next instance has the
// same history.
func TestTestOutboundCutByClose(t *testing.T) {
	live := newLive(t)
	before := history.storage.LoadURLTestHistory("live works")
	require.NotNil(t, before)
	ended := make(chan error, 1)
	go func() {
		_, err := live.instance.TestOutbound("live works", live.site+"/hang", 30*time.Second)
		ended <- err
	}()
	require.Eventually(t, func() bool { return live.count("/hang") > 0 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, live.instance.Close(10*time.Second))
	require.ErrorIs(t, <-ended, ErrClosed)
	require.Same(t, before, history.storage.LoadURLTestHistory("live works"))
}

func TestTestGroup(t *testing.T) {
	live := newLive(t)
	rounds := live.count("/round")
	require.Eventually(t, func() bool {
		delays, err := live.instance.TestGroup(context.Background(), "live-urltest-out", 10*time.Second)
		require.NoError(t, err)
		// none while the round of the start is under way
		return delays["live works"] > 0 && len(delays) == 1
	}, 10*time.Second, 100*time.Millisecond)
	require.Greater(t, live.count("/round"), rounds)
	for _, tag := range []string{"live-out", "live works", "no such"} {
		_, err := live.instance.TestGroup(context.Background(), tag, time.Second)
		require.ErrorIs(t, err, ErrNoOutbound, tag)
	}
}

func TestChoose(t *testing.T) {
	live := newLive(t)
	require.NoError(t, live.instance.Choose("live-out", "live dead"))
	listed, err := live.instance.Outbounds()
	require.NoError(t, err)
	require.Contains(t, string(listed), `"now":"live dead"`)
	require.ErrorIs(t, live.instance.Choose("live-out", "live http"), ErrNoMember)
	require.ErrorIs(t, live.instance.Choose("live-urltest-out", "live works"), ErrNotSelector)
	require.ErrorIs(t, live.instance.Choose("no such", "live works"), ErrNoOutbound)
	require.NoError(t, live.instance.Close(10*time.Second))
	require.ErrorIs(t, live.instance.Choose("live-out", "live works"), ErrClosed)
}
