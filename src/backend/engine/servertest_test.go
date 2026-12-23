package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// testedFixture is an instance with a rule at rest, a selector over a URL test with two check URLs, a
// server no URL test holds and a DNS server that answers no question. The site answers what its paths
// are told to and tells when each was asked.
type testedFixture struct {
	instance *Instance
	site     string
	access   sync.Mutex
	asked    []string
	at       []time.Time
	silent   map[string]bool
	hold     map[string]func()
	names    []string
}

func (f *testedFixture) requests() []string {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]string(nil), f.asked...)
}

// tell makes the site leave these paths, and no other, without an answer, and forgets what it was asked.
func (f *testedFixture) tell(silent ...string) {
	f.access.Lock()
	defer f.access.Unlock()
	f.asked, f.at, f.silent = nil, nil, make(map[string]bool)
	for _, path := range silent {
		f.silent[path] = true
	}
}

// pauseOfTests is what is between two connections of tests to one server, at least.
const pauseOfTests = 2 * time.Second

func newTested(t *testing.T, interval string) *testedFixture {
	fixture := &testedFixture{hold: make(map[string]func())}
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fixture.access.Lock()
		fixture.asked, fixture.at = append(fixture.asked, request.URL.Path), append(fixture.at, time.Now())
		silent, hold := fixture.silent[request.URL.Path], fixture.hold[request.URL.Path]
		fixture.access.Unlock()
		if hold != nil {
			hold()
		}
		if silent {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(3 * time.Millisecond)
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(site.Close)
	fixture.site = site.URL
	names, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { names.Close() })
	go func() {
		buffer := make([]byte, 512)
		for {
			length, _, err := names.ReadFrom(buffer)
			if err != nil {
				return
			}
			fixture.access.Lock()
			fixture.names = append(fixture.names, askedName(buffer[:length]))
			fixture.access.Unlock()
		}
	}()
	instance, err := Build([]byte(fixture.configuration(names.LocalAddr().(*net.UDPAddr).Port, interval, false)))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { _ = instance.Close(10 * time.Second) })
	fixture.instance = instance
	// the round of the start
	require.Eventually(t, func() bool {
		return history.storage.LoadURLTestHistory("tested one") != nil && history.storage.LoadURLTestHistory("tested two") != nil
	}, 20*time.Second, 10*time.Millisecond)
	fixture.tell()
	return fixture
}

// configuration is that of the fixture; changed makes another outbound of the server alone.
func (f *testedFixture) configuration(dnsPort int, interval string, changed bool) string {
	return fmt.Sprintf(`{
  "log": {"disabled": true},
  "dns": {"servers": [{"type": "udp", "tag": "names", "server": "127.0.0.1", "server_port": %d}], "timeout": "500ms", "strategy": "ipv4_only"},
  "outbounds": [
    {"type": "direct", "tag": "direct-out"},
    {"type": "block", "tag": "block"},
    {"type": "direct", "tag": "tested one"},
    {"type": "direct", "tag": "tested two"},
    {"type": "direct", "tag": "tested alone", "udp_fragment": %t},
    {"type": "urltest", "tag": "tested-urltest-out", "outbounds": ["tested one", "tested two"], "urls": [%q, %q], "interval": %q, "idle_timeout": "2h", "tolerance": 10000},
    {"type": "selector", "tag": "tested-out", "outbounds": ["tested-urltest-out", "tested one", "tested two"], "default": "tested-urltest-out"},
    {"type": "selector", "tag": "alone-out", "outbounds": ["tested alone"]},
    {"type": "socks", "tag": "tested named", "server": "server.lab.example", "server_port": 1080}
  ],
  "route": {"final": "direct-out", "default_domain_resolver": "names"},
  "experimental": {"clash_api": {}}
}`, dnsPort, changed, f.site+"/a", f.site+"/b", interval)
}

// askedName is the name a DNS question asks for.
func askedName(question []byte) string {
	var labels []string
	for at := 12; at < len(question) && question[at] != 0; {
		size := int(question[at])
		if at+1+size > len(question) {
			break
		}
		labels = append(labels, string(question[at+1:at+1+size]))
		at += 1 + size
	}
	return strings.Join(labels, ".")
}

func outboundState(t *testing.T, instance *Instance, tag string) OutboundState {
	t.Helper()
	states, err := instance.OutboundStates([]string{tag})
	require.NoError(t, err)
	return states[tag]
}

// The test of a server its URL test holds, of a rule at rest: a server that died loses its delay, which
// a test with one URL leaves (chat 1844842), and gets it back with a test that passes; the selector of
// the rule stands for the server its connections go to; the second URL is asked when the first does
// not answer, 2 s after it.
func TestTestServerOfAGroupAtRest(t *testing.T) {
	fixture := newTested(t, "1h")
	require.NotZero(t, outboundState(t, fixture.instance, "tested one").Delay)
	fixture.tell("/a", "/b")
	_, err := fixture.instance.TestOutbound("tested one", fixture.site+"/a", 5*time.Second)
	require.ErrorIs(t, err, ErrTestFailed)

	fixture.tell("/a", "/b")
	tested, err := fixture.instance.TestServer("tested one", nil, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested one", End: TestFailed}, tested)
	require.ElementsMatch(t, []string{"/a", "/b"}, fixture.requests(), "the first URL changes with the rounds")
	fixture.access.Lock()
	require.GreaterOrEqual(t, fixture.at[1].Sub(fixture.at[0]), pauseOfTests-50*time.Millisecond)
	fixture.access.Unlock()
	dead := outboundState(t, fixture.instance, "tested one")
	require.Zero(t, dead.Delay)
	require.WithinDuration(t, time.Now(), dead.Failed, 5*time.Second)
	require.False(t, dead.Rounds)

	fixture.tell("/a")
	tested, err = fixture.instance.TestServer("tested one", nil, time.Time{})
	require.NoError(t, err)
	require.Equal(t, TestPassed, tested.End)
	require.NotZero(t, tested.Delay)
	lives := outboundState(t, fixture.instance, "tested one")
	require.Equal(t, tested.Delay, lives.Delay)
	require.True(t, lives.Failed.IsZero())

	fixture.tell()
	require.NoError(t, fixture.instance.Choose("tested-out", "tested two"))
	tested, err = fixture.instance.TestServer("tested-out", nil, time.Time{})
	require.NoError(t, err)
	require.Equal(t, "tested two", tested.Tag)
	require.Len(t, fixture.requests(), 1, "one server is asked, once")
}

// A test after a probe comes 2 s after the connection of it, and not at all to a server the rounds test.
func TestTestServerAfterAProbe(t *testing.T) {
	fixture := newTested(t, "1h")
	// past the pause after the test of the start
	time.Sleep(pauseOfTests)
	probed := time.Now()
	tested, err := fixture.instance.TestServer("tested one", nil, probed)
	require.NoError(t, err)
	require.Equal(t, TestPassed, tested.End)
	fixture.access.Lock()
	require.GreaterOrEqual(t, fixture.at[0].Sub(probed), pauseOfTests-50*time.Millisecond)
	fixture.access.Unlock()

	// a connection through the URL test starts its rounds: the servers are tested by them
	require.False(t, outboundState(t, fixture.instance, "tested-urltest-out").Rounds)
	conn, err := fixture.instance.Dial(context.Background(), "tested-out", strings.TrimPrefix(fixture.site, "http://"))
	require.NoError(t, err)
	defer conn.Close()
	for tag, rounds := range map[string]bool{"tested-urltest-out": true, "tested one": true, "tested two": true, "tested alone": false, "alone-out": false, "direct-out": false} {
		require.Equal(t, rounds, outboundState(t, fixture.instance, tag).Rounds, tag)
	}
	tested, err = fixture.instance.TestServer("tested one", nil, time.Now())
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested one", End: TestLeft}, tested)
	// but who waits for it gets one
	tested, err = fixture.instance.TestServer("tested one", nil, time.Time{})
	require.NoError(t, err)
	require.Equal(t, TestPassed, tested.End)
}

// A server no URL test holds is tested with the URLs given, the second when the first does not answer,
// and keeps the result as a member of a group does.
func TestTestServerAlone(t *testing.T) {
	fixture := newTested(t, "1h")
	first, second := fixture.site+"/first", fixture.site+"/second"
	links := []string{first, second, fixture.site + "/third"}
	tested, err := fixture.instance.TestServer("alone-out", links, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested alone", End: TestPassed, Delay: tested.Delay, Asked: first}, tested)
	require.NotZero(t, tested.Delay)
	require.Equal(t, tested.Delay, outboundState(t, fixture.instance, "tested alone").Delay)
	require.Equal(t, []string{"/first"}, fixture.requests())

	fixture.tell("/first")
	tested, err = fixture.instance.TestServer("tested alone", links, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested alone", End: TestPassed, Delay: tested.Delay, Asked: second, Silent: []string{first}}, tested)
	fixture.access.Lock()
	require.GreaterOrEqual(t, fixture.at[1].Sub(fixture.at[0]), pauseOfTests-50*time.Millisecond)
	fixture.access.Unlock()

	fixture.tell("/first", "/second")
	tested, err = fixture.instance.TestServer("tested alone", links, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested alone", End: TestFailed, Silent: []string{first, second}}, tested)
	require.Equal(t, []string{"/first", "/second"}, fixture.requests(), "two at the most")
	dead := outboundState(t, fixture.instance, "tested alone")
	require.Zero(t, dead.Delay)
	require.False(t, dead.Failed.IsZero())
}

// The name of a server no DNS server replied to is asked for once: a second lookup in a row without a
// reply makes the DNS client take that server for silent, and the queries of every rule to it fail at
// once. What goes out through an interface (type direct) has no server: the name is that of the check
// URL, and the next one has another.
func TestTestServerAsksNoSecondNameWithoutAReply(t *testing.T) {
	fixture := newTested(t, "1h")
	links := []string{"http://first.lab.example/", fixture.site + "/second"}
	tested, err := fixture.instance.TestServer("tested named", links, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested named", End: TestFailed, Silent: links[:1]}, tested)
	fixture.access.Lock()
	require.Contains(t, fixture.names, "server.lab.example")
	require.NotContains(t, fixture.names, "first.lab.example")
	fixture.access.Unlock()

	tested, err = fixture.instance.TestServer("tested alone", links, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "tested alone", End: TestPassed, Delay: tested.Delay, Asked: links[1], Silent: links[:1]}, tested)
	require.Equal(t, []string{"/second"}, fixture.requests())
	fixture.access.Lock()
	defer fixture.access.Unlock()
	require.Contains(t, fixture.names, "first.lab.example")
}

// Two who ask for a test of one server at once get the result of one test.
func TestTestServerAloneIsJoined(t *testing.T) {
	fixture := newTested(t, "1h")
	release := make(chan struct{})
	fixture.access.Lock()
	fixture.hold["/held"] = func() { <-release }
	fixture.access.Unlock()
	results := make(chan ServerTest, 2)
	ask := func() {
		tested, _ := fixture.instance.TestServer("tested alone", []string{fixture.site + "/held"}, time.Time{})
		results <- tested
	}
	go ask()
	require.Eventually(t, func() bool { return len(fixture.requests()) == 1 }, 5*time.Second, 5*time.Millisecond)
	go ask()
	time.Sleep(200 * time.Millisecond)
	close(release)
	first, second := <-results, <-results
	require.Equal(t, TestPassed, first.End)
	require.Equal(t, first, second)
	require.Equal(t, []string{"/held"}, fixture.requests())
}

// A tag that names another server by the end of the test keeps the result of the one it names.
func TestTestServerAloneOfAServerSwappedAway(t *testing.T) {
	fixture := newTested(t, "1h")
	var swapErr error
	fixture.access.Lock()
	fixture.hold["/swapped"] = func() {
		var configuration struct {
			Outbounds []json.RawMessage `json:"outbounds"`
		}
		after := fixture.configuration(9, "1h", true)
		if swapErr = json.Unmarshal([]byte(after), &configuration); swapErr == nil {
			_, swapErr = fixture.instance.Swap([]byte(after), Swap{Put: []json.RawMessage{configuration.Outbounds[4], configuration.Outbounds[7]}}, 0)
		}
	}
	fixture.access.Unlock()
	tested, err := fixture.instance.TestServer("tested alone", []string{fixture.site + "/swapped"}, time.Time{})
	require.NoError(t, swapErr)
	if err == nil {
		require.Equal(t, ServerTest{Tag: "tested alone", End: TestUnfinished}, tested)
	}
	require.Nil(t, history.storage.LoadURLTestHistory("tested alone"))
}

// Without a network nothing answers, which says nothing of a server: its result stays.
func TestTestServerWithoutANetwork(t *testing.T) {
	fixture := newTested(t, "1h")
	links := []string{fixture.site + "/a"}
	_, err := fixture.instance.TestServer("tested alone", links, time.Time{})
	require.NoError(t, err)
	fixture.tell("/a", "/b")
	manager := service.FromContext[pause.Manager](fixture.instance.ctx)
	manager.NetworkPause()
	defer manager.NetworkWake()
	for _, tag := range []string{"tested one", "tested alone"} {
		tested, err := fixture.instance.TestServer(tag, links, time.Time{})
		require.NoError(t, err)
		require.Equal(t, TestLeft, tested.End, tag)
		state := outboundState(t, fixture.instance, tag)
		require.NotZero(t, state.Delay, tag)
		require.True(t, state.Failed.IsZero(), tag)
		require.True(t, state.NoNetwork, tag)
	}
}

func TestTestServerOfNothingToTest(t *testing.T) {
	fixture := newTested(t, "1h")
	tested, err := fixture.instance.TestServer("block", []string{fixture.site + "/a"}, time.Time{})
	require.NoError(t, err)
	require.Equal(t, ServerTest{Tag: "block", End: TestLeft}, tested)
	_, err = fixture.instance.TestServer("no such", nil, time.Time{})
	require.ErrorIs(t, err, ErrNoOutbound)
	require.NoError(t, fixture.instance.Close(10*time.Second))
	_, err = fixture.instance.TestServer("tested one", nil, time.Time{})
	require.ErrorIs(t, err, ErrClosed)
}

// One round nobody asked for when a server of a group at rest turned silent in a test, and with repeat
// one an interval while none of them answers.
func TestExtraRound(t *testing.T) {
	fixture := newTested(t, "2s")
	extra := func(repeat bool) bool { return fixture.instance.ExtraRound("tested-urltest-out", repeat) }
	time.Sleep(2100 * time.Millisecond)
	require.False(t, extra(true), "every server answered")
	require.NoError(t, storeDead(fixture))
	require.True(t, extra(false), "a server turned silent")
	require.False(t, extra(false))
	require.Eventually(t, func() bool { return len(fixture.requests()) >= 4 }, 20*time.Second, 20*time.Millisecond, "a round asks both servers")
	require.Eventually(t, func() bool {
		return !outboundState(t, fixture.instance, "tested two").Failed.IsZero()
	}, 20*time.Second, 20*time.Millisecond)
	time.Sleep(2100 * time.Millisecond)
	require.False(t, extra(false), "the one round was made")
	require.Eventually(t, func() bool { return extra(true) }, 10*time.Second, 100*time.Millisecond, "none answers")

	for _, tag := range []string{"tested-out", "tested one", "no such"} {
		require.False(t, fixture.instance.ExtraRound(tag, true), tag)
	}
	require.NoError(t, fixture.instance.Close(10*time.Second))
	require.False(t, extra(true))
}

// storeDead has the server the group uses fail a test.
func storeDead(fixture *testedFixture) error {
	fixture.tell("/a", "/b")
	tested, err := fixture.instance.TestServer("tested one", nil, time.Time{})
	if err == nil && tested.End != TestFailed {
		err = fmt.Errorf("the end of the test is %d", tested.End)
	}
	fixture.tell("/a", "/b")
	return err
}

// Who finds that a failure tells nothing of a server gives it back the result it had, with its time, and
// the group goes to it again. Not over a newer result, nor of a server that had none, nor of one the rounds
// test.
func TestGiveBack(t *testing.T) {
	fixture := newTested(t, "1h")
	require.NoError(t, fixture.instance.Choose("tested-out", "tested-urltest-out"))
	other := outboundState(t, fixture.instance, "tested two")
	history.storage.StoreURLTestHistory("tested two", &adapter.URLTestHistory{Time: other.Passed, Delay: 60000})
	history.storage.StoreUDPResult("tested one", urltest.UDPResult{At: other.Passed, Passed: true})
	before := outboundState(t, fixture.instance, "tested one")
	require.False(t, fixture.instance.GiveBack("tested one", before), "it did not fail")
	require.NoError(t, storeDead(fixture))
	require.Equal(t, "tested two", outboundState(t, fixture.instance, "tested-urltest-out").Now)
	dead := outboundState(t, fixture.instance, "tested one")
	require.False(t, fixture.instance.GiveBack("tested one", dead), "it had none")
	require.True(t, fixture.instance.GiveBack("tested one", before))
	require.Equal(t, before, outboundState(t, fixture.instance, "tested one"))
	require.Eventually(t, func() bool { return outboundState(t, fixture.instance, "tested-urltest-out").Now == "tested one" }, 5*time.Second, 5*time.Millisecond)
	require.Empty(t, fixture.requests(), "nothing is tested for it")
	require.False(t, fixture.instance.GiveBack("no such", before))

	// a connection through the URL test starts its rounds
	require.NoError(t, storeDead(fixture))
	conn, err := fixture.instance.Dial(context.Background(), "tested-out", strings.TrimPrefix(fixture.site, "http://"))
	require.NoError(t, err)
	defer conn.Close()
	require.False(t, fixture.instance.GiveBack("tested one", before))
	require.NoError(t, fixture.instance.Close(10*time.Second))
	require.False(t, fixture.instance.GiveBack("tested one", before))
}

// A hot swap gave the tag to another server since: its failure is its own, and the old result is not for it.
func TestGiveBackAfterASwap(t *testing.T) {
	fixture := newTested(t, "1h")
	_, err := fixture.instance.TestServer("tested alone", []string{fixture.site + "/a"}, time.Time{})
	require.NoError(t, err)
	before := outboundState(t, fixture.instance, "tested alone")
	require.NotZero(t, before.Delay)
	after := fixture.configuration(9, "1h", true)
	var configuration struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal([]byte(after), &configuration))
	_, err = fixture.instance.Swap([]byte(after), Swap{Put: []json.RawMessage{configuration.Outbounds[4], configuration.Outbounds[7]}}, 0)
	require.NoError(t, err)
	fixture.tell("/a")
	tested, err := fixture.instance.TestServer("tested alone", []string{fixture.site + "/a"}, time.Time{})
	require.NoError(t, err)
	require.Equal(t, TestFailed, tested.End)
	require.False(t, fixture.instance.GiveBack("tested alone", before))
	require.Zero(t, outboundState(t, fixture.instance, "tested alone").Delay)
}

// Without a network a round of a rule tests nothing and takes no delay: "Test latency" with the line down
// made "no answer" of every server. A member that passed since the report of no network proves it wrong
// (the routes are in another table), and the round is made; so it is when there is no result to lose.
func TestTestGroupWithoutANetwork(t *testing.T) {
	fixture := newTested(t, "1h")
	delay := outboundState(t, fixture.instance, "tested one").Delay
	require.NotZero(t, delay)
	manager := service.FromContext[pause.Manager](fixture.instance.ctx)
	fixture.tell("/a", "/b")
	manager.NetworkPause()
	delays, err := fixture.instance.TestGroup(context.Background(), "tested-urltest-out", 5*time.Second)
	require.ErrorIs(t, err, ErrNoNetwork)
	require.Empty(t, delays)
	require.Empty(t, fixture.requests())
	for _, tag := range []string{"tested one", "tested two"} {
		state := outboundState(t, fixture.instance, tag)
		require.NotZero(t, state.Delay, tag)
		require.True(t, state.Failed.IsZero(), tag)
	}

	// the network works all the same
	fixture.tell()
	history.storage.StoreURLTestHistory("tested one", &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
	delays, err = fixture.instance.TestGroup(context.Background(), "tested-urltest-out", 10*time.Second)
	require.NoError(t, err)
	require.Len(t, delays, 2)

	// nothing to lose
	manager.NetworkWake()
	for _, tag := range []string{"tested one", "tested two"} {
		history.storage.StoreURLTestFailure(tag, time.Now())
	}
	manager.NetworkPause()
	delays, err = fixture.instance.TestGroup(context.Background(), "tested-urltest-out", 10*time.Second)
	require.NoError(t, err)
	require.Len(t, delays, 2)
}

// Where the routes are in another table the member that passed last may be the one that has just died: the
// round does not wait for the test of it, which takes longer than the page waits for the whole answer. The
// other members were not tested then, and the page had no result at all.
func TestTestGroupWithoutANetworkOfADeadMember(t *testing.T) {
	fixture := newTested(t, "1h")
	service.FromContext[pause.Manager](fixture.instance.ctx).NetworkPause()
	// one request never gets an answer: the first that comes, which is of that member when it is waited for,
	// and of either when the round begins beside it
	var first atomic.Bool
	over := make(chan struct{})
	defer close(over)
	fixture.access.Lock()
	hang := func() {
		if first.CompareAndSwap(false, true) {
			<-over
		}
	}
	fixture.hold["/a"], fixture.hold["/b"] = hang, hang
	fixture.access.Unlock()
	history.storage.StoreURLTestHistory("tested one", &adapter.URLTestHistory{Time: time.Now(), Delay: 7})
	delays, err := fixture.instance.TestGroup(context.Background(), "tested-urltest-out", 5*time.Second)
	require.NoError(t, err)
	require.True(t, first.Load())
	require.NotEmpty(t, delays)
}
