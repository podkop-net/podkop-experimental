package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/btstats"
	"github.com/podkop-net/podkop-experimental/src/backend/logbuf"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"

	"github.com/stretchr/testify/require"
)

// fixed is a Backend of fixed answers that notes what it is asked.
type fixed struct {
	Backend
	access sync.Mutex
	asked  []string
	// empty: every answer is empty
	empty bool
	// block holds Probe until its context ends
	block bool
	// now is the time of the answers
	now time.Time
}

func (f *fixed) note(question string) {
	f.access.Lock()
	defer f.access.Unlock()
	f.asked = append(f.asked, question)
}

// told are the questions asked since the last time it told.
func (f *fixed) told() string {
	f.access.Lock()
	defer f.access.Unlock()
	text := strings.Join(f.asked, "; ")
	f.asked = nil
	return text
}

func (f *fixed) Status() Status {
	f.note("status")
	if f.empty {
		return Status{}
	}
	return Status{Running: true, Since: f.now, Last: Result{OK: true, Message: "applied <1> & \"2\""}, LastAt: time.Date(2026, 11, 24, 12, 0, 0, 123456789, time.FixedZone("MSK", 3*60*60))}
}

func (f *fixed) Facts() Facts {
	f.note("facts")
	if f.empty {
		return Facts{}
	}
	// as the supervisor makes the tags: json.Marshal, the text escaped for HTML
	tags, _ := json.Marshal(map[string]string{"a": "<b> & c"})
	return Facts{ClashAPI: "127.0.0.1:1", ClashSecret: "k&<>", Tags: tags}
}

func (f *fixed) ProviderDNS() []string {
	f.note("provider dns")
	if f.empty {
		return nil
	}
	return []string{"192.0.2.53", "fe80::1%eth1"}
}

func (f *fixed) Request(context.Context) Result {
	f.note("apply")
	return Result{Message: "refused"}
}

func (f *fixed) UpdateLists(context.Context) ListsUpdate {
	f.note("update lists")
	if f.empty {
		return ListsUpdate{}
	}
	return ListsUpdate{OK: true, Lines: []string{}}
}

func (f *fixed) ListStatus(context.Context) []ListState {
	f.note("lists")
	if f.empty {
		return nil
	}
	return []ListState{{Tag: "t", Kind: "remote", URL: "https://l.example/?a=1&b=<2>", LastUpdated: &f.now}}
}

func (f *fixed) RestoreRouting(context.Context) string {
	f.note("restore")
	if f.empty {
		return ""
	}
	return "nothing was missing"
}

func (f *fixed) CheckDataplane() string {
	f.note("check")
	if f.empty {
		return ""
	}
	return "the check is asked for"
}

func (f *fixed) Probe(ctx context.Context, label string, wait time.Duration) ProbeResult {
	f.note("probe " + label + " " + wait.String())
	if f.block {
		<-ctx.Done()
		f.note("probe ended")
		return ProbeResult{DNS: true}
	}
	return ProbeResult{DNS: !f.empty}
}

func (f *fixed) ProbeSelf(context.Context) ProbeResult {
	f.note("probe self")
	return ProbeResult{Connection: !f.empty, Client: "192.168.1.2"}
}

func (f *fixed) Subscriptions(context.Context) []SubscriptionState {
	f.note("subscriptions")
	return f.states()
}

func (f *fixed) states() []SubscriptionState {
	if f.empty {
		return []SubscriptionState{}
	}
	return []SubscriptionState{{Name: "s", Attempts: []Attempt{}, Headers: []string{}, Changed: &f.now, Now: &f.now, Error: "a \u2028 <b>",
		Provider: &subscription.ProviderInfo{Title: "T", Expire: &f.now}, Changes: &subscription.ListChanges{}}}
}

func (f *fixed) UpdateSubscriptions(ctx context.Context, name string) []SubscriptionState {
	deadline, limited := ctx.Deadline()
	f.note("update " + name)
	if limited && time.Until(deadline) <= startWait {
		f.note("no longer than a start")
	}
	return f.states()
}

func (f *fixed) StartLoad(_ context.Context, address string, request ListRequest) LoadJob {
	encoded, _ := json.Marshal(request)
	f.note("load " + address + " " + string(encoded))
	return LoadJob{ID: "1", State: "running"}
}

func (f *fixed) LoadState(_ context.Context, id string) (LoadJob, bool) {
	f.note("state of " + id)
	return LoadJob{ID: id, State: "done", Attempts: []Attempt{}, Preview: &SubscriptionPreview{}}, id == "1"
}

func (f *fixed) CancelLoad(_ context.Context, id string) (LoadJob, bool) {
	f.note("cancel " + id)
	return LoadJob{ID: id, State: "canceled"}, id == "1"
}

func (f *fixed) CheckGroup(_ context.Context, check GroupCheck) GroupPreview {
	encoded, _ := json.Marshal(check)
	f.note("group " + string(encoded))
	if f.empty {
		return GroupPreview{}
	}
	return GroupPreview{Chosen: []string{}, Total: 3, Missing: []string{"m"}}
}

func (f *fixed) BitTorrent() map[string]int64 {
	f.note("counters")
	if f.empty {
		return nil
	}
	return map[string]int64{"b": 2, "a": 1 << 60}
}

func (f *fixed) BitTorrentStats() btstats.Report {
	f.note("stats")
	if f.empty {
		return btstats.Report{Rows: []btstats.Row{}}
	}
	return btstats.Report{Mode: "bypass", Module: map[string]int64{}}
}

func (f *fixed) ResetBitTorrentStats() btstats.Report {
	f.note("reset")
	return btstats.Report{ResetAt: 1}
}

// The outbounds, with nothing running when every answer is empty.
func (f *fixed) Outbounds() (json.RawMessage, bool) {
	f.note("outbounds")
	return json.RawMessage(`{"proxies":{"A & <B>":{"type":"VLESS"}}}`), !f.empty
}

func (f *fixed) Rules(context.Context) RulesState {
	f.note("rules")
	if f.empty {
		return RulesState{Rules: []RuleState{}}
	}
	yes, age := true, 7
	return RulesState{Interval: 60, FreshFor: 75, Uplink: &yes, Tags: json.RawMessage(`{"A & <B>":{"source":"s"}}`), Rules: []RuleState{{Rule: "main", Name: "main", Exit: "servers",
		State: StateAnswers, Now: &RuleNow{Tag: "A & <B>", Kind: "server", Result: ResultAnswer, Delay: 9, Age: &age}, Servers: &ServerCount{All: 1, Answer: 1, Age: &age}}}}
}

func (f *fixed) ServerStates() (map[string]ServerState, bool) {
	f.note("states")
	age := 7
	return map[string]ServerState{"A & <B>": {Result: ResultAnswer, Delay: 42, Age: &age, AtRest: true}}, !f.empty
}

func (f *fixed) TestServer(tag string, wait time.Duration) (ServerTest, bool) {
	f.note("test of " + tag + " " + wait.String())
	if tag == "silent" {
		return ServerTest{Result: TestFailed, Tag: tag, Round: true, Silent: []string{"http://c.example/?a=1&b=<2>"}}, !f.empty
	}
	return ServerTest{Result: TestPassed, Tag: tag, Delay: 42, Asked: "http://c.example/"}, !f.empty
}

func (f *fixed) TestOutbound(tag string, link string, wait time.Duration) (OutboundTest, bool) {
	f.note("test " + tag + " " + link + " " + wait.String())
	if tag == "silent" {
		return OutboundTest{Error: "Timeout"}, !f.empty
	}
	return OutboundTest{Delay: 42}, !f.empty
}

func (f *fixed) TestGroup(_ context.Context, tag string, wait time.Duration) (GroupTest, bool) {
	f.note("round " + tag + " " + wait.String())
	if tag == "busy" {
		return GroupTest{}, !f.empty
	}
	return GroupTest{Delays: map[string]uint16{"A & <B>": 42}}, !f.empty
}

func (f *fixed) Choose(selector string, member string) (Choice, bool) {
	f.note("choose " + selector + " " + member)
	if member == "none" {
		return Choice{Error: ChoiceNoMember}, !f.empty
	}
	return Choice{}, !f.empty
}

// Direct answers what Client answers, as JSON, and asks the backend the same: the commands print
// the same inside the backend and in a program of their own.
func TestDirectAsClient(t *testing.T) {
	type client interface {
		Status() (*Status, error)
		Facts() (*Facts, error)
		ProviderDNS() ([]string, error)
		Logs(uint64) (*LogPage, error)
		Apply() (*Result, error)
		UpdateLists() (*ListsUpdate, error)
		RestoreRouting() (string, error)
		CheckDataplane() (string, error)
		Lists() ([]ListState, error)
		Probe(string, time.Duration) (*ProbeResult, error)
		ProbeSelf() (*ProbeResult, error)
		BitTorrentStats() (btstats.Report, error)
		ResetBitTorrentStats() (btstats.Report, error)
		BitTorrent() (map[string]int64, error)
		Subscriptions() ([]SubscriptionState, error)
		StartSubscriptionUpdate(string) ([]SubscriptionState, error)
		UpdateSubscriptions(string) ([]SubscriptionState, error)
		StartLoad(string, ListRequest) (*LoadJob, error)
		LoadState(string) (*LoadJob, error)
		CancelLoad(string) (*LoadJob, error)
		CheckGroup(GroupCheck, time.Duration) (*GroupPreview, error)
		Outbounds(time.Duration) (json.RawMessage, error)
		ServerStates() (map[string]ServerState, error)
		TestServer(string, time.Duration, time.Duration) (*ServerTest, error)
		TestOutbound(string, string, time.Duration, time.Duration) (*OutboundTest, error)
		TestGroup(string, time.Duration, time.Duration) (*GroupTest, error)
		Choose(string, string) (*Choice, error)
		Rules() (*RulesState, error)
	}
	request := ListRequest{Preset: "custom", UserAgent: "A & <B>", Headers: []string{"X: 1"}}
	questions := map[string]func(c client) (any, error){
		"Status":                  func(c client) (any, error) { return c.Status() },
		"Facts":                   func(c client) (any, error) { return c.Facts() },
		"ProviderDNS":             func(c client) (any, error) { return c.ProviderDNS() },
		"Logs 0":                  func(c client) (any, error) { return c.Logs(0) },
		"Logs 1":                  func(c client) (any, error) { return c.Logs(1) },
		"Logs 2":                  func(c client) (any, error) { return c.Logs(2) },
		"Apply":                   func(c client) (any, error) { return c.Apply() },
		"UpdateLists":             func(c client) (any, error) { return c.UpdateLists() },
		"RestoreRouting":          func(c client) (any, error) { return c.RestoreRouting() },
		"CheckDataplane":          func(c client) (any, error) { return c.CheckDataplane() },
		"Lists":                   func(c client) (any, error) { return c.Lists() },
		"Probe":                   func(c client) (any, error) { return c.Probe("0a1b2c3d4e5f", 1500*time.Millisecond) },
		"Probe at once":           func(c client) (any, error) { return c.Probe("0a1b2c3d4e5f", 0) },
		"Probe of no time":        func(c client) (any, error) { return c.Probe("0a1b2c3d4e5f", -time.Minute) },
		"ProbeSelf":               func(c client) (any, error) { return c.ProbeSelf() },
		"BitTorrentStats":         func(c client) (any, error) { return c.BitTorrentStats() },
		"ResetBitTorrentStats":    func(c client) (any, error) { return c.ResetBitTorrentStats() },
		"BitTorrent":              func(c client) (any, error) { return c.BitTorrent() },
		"Subscriptions":           func(c client) (any, error) { return c.Subscriptions() },
		"StartSubscriptionUpdate": func(c client) (any, error) { return c.StartSubscriptionUpdate("s & 1") },
		"UpdateSubscriptions":     func(c client) (any, error) { return c.UpdateSubscriptions("") },
		"StartLoad":               func(c client) (any, error) { return c.StartLoad("https://s.example/?a=<1>&b", request) },
		"LoadState":               func(c client) (any, error) { return c.LoadState("1") },
		"LoadState unknown":       func(c client) (any, error) { return c.LoadState("2") },
		"CancelLoad":              func(c client) (any, error) { return c.CancelLoad("1") },
		"CancelLoad unknown":      func(c client) (any, error) { return c.CancelLoad("2&3") },
		"CheckGroup": func(c client) (any, error) {
			return c.CheckGroup(GroupCheck{Subscriptions: []string{"s"}, Requests: map[string]ListRequest{"s": request}}, time.Minute)
		},
		"CheckGroup of nothing": func(c client) (any, error) { return c.CheckGroup(GroupCheck{}, time.Minute) },
		"Outbounds":             func(c client) (any, error) { return c.Outbounds(time.Minute) },
		"ServerStates":          func(c client) (any, error) { return c.ServerStates() },
		"TestServer":            func(c client) (any, error) { return c.TestServer("A & <B>", 1500*time.Millisecond, time.Minute) },
		"TestServer silent":     func(c client) (any, error) { return c.TestServer("silent", time.Second, time.Minute) },
		"TestOutbound": func(c client) (any, error) {
			return c.TestOutbound("A & <B>", "http://c.example/?a=1&b=<2>", 1500*time.Millisecond, time.Minute)
		},
		"TestOutbound silent": func(c client) (any, error) { return c.TestOutbound("silent", "", time.Second, time.Minute) },
		"TestGroup":           func(c client) (any, error) { return c.TestGroup("A & <B>", time.Second, time.Minute) },
		"TestGroup busy":      func(c client) (any, error) { return c.TestGroup("busy", time.Second, time.Minute) },
		"Choose":              func(c client) (any, error) { return c.Choose("main-out", "A & <B>") },
		"Rules":               func(c client) (any, error) { return c.Rules() },
		"Choose none":         func(c client) (any, error) { return c.Choose("main-out", "none") },
	}
	logs := logbuf.New(1 << 12)
	logs.Write("backend", "info", "one <1>")
	logs.Write("sing-box", "error", "two \xff\xfe")
	backend := &fixed{now: time.Now()}
	path := filepath.Join(t.TempDir(), "ctl.sock")
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, path, backend, logs) }()
	// the socket file is there from bind on, a connection is taken only after listen: one that
	// comes in between is refused, so the wait is for a connection, not for the file
	require.Eventually(t, func() bool {
		conn, err := net.Dial("unix", path)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)
	for _, empty := range []bool{false, true} {
		backend.empty = empty
		for name, question := range questions {
			want, wantErr := question(Client{Path: path})
			wantAsked := backend.told()
			got, gotErr := question(Direct{Backend: backend, Log: logs})
			require.Equal(t, wantErr != nil, gotErr != nil, "%s (empty %v): Client %v, Direct %v", name, empty, wantErr, gotErr)
			require.Equal(t, encode(t, want), encode(t, got), "%s (empty %v)", name, empty)
			require.Equal(t, wantAsked, backend.told(), "%s (empty %v)", name, empty)
		}
	}
	// both tell the version of the protocol
	status, err := Direct{Backend: backend}.Status()
	require.NoError(t, err)
	require.Equal(t, ProtocolVersion, status.Protocol)
	cancel()
	require.NoError(t, <-served)
}

func encode(t *testing.T, value any) string {
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return string(encoded)
}

// An answer is waited for as long as Client waits, and no longer than its context: the backend is
// told that no one waits for it, and what it answers then is none.
func TestDirectWaits(t *testing.T) {
	backend := &fixed{block: true}
	// the time of the question: probeSlack longer than its wait
	started := time.Now()
	result, err := Direct{Backend: backend}.Probe("0a1b2c3d4e5f", 100*time.Millisecond-probeSlack)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, result)
	require.Less(t, time.Since(started), probeSlack)
	require.Eventually(t, func() bool { return strings.HasSuffix(backend.told(), "probe ended") }, 5*time.Second, 10*time.Millisecond)
	// the time is up, whether the backend answers or not
	for range 20 {
		answer, err := ask(Direct{}, time.Millisecond, func(ctx context.Context) (int, error) { <-ctx.Done(); return 1, nil })
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Zero(t, answer)
	}
	// the end of what the question is asked for
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = Direct{Backend: backend, Context: ctx}.Probe("0a1b2c3d4e5f", 0)
	require.ErrorIs(t, err, context.Canceled)
}

// A fault of the backend is an error, as it is for Client: it does not end the backend.
func TestDirectSurvives(t *testing.T) {
	_, err := ask(Direct{}, time.Minute, func(context.Context) (int, error) { panic("a fault") })
	require.ErrorContains(t, err, "a fault")
	_, err = ask(Direct{}, time.Minute, func(context.Context) (int, error) { panic(errors.New("a fault")) })
	require.ErrorContains(t, err, "a fault")
	// no Backend at all
	_, err = Direct{}.Status()
	require.Error(t, err)
}
