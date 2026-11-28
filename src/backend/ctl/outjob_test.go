package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/diag"
	"github.com/podkop-net/podkop-experimental/src/backend/logbuf"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/stretchr/testify/require"
)

// The start of the process is read from /proc/self/stat, whose name may hold spaces and
// parentheses, against the uptime of the system.
func TestStartedAt(t *testing.T) {
	t.Parallel()
	stat := []byte("1234 (pod kop) (x)) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 7 0 5000 30000000 2000\n")
	ago, ok := startedAt(stat, []byte("62.50 100.00\n"))
	require.True(t, ok)
	require.Equal(t, 12500*time.Millisecond, ago, "62.5 s of uptime, started at 5000 ticks (50 s)")
	_, ok = startedAt([]byte("1234 (x"), []byte("62.50 1\n"))
	require.False(t, ok)
	_, ok = startedAt([]byte("1234 (x) S 1"), []byte("62.50 1\n"))
	require.False(t, ok, "too few fields")
	started := processStarted()
	require.False(t, started.After(time.Now()))
	require.Less(t, time.Since(started), time.Hour, "this test started within the hour")
}

func twoRules(names ...string) *model.Config {
	config := &model.Config{Sources: []model.Source{{Name: "src", Type: "links", Links: []string{"vless://x"}}}}
	for _, name := range names {
		config.Sections = append(config.Sections, model.Section{Name: name, Enabled: true, Servers: []model.Member{{Source: "src"}}})
	}
	return config
}

// A run tells each test as it ends: one that has not ended is told by its waiting line, in its
// place.
func TestOutboundRunTellsWhatHasNotEnded(t *testing.T) {
	t.Parallel()
	clash := &fakeClash{proxies: map[string]map[string]any{"fast-out": {"type": "Socks"}, "slow-out": {"type": "Socks"}},
		holds: map[string]time.Duration{"slow-out": 2 * time.Second}}
	run := startOutbounds(clash.caller(t), twoRules("fast", "slow"), checkLinks, time.Now().Add(10*time.Second), true)
	var state outboundState
	require.Eventually(t, func() bool {
		state = run.state()
		return len(state.Items) == 2 && state.Items[0].Line != state.Items[0].Waiting
	}, 5*time.Second, 10*time.Millisecond)
	waiting := "⏳ slow: not tested in time, its test goes on in the background"
	require.Equal(t, outboundState{Planned: true, Pending: 1,
		Items: []outboundItem{{Waiting: "⏳ fast: not tested in time, its test goes on in the background", Line: "✅ fast: 120 ms"}, {Waiting: waiting, Line: waiting}},
		Lines: []string{"✅ fast: 120 ms", waiting}}, state)
	<-run.done
	state = run.state()
	require.True(t, state.Done)
	require.Zero(t, state.Pending)
	require.Equal(t, []string{"✅ fast: 120 ms", "✅ slow: 120 ms"}, state.Lines)
	require.Equal(t, "⏳ slow: not tested in time", waitingLine("slow", false), "a run of the program itself says no more")
}

// The report names the job of the tests that had not ended, and tells a job the Clash API has not
// answered yet.
func TestOutboundReport(t *testing.T) {
	t.Parallel()
	check := outboundCheck{ID: "0123456789ab", outboundState: outboundState{Planned: true, Pending: 1,
		Items: []outboundItem{{Line: "✅ a: 1 ms"}, {Line: "⏳ b: not tested in time, its test goes on in the background"}},
		Lines: []string{"✅ a: 1 ms", "⏳ b: not tested in time, its test goes on in the background", "⛔ c: its sources name no server now, and its connections are refused"}}}
	require.Equal(t, []string{"✅ a: 1 ms", "⏳ b: not tested in time, its test goes on in the background", "⛔ c: its sources name no server now, and its connections are refused",
		"⏳ 1 of 2 not tested in time: their tests go on in the background (podkop outbound_check_state 0123456789ab)"}, outboundReport(check))
	check.Pending = 0
	require.Equal(t, check.Lines, outboundReport(check))
	require.Equal(t, []string{"⏳ The outbounds were not tested in time: the Clash API of podkop has not told them yet; their tests go on in the background (podkop outbound_check_state 0123456789ab)"},
		outboundReport(outboundCheck{ID: "0123456789ab"}))
}

// runnerBackend is a backend that answers the commands of the backend itself, as the daemon does.
type runnerBackend struct {
	*backend
	run func(command string, params []string) (api.RunResult, bool)
}

func (r *runnerBackend) RunCommand(command string, params []string) (api.RunResult, bool) {
	return r.run(command, params)
}

const jobSettings = `config settings 'settings'
	option config_version '2'

config source 'own'
	option type 'links'
	list link 'vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.10:443?type=tcp&security=tls&sni=a.example#A'

config section 'main'
	option label 'Main'

config member
	option section 'main'
	option role 'server'
	option source 'own'
`

// The global check takes what has ended by its deadline from a job of the backend and names the
// job; the test that had not ended goes on there and comes to its line.
func TestOutboundsByHandsOnWhatHasNotEnded(t *testing.T) {
	t.Parallel()
	clash := &fakeClash{proxies: map[string]map[string]any{"Main-out": {"type": "Socks"}, "direct-out": {"type": "Direct"}},
		holds: map[string]time.Duration{"Main-out": 2 * time.Second}}
	settings := filepath.Join(t.TempDir(), "podkop")
	require.NoError(t, os.WriteFile(settings, []byte(jobSettings), 0o600))
	env := Environment{Paths: diag.Paths{Settings: settings}}
	running := &runnerBackend{backend: &backend{status: api.Status{Running: true}, facts: api.Facts{ClashAPI: clash.serve(t)}}}
	running.run = InProcess(env, api.Direct{Backend: running}, Methods)
	env.Socket = serve(t, running, logbuf.New(1<<12))
	call := &Call{Name: "global_check", Context: context.Background(), methods: Methods, env: env, client: api.Client{Path: env.Socket}}
	started := time.Now()
	lines := call.outboundsBy(call.config(), started.Add(800*time.Millisecond))
	require.Less(t, time.Since(started), 1500*time.Millisecond, "the lines come by the deadline")
	require.Len(t, lines, 3, "%q", lines)
	require.Equal(t, "⏳ Main: not tested in time, its test goes on in the background", lines[0])
	require.True(t, strings.HasPrefix(lines[1], "✅ direct (without a proxy): 120 ms"), lines[1])
	found := regexp.MustCompile(`^⏳ 1 of 2 not tested in time: their tests go on in the background \(podkop outbound_check_state ([0-9a-f]{12})\)$`).FindStringSubmatch(lines[2])
	require.NotNil(t, found, lines[2])
	// the page asks the backend itself (run on ubus), as here
	var check outboundCheck
	require.Eventually(t, func() bool {
		result, known := running.RunCommand("outbound_check_state", []string{found[1]})
		require.True(t, known)
		require.Zero(t, result.Code, result.Stderr)
		require.NoError(t, json.Unmarshal([]byte(result.Stdout), &check))
		return check.Done
	}, 5*time.Second, 50*time.Millisecond)
	require.Equal(t, []outboundItem{{Waiting: lines[0], Line: "✅ Main: 120 ms"}, {Waiting: "⏳ direct (without a proxy): not tested in time, its test goes on in the background", Line: lines[1]}}, check.Items)
	require.Positive(t, check.LeftMS)
	// from a shell the program asks the backend, where the job is
	var output, errorOutput strings.Builder
	require.Zero(t, Run(env, []string{"outbound_check_state", found[1]}, &output, &errorOutput), errorOutput.String())
	var asked outboundCheck
	require.NoError(t, json.Unmarshal([]byte(output.String()), &asked))
	require.Equal(t, check.Items, asked.Items)
	output.Reset()
	require.Equal(t, 1, Run(env, []string{"outbound_check_state", "000000000000"}, &output, &errorOutput))
	require.Contains(t, errorOutput.String(), "no such check")
	result, _ := running.RunCommand("outbound_check_state", []string{"000000000000"})
	require.Equal(t, 1, result.Code)
	require.Contains(t, result.Stderr, "no such check")
	_, known := running.RunCommand("global_check", nil)
	require.False(t, known, "the global check is a program of its own")
}

// A backend that does not answer the commands itself (one older than the program): the program
// tests by its deadline, as before, and names no job.
func TestOutboundsByWithoutAJobOfTheBackend(t *testing.T) {
	t.Parallel()
	clash := &fakeClash{proxies: map[string]map[string]any{"Main-out": {"type": "Socks"}}}
	settings := filepath.Join(t.TempDir(), "podkop")
	require.NoError(t, os.WriteFile(settings, []byte(jobSettings), 0o600))
	env := Environment{Paths: diag.Paths{Settings: settings}}
	env.Socket = serve(t, &backend{status: api.Status{Running: true}, facts: api.Facts{ClashAPI: clash.serve(t)}}, logbuf.New(1<<12))
	call := &Call{Name: "global_check", Context: context.Background(), methods: Methods, env: env, client: api.Client{Path: env.Socket}}
	require.Equal(t, []string{"✅ Main: 120 ms"}, call.outboundsBy(call.config(), time.Now().Add(5*time.Second)))
}

// What the check asks besides the outbounds is not waited for past the deadline either: the
// router's own probe and the server choice.
func TestCheckPartsByTheDeadline(t *testing.T) {
	t.Parallel()
	works, answered, late := probeBy(time.Now().Add(50*time.Millisecond), func() (bool, bool) {
		time.Sleep(2 * time.Second)
		return true, true
	})
	require.Equal(t, []bool{false, false, true}, []bool{works, answered, late})
	works, answered, late = probeBy(time.Now().Add(time.Second), func() (bool, bool) { return true, true })
	require.Equal(t, []bool{true, true, false}, []bool{works, answered, late})
	clash := &fakeClash{proxies: map[string]map[string]any{"av-out": {"type": "Selector", "now": "av-urltest-out"}}}
	config := twoRules("av")
	config.Sections[0].Choice = model.ChoiceLoss
	require.Equal(t, []string{"⏳ The server choice was not read in time"}, choiceLinesBy(clash.caller(t), config, time.Now().Add(-time.Second)))
}
