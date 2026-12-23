package ctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"

	"github.com/stretchr/testify/require"
)

// The URLs of a test of one outbound are the check URLs, in their order, those of plain HTTP too:
// the engine tests with the URL it is given (its Clash API tested www.gstatic.com in place of an
// http:// one).
func TestOneOffURLs(t *testing.T) {
	require.Equal(t, model.DefaultTestingURLs, oneOffURLs(model.DefaultTestingURLs))
	require.Equal(t, []string{"http://a.example/x", "https://b.example/y", "https://d.example/z"},
		oneOffURLs([]string{"http://a.example/x", "https://b.example/y", " https://b.example/y ", "ftp://c.example/", "https://d.example/z"}))
	require.Equal(t, []string{"http://a.example/x"}, oneOffURLs([]string{"http://a.example/x"}))
	require.Equal(t, []string{engineDefaultURL}, oneOffURLs([]string{"ftp://c.example/", "a.example"}))
	require.Equal(t, []string{engineDefaultURL}, oneOffURLs(nil))
}

// The check URLs are those of the configuration that runs, which the rounds use; without one, or
// without a URL test in it, those of the settings. The URL test of a rule with check URLs of its
// own is not one of the settings, wherever it stands (the stand of 2026-12-20: a rule's own
// http:// URL came first, and every other server was tested with the engine's default), nor is an
// outbound JSON that is a URL test, told by the tags of the configuration.
func TestCheckURLs(t *testing.T) {
	directory := t.TempDir()
	settings := model.Check{TestingURLs: []string{"https://saved.example/1"}}
	require.Equal(t, settings.TestingURLs, checkURLs("", settings, nil, nil))
	require.Equal(t, settings.TestingURLs, checkURLs(directory, settings, nil, nil), "nothing runs")
	write := func(content string) {
		require.NoError(t, os.WriteFile(filepath.Join(directory, api.RunningConfig), []byte(content), 0o600))
	}
	write(`{"outbounds":[{"type":"selector","tag":"main-out"},{"type":"urltest","tag":"main-urltest-out","urls":["https://running.example/1","https://running.example/2"]}]}`)
	require.Equal(t, []string{"https://running.example/1", "https://running.example/2"}, checkURLs(directory, settings, nil, nil))
	write(`{"outbounds":[{"type":"selector","tag":"main-out","outbounds":["s1"]},{"type":"vless","tag":"s1"}]}`)
	require.Equal(t, settings.TestingURLs, checkURLs(directory, settings, nil, nil), "a rule of one server has no URL test")
	own := [][]string{{"http://own.example/x"}, {"https://saved.example/1"}}
	write(`{"outbounds":[{"type":"urltest","tag":"video-urltest-out","urls":["http://own.example/x"]},{"type":"urltest","tag":"main-urltest-out","urls":["https://running.example/1"]}]}`)
	require.Equal(t, []string{"http://own.example/x"}, checkURLs(directory, settings, nil, nil), "without the rules' own lists the first test")
	require.Equal(t, []string{"https://running.example/1"}, checkURLs(directory, settings, own, nil))
	write(`{"outbounds":[{"type":"urltest","tag":"video-urltest-out","urls":["http://own.example/x"]},{"type":"selector","tag":"main-out","outbounds":["s1"]}]}`)
	require.Equal(t, settings.TestingURLs, checkURLs(directory, settings, own, nil), "only a rule's own test runs")
	write(`{"outbounds":[{"type":"urltest","tag":"video-urltest-out","urls":["http://own.example/x","https://more.example/"]}]}`)
	require.Equal(t, []string{"http://own.example/x", "https://more.example/"}, checkURLs(directory, settings, own, nil), "a list that is no rule's own")
	// an outbound JSON that is a URL test of its own comes first: the tags tell the tests of the
	// rules; without them (no daemon answers) any test is taken
	write(`{"outbounds":[{"type":"urltest","tag":"Mine","urls":["https://mine.example/x"]},{"type":"urltest","tag":"main-urltest-out","urls":["https://running.example/1"]}]}`)
	tags := &plan.Tags{Outbounds: map[string]plan.TagOf{"Mine": {Source: "mine"}, "main-urltest-out": {Rule: "main"}}}
	require.Equal(t, []string{"https://running.example/1"}, checkURLs(directory, settings, own, tags))
	require.Equal(t, []string{"https://mine.example/x"}, checkURLs(directory, settings, own, nil))
	write(`{"outbounds":[{"type":"urltest","tag":"Mine","urls":["https://mine.example/x"]}]}`)
	require.Equal(t, settings.TestingURLs, checkURLs(directory, settings, own, tags), "no test of a rule runs")
	write(`{"outbounds":`)
	require.Equal(t, settings.TestingURLs, checkURLs(directory, settings, nil, nil))
	require.Equal(t, model.DefaultTestingURLs, checkURLs(directory, model.Check{}, nil, nil), "settings that cannot be read")
}

// The own check URLs of the rules are those the plan gives their URL tests: a rule without any,
// or with none that can be used, has none.
func TestOwnCheckURLs(t *testing.T) {
	config := &model.Config{Sections: []model.Section{
		{Name: "video", CheckURLs: []string{"http://video.example/x", "ftp://video.example/y", "https://video.example/z"}},
		{Name: "plain"},
		{Name: "bad", CheckURLs: []string{"video.example"}},
		{Name: "site", CheckURLs: []string{"https://site.example/"}},
	}}
	require.Equal(t, [][]string{{"http://video.example/x", "https://video.example/z"}, {"https://site.example/"}}, ownCheckURLs(config))
	require.Empty(t, ownCheckURLs(&model.Config{}))
}

// shortWaits makes the waits of a test of one outbound those of a test.
func shortWaits(t *testing.T, budget time.Duration) {
	t.Helper()
	saved := oneOffBudget
	oneOffBudget = budget
	t.Cleanup(func() { oneOffBudget = saved })
}

// latencyOf runs get_proxy_latency against the fake and reads what it printed.
func latencyOf(t *testing.T, fake *fakeClash, tag string) (oneOff, int) {
	t.Helper()
	output, status := run(Environment{Socket: fake.caller(t).client.(api.Client).Path}, "clash_api", "get_proxy_latency", tag, "5000")
	var answer oneOff
	if status == 0 {
		require.NoError(t, json.Unmarshal([]byte(output), &answer), output)
	}
	return answer, status
}

// A server is tested by the engine, as its URL test does: the command names no URL, and tells how the
// test ended, of which server, and whether a round of the rule was begun.
func TestProxyLatencyOfAServer(t *testing.T) {
	const first, second = "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"
	for answer, want := range map[string]oneOff{
		`{"result":"passed","tag":"s1","delay":120}`:                                                    {Result: "passed", Tag: "s1", Delay: 120},
		`{"result":"passed","tag":"s1","delay":48,"asked":"` + second + `","silent":["` + first + `"]}`: {Result: "passed", Tag: "s1", Delay: 48, URLs: []string{second}, Silent: []string{first}},
		`{"result":"failed","tag":"s1"}`:                                                                {Result: "failed", Tag: "s1", Message: "no answer"},
		`{"result":"failed","tag":"s1","round":true}`:                                                   {Result: "failed", Tag: "s1", Round: true, Message: "no answer"},
		`{"result":"not_finished","tag":"s1"}`:                                                          {Result: "not_finished", Tag: "s1", Message: "no answer within 12 s, the test goes on"},
		`{"result":"not_tested","tag":"s1"}`:                                                            {Result: "not_tested", Tag: "s1", Message: "the router has no internet connection"},
		`{"result":"unknown"}`:                                                                          {Result: "unknown", Message: "there is no such server"},
		// what the tag of a rule stands for when nothing of it answers and its fallback is Block: that is not
		// the network
		`{"result":"not_tested","tag":"block"}`:              {Result: "not_tested", Tag: "block", Message: "the rule is on Block: its connections are refused"},
		`{"result":"not_tested","tag":"block","round":true}`: {Result: "not_tested", Tag: "block", Round: true, Message: "the rule is on Block: its connections are refused; its servers are being tested again"},
	} {
		fake := &fakeClash{proxies: map[string]map[string]any{"main-out": {"type": "Selector", "now": "s1", "all": []string{"s1"}}}, answers: map[string]string{"main-out": answer}}
		got, status := latencyOf(t, fake, "main-out")
		require.Zero(t, status, answer)
		require.Equal(t, want, got, answer)
		require.Len(t, fake.tests(), 1)
		fields := strings.Fields(fake.tests()[0])
		require.Equal(t, []string{"main-out", "server"}, fields[:2], "no URL of the command's own")
		wait, err := strconv.Atoi(fields[2])
		require.NoError(t, err)
		require.InDelta(t, oneOffBudget.Milliseconds(), wait, 1000, "not the wait of the command line: a server that is silent takes longer")
	}
}

// A test that takes longer than the page waits is told so, and is not one that failed.
func TestProxyLatencyKeepsWithinTheBudget(t *testing.T) {
	shortWaits(t, 600*time.Millisecond)
	fake := &fakeClash{proxies: map[string]map[string]any{"s1": {"type": "VLESS"}}, failing: []string{"s1"}, hold: 1500 * time.Millisecond}
	start := time.Now()
	answer, status := latencyOf(t, fake, "s1")
	require.Less(t, time.Since(start), 1400*time.Millisecond)
	require.Zero(t, status)
	require.Equal(t, oneOff{Result: "not_finished", Tag: "s1", Message: "no answer within 1 s, the test goes on"}, answer)

	// no backend: no answer at all
	output, status := run(Environment{Socket: filepath.Join(t.TempDir(), "none.sock")}, "clash_api", "get_proxy_latency", "s1", "5000")
	require.Equal(t, 1, status)
	require.Empty(t, output)
}

// What goes without a proxy is tested with all the check URLs at once: the median of those that
// answered, and those that did not named.
func TestProxyLatencyOfDirect(t *testing.T) {
	direct := map[string]map[string]any{"direct-out": {"type": "Direct"}}
	delays := map[string]int{
		"direct-out www.gstatic.com":          50,
		"direct-out cp.cloudflare.com":        30,
		"direct-out captive.apple.com":        40,
		"direct-out detectportal.firefox.com": 90,
		"direct-out www.apple.com":            20,
	}

	fake := &fakeClash{proxies: direct, delays: delays, hold: 300 * time.Millisecond}
	answer, _ := latencyOf(t, fake, "direct-out")
	require.Equal(t, oneOff{Result: "passed", Delay: 40, URLs: model.DefaultTestingURLs}, answer)
	require.Equal(t, 5, fake.mostBusy, "at once")

	fake = &fakeClash{proxies: direct, delays: delays, failing: []string{"direct-out www.gstatic.com"}}
	answer, _ = latencyOf(t, fake, "direct-out")
	require.Equal(t, 35, answer.Delay, "the mean of the middle two, 30 and 40")
	require.Equal(t, []string{"https://www.gstatic.com/generate_204"}, answer.Silent)
	require.Len(t, answer.URLs, 4)

	fake = &fakeClash{proxies: direct, failing: []string{"direct-out"}}
	answer, status := latencyOf(t, fake, "direct-out")
	require.Zero(t, status)
	require.Equal(t, oneOff{Result: "failed", Message: "An error occurred in the delay test", Silent: model.DefaultTestingURLs}, answer)
	require.Len(t, fake.tests(), 5)
}

// The test of a rule's group is a round of the rule's URL test, not a test of the selector with
// the one-offs of every server besides; a selector without a URL test has its server tested alone.
func TestGroupLatency(t *testing.T) {
	proxies := map[string]map[string]any{
		"main-out":            {"type": "Selector", "now": "main-urltest-out", "all": []string{"main-urltest-out", "a", "b", "c", "d"}},
		"main-urltest-out":    {"type": "URLTest", "now": "a", "all": []string{"a", "b", "main-fallback-1-out"}, "fallbacks": []string{"main-fallback-1-out"}},
		"main-fallback-1-out": {"type": "URLTest", "now": "c", "all": []string{"c", "d"}},
		"busy-out":            {"type": "Selector", "now": "busy-urltest-out", "all": []string{"busy-urltest-out", "a"}},
		"busy-urltest-out":    {"type": "URLTest", "now": "a", "all": []string{"a"}},
		"one-out":             {"type": "Selector", "now": "s1", "all": []string{"s1"}},
		"none-out":            {"type": "Selector", "now": "block", "all": []string{"block"}},
		"wan-out":             {"type": "Selector", "now": "src4", "all": []string{"src4"}},
		"plain-out":           {"type": "Selector", "now": "direct-out", "all": []string{"direct-out"}},
		"block":               {"type": "Reject"},
		"direct-out":          {"type": "Direct"},
		"src4":                {"type": "Direct"},
		"a":                   {"type": "VLESS"},
		"b":                   {"type": "VLESS"},
		"c":                   {"type": "VLESS"},
		"d":                   {"type": "VLESS"},
		"s1":                  {"type": "Trojan"},
	}
	groups := map[string]string{"main-urltest-out": `{"a": 100, "c": 90, "main-fallback-1-out": 90}`}
	latency := func(fake *fakeClash, tag string) (map[string]int, []string, int) {
		output, status := run(Environment{Socket: fake.caller(t).client.(api.Client).Path}, "clash_api", "get_group_latency", tag, "12000")
		delays := map[string]int{}
		if status == 0 {
			require.NoError(t, json.Unmarshal([]byte(output), &delays), output)
		}
		return delays, fake.tests(), status
	}

	delays, tests, status := latency(&fakeClash{proxies: proxies, groups: groups}, "main-out")
	require.Zero(t, status)
	require.Equal(t, map[string]int{"a": 100, "c": 90, "main-fallback-1-out": 90}, delays)
	require.Len(t, tests, 1)
	fields := strings.Fields(tests[0])
	require.Equal(t, []string{"group", "main-urltest-out"}, fields[:2])
	timeout, err := strconv.Atoi(fields[2])
	require.NoError(t, err)
	require.LessOrEqual(t, timeout, 12000)
	require.Greater(t, timeout, 11000, "the round gets the wait of the page")

	// a URL test is asked itself; one in a round of its own answers nothing
	delays, tests, _ = latency(&fakeClash{proxies: proxies, groups: groups}, "main-urltest-out")
	require.Contains(t, delays, "a")
	require.Len(t, tests, 1)
	delays, tests, status = latency(&fakeClash{proxies: proxies, groups: groups}, "busy-out")
	require.Zero(t, status)
	require.Empty(t, delays)
	require.True(t, strings.HasPrefix(tests[0], "group busy-urltest-out "), tests[0])

	// without a network no server is tested, and that is no silence of them
	offline := &fakeClash{proxies: proxies, groups: map[string]string{"main-urltest-out": `{"not_tested":true}`}}
	output, status := run(Environment{Socket: offline.caller(t).client.(api.Client).Path}, "clash_api", "get_group_latency", "main-out", "12000")
	require.Zero(t, status)
	require.JSONEq(t, `{"result":"not_tested","message":"the router has no internet connection"}`, output)

	// one server: alone, by the test the engine makes of it; 0 when it does not answer, and nothing when
	// that is not known yet, or it was not tested
	delays, tests, _ = latency(&fakeClash{proxies: proxies}, "one-out")
	require.Equal(t, map[string]int{"s1": 120}, delays)
	require.Len(t, tests, 1)
	require.True(t, strings.HasPrefix(tests[0], "s1 server "), tests[0])
	delays, tests, _ = latency(&fakeClash{proxies: proxies, failing: []string{"s1"}}, "one-out")
	require.Equal(t, map[string]int{"s1": 0}, delays)
	require.Len(t, tests, 1)
	for _, result := range []string{"not_finished", "not_tested", "unknown"} {
		delays, _, status = latency(&fakeClash{proxies: proxies, answers: map[string]string{"s1": `{"result":"` + result + `"}`}}, "one-out")
		require.Zero(t, status)
		require.Empty(t, delays, result)
	}
	// a block is not tested
	delays, tests, status = latency(&fakeClash{proxies: proxies}, "none-out")
	require.Zero(t, status)
	require.Empty(t, delays)
	require.Empty(t, tests)
	// an interface source is a direct outbound of its own: tested as a server (0.8.21-0.8.23 left
	// it out, and its tile never got a delay); the outbound without a proxy is not
	delays, tests, status = latency(&fakeClash{proxies: proxies}, "wan-out")
	require.Zero(t, status)
	require.Equal(t, map[string]int{"src4": 120}, delays)
	require.Len(t, tests, 1)
	require.True(t, strings.HasPrefix(tests[0], "src4 server "), tests[0])
	delays, tests, status = latency(&fakeClash{proxies: proxies}, "plain-out")
	require.Zero(t, status)
	require.Empty(t, delays)
	require.Empty(t, tests)
}

// The line of what goes without a proxy in the global check: the median of the check URLs, those
// that do not answer named; and that of a server, by the end of its test.
func TestOutboundLinesDirectAndServer(t *testing.T) {
	proxies := map[string]map[string]any{
		"main-out":   {"type": "Socks"},
		"direct-out": {"type": "Direct"},
	}
	config := &model.Config{
		Sources:  []model.Source{{Name: "src", Type: "links", Links: []string{"socks5://m.example:1080"}}},
		Sections: []model.Section{{Name: "main", Enabled: true, Servers: []model.Member{{Source: "src"}}}},
	}
	lines := func(links []string, server string, failing ...string) []string {
		return outboundLines((&fakeClash{proxies: proxies, failing: failing, answers: map[string]string{"main-out": server}}).caller(t), config, links)
	}
	passed := `{"result":"passed","tag":"s1","delay":120}`
	require.Equal(t, []string{
		"✅ main: 120 ms",
		"⚠️ direct (without a proxy): 120 ms, the median of 4 check URLs; no answer without a proxy from www.gstatic.com: the provider may block it",
	}, lines(checkLinks, passed, "direct-out www.gstatic.com"))
	require.Equal(t, "⚠️ direct (without a proxy): 120 ms with www.apple.com; no answer without a proxy from www.gstatic.com, cp.cloudflare.com, captive.apple.com, detectportal.firefox.com: the provider may block them",
		lines(checkLinks, passed, "direct-out www.gstatic.com", "direct-out cp.cloudflare.com", "direct-out captive.apple.com", "direct-out detectportal.firefox.com")[1])
	require.Equal(t, "❌ direct (without a proxy): none of the 5 check URLs answers (An error occurred in the delay test): check the router's internet and DNS",
		lines(checkLinks, passed, "direct-out")[1])
	const first, second = "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"
	for server, want := range map[string]string{
		// a server without a URL test tells which URL answered
		`{"result":"passed","tag":"s1","delay":120,"asked":"` + second + `","silent":["` + first + `"]}`: "✅ main: 120 ms with cp.cloudflare.com; www.gstatic.com did not answer through it",
		`{"result":"failed","tag":"s1","silent":["` + first + `","` + second + `"]}`:                     "❌ main: does not work (no answer; tried www.gstatic.com, cp.cloudflare.com)",
		`{"result":"failed","tag":"s1"}`:     "❌ main: does not work (no answer)",
		`{"result":"not_tested","tag":"s1"}`: "⚠️ main: not tested (the router has no internet connection)",
	} {
		require.Equal(t, want, lines(checkLinks, server)[0], server)
	}
	// a list of one URL
	one := []string{"https://cp.cloudflare.com/generate_204"}
	require.Equal(t, []string{"✅ main: 120 ms", "✅ direct (without a proxy): 120 ms"}, lines(one, passed))
	require.Equal(t, "❌ direct (without a proxy): does not work (An error occurred in the delay test; tried cp.cloudflare.com)", lines(one, passed, "direct-out")[1])
}

func TestMedianOf(t *testing.T) {
	require.Equal(t, 40, medianOf([]int{50, 30, 40, 90, 20}))
	require.Equal(t, 35, medianOf([]int{50, 30, 40, 20}))
	require.Equal(t, 36, medianOf([]int{31, 40}), "rounded up, as the engine does")
	require.Equal(t, 7, medianOf([]int{7}))
}
