package ctl

import (
	"cmp"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
)

// outboundWait bounds a test of an outbound with one URL: global_check has to come within the
// 20 s LuCI gives a call, and the tests run beside its other checks.
const outboundWait = 5 * time.Second

const (
	// serverWait is how long the test of the one server a rule goes through is waited for: two check
	// URLs, outboundWait each. The engine's own test of a server that takes the connection and stays
	// silent goes on for up to 32 s, and the report of the global check is made at checkDeadline: waited
	// for to its end, a frozen server would be told as not tested in time.
	serverWait = 2 * outboundWait
	// groupSlots is how many URL tests the engine runs at once: its probeSlots, for the whole process,
	// so the rounds of all rules share them. A round itself takes ten at a time (urlTestConcurrency).
	groupSlots = 4
	// groupWaitMax is the most a delay test of the groups waits.
	groupWaitMax = 12 * time.Second
	// outboundsBudget is the most all the tests of outboundLines take, from the first request on:
	// what follows a round that used its whole wait gets only what is left of it. The global check
	// has its own deadline, counted from the start of its program (checkDeadline), and the tests
	// that have not ended by then go on in the backend (outboundsBy).
	outboundsBudget = 15 * time.Second
	// leastProxyTest is the least worth a test of what a rule goes through: with less left, it is not
	// made.
	leastProxyTest = time.Second
)

// clashProxy is an outbound as the backend lists it, in the form of the Clash API.
type clashProxy struct {
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
	// the end of All: a delay test of a URL test tests them too, but they are not its servers
	Fallbacks []string `json:"fallbacks"`
}

// directTag is the outbound of what goes without a proxy, blockTag the one a rule whose sources
// name no server now refuses with.
const (
	directTag = plan.DirectOutboundTag
	blockTag  = plan.BlockOutboundTag
)

// outboundLines tests the outbound of every rule that has one, and the direct one, with the check
// URLs links (oneOffURLs). A rule goes through the selector "<rule>-out" of its URL test, its
// servers and the URL tests of its fallbacks (plan/exits.go), and what the selector has chosen is
// tested: the URL test with a round of its own, the one server of the rule, or what is pinned on
// the dashboard, as a URL test tests a server (serverDelay). A test of the selector itself would
// test every server of every fallback with them. The direct one is tested with all the URLs at once
// (directDelay). The tests run at once, all within outboundsBudget.
func outboundLines(caller *engineCaller, config *model.Config, links []string) []string {
	return outboundLinesBy(caller, config, links, time.Now().Add(outboundsBudget))
}

// outboundLinesBy is outboundLines with the tests cut at deadline: what did not answer by then
// is told as it is, a server that gave no delay. The global check takes it when the backend
// cannot test for it (outboundCheck).
func outboundLinesBy(caller *engineCaller, config *model.Config, links []string, deadline time.Time) []string {
	run := startOutbounds(caller, config, links, deadline, false)
	<-run.done
	return run.state().Lines
}

// outboundTest is a test of what a rule goes through, or of the direct one.
type outboundTest struct {
	label, tag, kind string
	direct           bool
	// pinned: tag was chosen by hand on the dashboard, and the rule goes nowhere else
	pinned bool
}

// outboundPlan is what is tested: the tests, the lines of the rules whose connections are
// refused, how long a round of the URL tests waits (groupWait); failure is the one line when
// nothing can be tested.
type outboundPlan struct {
	tests   []outboundTest
	refused []string
	proxies map[string]clashProxy
	wait    time.Duration
	failure string
}

func planOutbounds(caller *engineCaller, config *model.Config) outboundPlan {
	content := caller.list(10 * time.Second)
	var listed struct {
		Proxies map[string]clashProxy `json:"proxies"`
	}
	if json.Unmarshal(content, &listed) != nil || len(listed.Proxies) == 0 {
		return outboundPlan{failure: "❌ The outbounds could not be tested: podkop does not tell its servers"}
	}
	var tests []outboundTest
	var refused []string
	// the outbounds of a rule are those the backend that runs tells; without, those the
	// settings make
	tags := caller.tags()
	names := config.Names()
	for index := range config.Sections {
		section := &config.Sections[index]
		if !config.HasOutbound(section) {
			continue
		}
		outbounds := plan.RuleTags{Name: names.Rule(section.Name), Selector: plan.RuleOutbound(config, section.Name)}
		if tags != nil {
			outbounds = tags.Rules[section.Name]
		}
		proxy, found := listed.Proxies[outbounds.Selector]
		if !found {
			continue
		}
		if proxy.Now == blockTag {
			refused = append(refused, "⛔ "+outbounds.Name+": its sources name no server now, and its connections are refused")
			continue
		}
		item := outboundTest{label: outbounds.Name, tag: outbounds.Selector, kind: proxy.Type}
		var details []string
		if proxy.Type == "Selector" && proxy.Now != "" {
			item.tag, item.kind = proxy.Now, listed.Proxies[proxy.Now].Type
			// a selector of one outbound is a rule of one server: nothing is pinned
			if proxy.Now != outbounds.Test && proxy.Now != ruleTest(outbounds) && len(proxy.All) > 1 {
				details = append(details, "pinned "+proxy.Now)
				item.pinned = true
			}
		}
		if item.kind == "URLTest" {
			details = append(details, "urltest")
		}
		item.label = named(item.label, details...)
		tests = append(tests, item)
	}
	if _, found := listed.Proxies[directTag]; found {
		tests = append(tests, outboundTest{label: "direct (without a proxy)", tag: directTag, kind: "Direct", direct: true})
	}
	// the rounds run at once and share the slots of the engine
	servers := 0
	for _, item := range tests {
		if item.kind == "URLTest" {
			servers += serversOfGroup(listed.Proxies, item.tag, map[string]bool{})
		}
	}
	return outboundPlan{tests: tests, refused: refused, proxies: listed.Proxies, wait: groupWait(servers)}
}

// pinnedAdvice is why a rule stays on what does not work, and the way out: the button of the dashboard.
const pinnedAdvice = ". The rule goes only through it, as it was chosen by hand: “Back to automatic choice” on the dashboard lets the rule take another server"

// test makes the line of a test of the plan.
func (p *outboundPlan) test(caller *engineCaller, item outboundTest, links []string, deadline time.Time) string {
	line := p.testLine(caller, item, links, deadline)
	if item.pinned && strings.HasPrefix(line, "❌") {
		line += pinnedAdvice
	}
	return line
}

func (p *outboundPlan) testLine(caller *engineCaller, item outboundTest, links []string, deadline time.Time) string {
	switch {
	case item.kind == "URLTest":
		proxy := p.proxies[item.tag]
		return urlTestLine(caller, item.label, item.tag, proxy.All[:max(len(proxy.All)-len(proxy.Fallbacks), 0)], proxy.Fallbacks, links, p.wait, deadline)
	case item.direct:
		return directLine(caller, item.label, links, deadline)
	}
	return proxyLine(caller, item.label, item.tag, deadline)
}

// outboundRun is a run of the tests of the outbounds, each on a goroutine of its own, all within
// deadline: their lines as they come. Until the backend has told what there is to test the run
// holds no test; a test that has not ended is told by its waiting line (waitingLine).
type outboundRun struct {
	// background: the tests go on after the report that waited for them (a job of the backend,
	// outboundCheck), and the waiting line says so
	background bool
	deadline   time.Time
	done       chan struct{}
	access     sync.Mutex
	planned    bool
	plan       outboundPlan
	lines      []string
	ended      []bool
}

// startOutbounds starts the tests and returns at once; done closes when all have ended.
func startOutbounds(caller *engineCaller, config *model.Config, links []string, deadline time.Time, background bool) *outboundRun {
	run := &outboundRun{background: background, deadline: deadline, done: make(chan struct{})}
	go func() {
		defer close(run.done)
		made := planOutbounds(caller, config)
		run.access.Lock()
		run.plan, run.planned = made, true
		run.lines, run.ended = make([]string, len(made.tests)), make([]bool, len(made.tests))
		run.access.Unlock()
		var tested sync.WaitGroup
		for index, item := range made.tests {
			tested.Add(1)
			go func() {
				defer tested.Done()
				line := made.test(caller, item, links, deadline)
				run.access.Lock()
				run.lines[index], run.ended[index] = line, true
				run.access.Unlock()
			}()
		}
		tested.Wait()
	}()
	return run
}

// waitingLine is the line of a test that has not ended: "⏳ main (urltest): not tested in time".
func waitingLine(label string, background bool) string {
	if background {
		return "⏳ " + label + ": not tested in time, its test goes on in the background"
	}
	return "⏳ " + label + ": not tested in time"
}

// outboundItem is a test as a report tells it: the line it waits with, and the one it has come
// to (the waiting line until it ends).
type outboundItem struct {
	Waiting string `json:"waiting"`
	Line    string `json:"line"`
}

// outboundState is what a run has come to: its tests, how many have not ended, and the lines of a
// report, those of the tests and of the rules whose connections are refused.
type outboundState struct {
	Planned bool           `json:"planned"`
	Done    bool           `json:"done"`
	Pending int            `json:"pending"`
	Items   []outboundItem `json:"items"`
	Lines   []string       `json:"lines"`
}

func (r *outboundRun) state() outboundState {
	var state outboundState
	select {
	case <-r.done:
		state.Done = true
	default:
	}
	r.access.Lock()
	defer r.access.Unlock()
	state.Planned = r.planned
	if !r.planned {
		return state
	}
	if r.plan.failure != "" {
		state.Lines = []string{r.plan.failure}
		return state
	}
	for index, item := range r.plan.tests {
		waiting := waitingLine(item.label, r.background)
		line := waiting
		if r.ended[index] {
			line = r.lines[index]
		} else {
			state.Pending++
		}
		state.Items = append(state.Items, outboundItem{Waiting: waiting, Line: line})
		state.Lines = append(state.Lines, line)
	}
	state.Lines = append(state.Lines, r.plan.refused...)
	if len(state.Lines) == 0 {
		state.Lines = []string{"⚠️ No rule has an outbound"}
	}
	return state
}

// ruleTest is the tag the URL test of a rule has when the backend did not tell it.
func ruleTest(outbounds plan.RuleTags) string {
	return strings.TrimSuffix(outbounds.Selector, "-out") + "-urltest-out"
}

// named is a label with what is said of it in parentheses: "main (via entry, selector, main-2-out)".
func named(label string, details ...string) string {
	var said []string
	for _, detail := range details {
		if detail != "" {
			said = append(said, detail)
		}
	}
	if len(said) == 0 {
		return label
	}
	return label + " (" + strings.Join(said, ", ") + ")"
}

// serversOfGroup counts the URL tests a delay test of a group makes: its members, its fallbacks
// among them, and those of the groups inside (protocol/group/urltest.go). A block is not tested.
func serversOfGroup(proxies map[string]clashProxy, tag string, seen map[string]bool) int {
	if seen[tag] {
		return 0
	}
	seen[tag] = true
	servers := 0
	for _, member := range proxies[tag].All {
		switch proxies[member].Type {
		case "Reject":
		case "URLTest", "Selector":
			servers += serversOfGroup(proxies, member, seen)
		default:
			servers++
		}
	}
	return servers
}

// groupWait is how long the delay test of the groups gets for so many servers. It is the deadline
// of the round in the engine and not only of the answer: at its end the tests under way are cut,
// and those that have no slot yet never run. A server without TCP holds a slot for outboundWait
// (one that connects and stays silent, up to 15 s); a round that ends sooner answers sooner.
func groupWait(servers int) time.Duration {
	rounds := max((servers+groupSlots-1)/groupSlots, 1)
	return min(time.Duration(rounds)*outboundWait, groupWaitMax)
}

// within is the deadline of what is waited for no longer than wait, nor past deadline.
func within(wait time.Duration, deadline time.Time) time.Time {
	if own := time.Now().Add(wait); own.Before(deadline) {
		return own
	}
	return deadline
}

// proxyLine tests one outbound (serverDelay): "✅ main: 123 ms", and of a server without a URL test
// also "✅ main: 123 ms with cp.cloudflare.com; www.gstatic.com did not answer through it".
func proxyLine(caller *engineCaller, label string, tag string, deadline time.Time) string {
	result := serverDelay(caller, tag, within(serverWait, deadline))
	switch {
	case result.Delay > 0:
		return "✅ " + label + ": " + result.text()
	case result.Result == api.TestNotTested:
		return "⚠️ " + label + ": not tested (" + result.why() + ")"
	}
	return "❌ " + label + ": does not work (" + result.why() + ")"
}

// directLine tests what goes without a proxy with all the check URLs at once (directDelay): "✅
// direct (without a proxy): 45 ms, the median of 5 check URLs". The URLs that do not answer
// without a proxy are named: the provider may block them, and the line is a warning.
func directLine(caller *engineCaller, label string, links []string, deadline time.Time) string {
	result := directDelay(caller, links, outboundWait, deadline)
	switch {
	case len(links) == 1 && result.Delay > 0:
		return "✅ " + label + ": " + strconv.Itoa(result.Delay) + " ms"
	case len(links) == 1:
		return "❌ " + label + ": does not work (" + result.why() + ")"
	case result.Delay == 0:
		return "❌ " + label + ": none of the " + strconv.Itoa(len(links)) + " check URLs answers (" + cmp.Or(result.Message, "no answer") + "): check the router's internet and DNS"
	}
	text := strconv.Itoa(result.Delay) + " ms, the median of " + strconv.Itoa(len(result.URLs)) + " check URLs"
	if len(result.URLs) == 1 {
		text = strconv.Itoa(result.Delay) + " ms with " + hostOf(result.URLs[0])
	}
	if len(result.Silent) == 0 {
		return "✅ " + label + ": " + text
	}
	return "⚠️ " + label + ": " + text + "; no answer without a proxy from " + hostsOf(result.Silent) + ": the provider may block " + words(len(result.Silent) == 1, "it", "them")
}

// urlTestLine tells of the servers of a URL test, the fastest first. sing-box tests its fallbacks
// too and answers their delays with them, these are not counted; it answers nothing while a round
// of the test is under way: when no server of the test has a delay, what it goes through then is
// tested, a server of it or a fallback. The servers that gave no delay are named after those that
// did. The answer holds only those that passed: one whose test failed, one whose test the deadline
// cut and one that never got a slot look alike, and the slots are shared with the rounds of other
// rules, so it is "no answer in time" for all of them. Nothing here goes past deadline: what it goes
// through is tested with what is left, not at all when too little is. The round tests with the
// check URLs of the URL test itself, in turn. What it goes through is tested as one outbound, with
// links (outboundDelay).
func urlTestLine(caller *engineCaller, label string, tag string, members []string, fallbacks []string, links []string, wait time.Duration, deadline time.Time) string {
	var delays map[string]uint16
	if round := caller.round(tag, wait, min(wait+answerSlack, time.Until(deadline))); round != nil {
		if round.NotTested {
			return "⚠️ " + label + ": not tested (" + noNetwork + ")"
		}
		delays = round.Delays
	}
	answering := make([]string, 0, len(members))
	for _, member := range members {
		if delays[member] > 0 {
			answering = append(answering, member)
		}
	}
	if len(answering) > 0 {
		sort.Slice(answering, func(left int, right int) bool { return delays[answering[left]] < delays[answering[right]] })
		var answered []string
		for _, member := range answering {
			answered = append(answered, member+" "+strconv.Itoa(int(delays[member]))+" ms")
		}
		line := "✅ " + label + ": " + strings.Join(answered, ", ")
		var silent []string
		for _, member := range members {
			if delays[member] == 0 {
				silent = append(silent, member)
			}
		}
		if len(silent) > 0 {
			line += " (" + strconv.Itoa(len(answering)) + " of " + strconv.Itoa(len(answering)+len(silent)) + " answer; no answer in time: " + strings.Join(silent, ", ") + ")"
		}
		return line
	}
	// (a rule whose sources give no server it can use has its fallbacks alone)
	silent := ": none of its servers answers in time"
	if len(members) == 0 {
		silent = ": it has no server it can use"
	}
	none := "❌ " + label + silent
	if time.Until(deadline) < leastProxyTest {
		return none
	}
	var listed struct {
		Proxies map[string]clashProxy `json:"proxies"`
	}
	if json.Unmarshal(caller.list(min(outboundWait, time.Until(deadline))), &listed) != nil || listed.Proxies[tag].Now == "" {
		return none
	}
	group := listed.Proxies[tag]
	if group.Now == blockTag {
		return none + "; its fallback block refuses its connections"
	}
	if time.Until(deadline) < leastProxyTest {
		return none
	}
	result := outboundDelay(caller, group.Now, links, outboundWait, within(serverWait, deadline))
	fallback := slices.Contains(fallbacks, group.Now)
	switch {
	case fallback && result.Delay > 0:
		return "⚠️ " + label + silent + "; it goes through the fallback " + group.Now + " now: " + result.text()
	case fallback:
		return none + ", nor the fallback " + group.Now + " it goes through now (" + result.why() + ")"
	case result.Delay > 0:
		return "✅ " + label + ": it goes through " + group.Now + " now: " + result.text()
	}
	return "❌ " + label + ": " + group.Now + ", which it goes through now, does not work (" + result.why() + ")"
}
