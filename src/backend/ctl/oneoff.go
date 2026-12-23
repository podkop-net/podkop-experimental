package ctl

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
)

// engineDefaultURL is the URL the engine tests a delay with when it is given none (common/urltest).
const engineDefaultURL = "https://www.gstatic.com/generate_204"

// testsAtOnce is how many servers a test of several tests at a time, each alone: as many as a
// round of a URL test of the engine (urlTestConcurrency).
const testsAtOnce = 10

// The waits of a test of one outbound by the commands; variables, so that the tests wait less.
var (
	// oneOffBudget is the most a test of one outbound is waited for, the second URL included: the page
	// cuts its call at 15 s (callBaseMethod.ts).
	oneOffBudget = groupWaitMax
	// answerSlack is how much longer than its test the answer of the backend is waited for.
	answerSlack = 3 * time.Second
)

// checkURLs are the URLs the servers are checked with: the list of the URL tests of the rules in
// the configuration that runs (every URL test of a rule has the list of the settings,
// plan/exits.go, but those of a rule with check URLs of its own, own: they are skipped), else the
// list of the settings, else (settings that cannot be read) the default one. The first two differ
// only after a list was applied and sing-box refused it, or its start failed: the rounds then go
// on with the list that runs. Changes LuCI has saved and not applied are in neither. A rule's own
// list that is the same as the settings' is skipped too, and the list of the settings is that
// list. The tests of the rules are told by the tags of the configuration (TagOf.Rule): an outbound
// JSON may itself be a URL test with URLs of its own, anywhere among the outbounds; without the
// tags (the daemon does not answer), any URL test is taken.
func checkURLs(configDir string, check model.Check, own [][]string, tags *plan.Tags) []string {
	if configDir != "" {
		if content, err := os.ReadFile(filepath.Join(configDir, api.RunningConfig)); err == nil {
			var running struct {
				Outbounds []struct {
					Type string   `json:"type"`
					Tag  string   `json:"tag"`
					URLs []string `json:"urls"`
				} `json:"outbounds"`
			}
			if json.Unmarshal(content, &running) == nil {
				for _, outbound := range running.Outbounds {
					if tags != nil && tags.Outbounds[outbound.Tag].Rule == "" {
						continue
					}
					if outbound.Type == "urltest" && len(outbound.URLs) > 0 && !slices.ContainsFunc(own, func(urls []string) bool {
						return slices.Equal(urls, outbound.URLs)
					}) {
						return outbound.URLs
					}
				}
			}
		}
	}
	if len(check.TestingURLs) == 0 {
		return model.DefaultTestingURLs
	}
	return check.TestingURLs
}

// oneOffURLs are the check URLs a test of one outbound by the commands takes, in their order: those
// that can be used (ruleCheckURLs), the URL of the engine when none can.
func oneOffURLs(links []string) []string {
	kept := ruleCheckURLs(links)
	if len(kept) == 0 {
		return []string{engineDefaultURL}
	}
	return kept
}

// ownCheckURLs are the check URLs of each rule that has check URLs of its own (ruleCheckURLs),
// as the plan gives them to the rule's URL tests.
func ownCheckURLs(config *model.Config) [][]string {
	var own [][]string
	for index := range config.Sections {
		if links := ruleCheckURLs(config.Sections[index].CheckURLs); len(links) > 0 {
			own = append(own, links)
		}
	}
	return own
}

// ruleCheckURLs are the check URLs of a list a test by hand takes, as the plan takes those of a rule
// for the rule's URL test (plan's ownCheck): http or https URLs with a host, each once.
func ruleCheckURLs(links []string) []string {
	var kept []string
	for _, link := range links {
		link = strings.TrimSpace(link)
		parsed, err := url.Parse(link)
		if err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" && !slices.Contains(kept, link) {
			kept = append(kept, link)
		}
	}
	return kept
}

// delayTry is what one test of an outbound with one URL came to: the delay, or why there is
// none, and whether the backend answered at all.
type delayTry struct {
	delay    int
	reason   string
	answered bool
}

// tryDelay tests an outbound with link: the engine tests for at most wait, and its answer is
// waited for no later than deadline.
func tryDelay(caller *engineCaller, tag string, link string, wait time.Duration, deadline time.Time) delayTry {
	none := "no answer within " + strconv.Itoa(int(wait.Round(time.Second).Seconds())) + " s"
	answer, err := caller.client.TestOutbound(tag, link, wait, min(wait+answerSlack, time.Until(deadline)))
	if err != nil {
		return delayTry{reason: none}
	}
	if answer.Delay > 0 {
		return delayTry{delay: answer.Delay, answered: true}
	}
	return delayTry{reason: cmp.Or(answer.Error, none), answered: true}
}

// oneOff is what a test of one outbound by the commands came to, as get_proxy_latency prints it: how it
// ended (the codes of api.ServerTest) and of which server, the delay, or the reason there is none, in
// English; whether a round of the servers of its rule was begun (api.ServerTest); the check URLs the
// delay is of, and those that did not answer through the outbound: of the outbound without a proxy and
// of a server no URL test holds.
type oneOff struct {
	Result  string   `json:"result,omitempty"`
	Tag     string   `json:"tag,omitempty"`
	Delay   int      `json:"delay,omitempty"`
	Round   bool     `json:"round,omitempty"`
	Message string   `json:"message,omitempty"`
	URLs    []string `json:"urls,omitempty"`
	Silent  []string `json:"silent,omitempty"`
	// the backend answered a test, if only with an error
	answered bool
}

// serverDelay has the engine test a server as its URL test does, with the check URLs of that, and waits
// for the end no later than deadline (api.ServerTest). The tries go one after the other, never at once:
// parallel TLS handshakes through one REALITY server are known to make the DPI of some providers freeze
// its connections for about 40 s. What the test finds is what the engine, the page and the dashboard
// YACD have of the server from then on.
func serverDelay(caller *engineCaller, tag string, deadline time.Time) oneOff {
	wait := time.Until(deadline)
	within := "within " + strconv.Itoa(int(wait.Round(time.Second).Seconds())) + " s"
	if wait <= 0 {
		return oneOff{}
	}
	answer, err := caller.client.TestServer(tag, wait, wait+answerSlack)
	if err != nil {
		return oneOff{Message: "no answer " + within}
	}
	result := oneOff{Result: answer.Result, Tag: answer.Tag, Round: answer.Round, Silent: answer.Silent, answered: true}
	switch answer.Result {
	case api.TestPassed:
		result.Delay = answer.Delay
		if answer.Asked != "" {
			result.URLs = []string{answer.Asked}
		}
	case api.TestNotFinished:
		result.Message = "no answer " + within + ", the test goes on"
	case api.TestNotTested:
		result.Message = noNetwork
		if answer.Tag == blockTag {
			// what the tag of a rule stands for when nothing of the rule answers and its fallback is Block
			result.Message = "the rule is on Block: its connections are refused"
			if answer.Round {
				result.Message += "; its servers are being tested again"
			}
		}
	case api.TestUnknown:
		result.Message = "there is no such server"
	default:
		result.Message = "no answer"
	}
	return result
}

// directDelay tests the outbound without a proxy with all the check URLs at once: no server is
// in between, and the hosts are of different companies, so this is no burst through one. The
// delay is the median of those that answered, as the engine takes it of its rounds (the mean of
// the middle two of an even count, common/urltest). The reason, when none answered, is that of
// the first.
func directDelay(caller *engineCaller, links []string, try time.Duration, deadline time.Time) oneOff {
	tries := make([]delayTry, len(links))
	var tested sync.WaitGroup
	for index, link := range links {
		tested.Add(1)
		go func() {
			defer tested.Done()
			tries[index] = tryDelay(caller, directTag, link, min(try, time.Until(deadline)), deadline)
		}()
	}
	tested.Wait()
	var result oneOff
	var delays []int
	for index, got := range tries {
		result.answered = result.answered || got.answered
		if got.delay > 0 {
			delays = append(delays, got.delay)
			result.URLs = append(result.URLs, links[index])
			continue
		}
		result.Silent = append(result.Silent, links[index])
		result.Message = cmp.Or(result.Message, got.reason)
	}
	result.Result = api.TestFailed
	if len(delays) > 0 {
		result.Result, result.Delay, result.Message = api.TestPassed, medianOf(delays), ""
	}
	return result
}

// noNetwork is why a server or the servers of a rule were not tested (api.TestNotTested): the router has no
// network, or the line of the provider is out
const noNetwork = "the router has no internet connection"

// medianOf is the median of delays as the engine takes it: of an even count, the mean of the
// middle two, rounded up.
func medianOf(delays []int) int {
	sorted := slices.Sorted(slices.Values(delays))
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle] + 1) / 2
}

// outboundDelay tests one outbound as the commands do: the outbound without a proxy with all the
// check URLs (links) at once, each for at most try, any other as its URL test does.
func outboundDelay(caller *engineCaller, tag string, links []string, try time.Duration, deadline time.Time) oneOff {
	if tag == directTag {
		return directDelay(caller, links, try, deadline)
	}
	return serverDelay(caller, tag, deadline)
}

// selectorDelays tests the choices of a selector without a URL test, each alone (serverDelay),
// testsAtOnce at a time: different servers, each with its tries one after the other. A group, a
// block and the outbound without a proxy are left out; the outbound of an interface source is
// tested as a server is, though the list names it Direct as well. A choice that did not
// answer is 0, so that a reader does not take the answer for a group in a round of its own; one whose
// test did not end in time, or was not made, is left out. It tells whether the backend answered.
func selectorDelays(caller *engineCaller, proxies map[string]clashProxy, choices []string, deadline time.Time) (map[string]int, bool) {
	var servers []string
	for _, choice := range choices {
		switch proxies[choice].Type {
		case "Selector", "URLTest", "Reject", "Block":
		default:
			if choice != directTag {
				servers = append(servers, choice)
			}
		}
	}
	delays := make(map[string]int, len(servers))
	answered := len(servers) == 0
	var access sync.Mutex
	var tested sync.WaitGroup
	slots := make(chan struct{}, testsAtOnce)
	for _, server := range servers {
		tested.Add(1)
		go func() {
			defer tested.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			result := serverDelay(caller, server, deadline)
			access.Lock()
			if result.Result == api.TestPassed || result.Result == api.TestFailed {
				delays[server] = result.Delay
			}
			answered = answered || result.answered
			access.Unlock()
		}()
	}
	tested.Wait()
	return delays, answered
}

// hostOf names a check URL by its host: "www.gstatic.com".
func hostOf(link string) string {
	if parsed, err := url.Parse(link); err == nil && parsed.Host != "" {
		return parsed.Host
	}
	return link
}

func hostsOf(links []string) string {
	hosts := make([]string, 0, len(links))
	for _, link := range links {
		hosts = append(hosts, hostOf(link))
	}
	return strings.Join(hosts, ", ")
}

// text is the delay a test found, with the URL it is of when that was not the first: "120 ms",
// "120 ms with cp.cloudflare.com; www.gstatic.com did not answer through it".
func (r oneOff) text() string {
	text := strconv.Itoa(r.Delay) + " ms"
	if len(r.Silent) > 0 && len(r.URLs) == 1 {
		text += " with " + hostOf(r.URLs[0]) + "; " + hostsOf(r.Silent) + " did not answer through it"
	}
	return text
}

// why is the reason a test found no delay, with the URLs it tried: "Timeout; tried
// www.gstatic.com, cp.cloudflare.com".
func (r oneOff) why() string {
	reason := cmp.Or(r.Message, "no answer")
	if len(r.Silent) > 0 {
		reason += "; tried " + hostsOf(r.Silent)
	}
	return reason
}

// groupLatency is get_group_latency: what a test of the group tag finds of the delays of its
// servers. A selector of a rule with a URL test (plan/exits.go: the URL test, its servers and
// those of its fallbacks) is answered by a round of that URL test, as its own rounds go: each
// server with the check URL of the round and, when that does not answer, with the next one; the
// delay is the median of the server's last rounds, this one among them. The test of the selector
// by the engine would test its URL test and every server of it alone besides, all at once with
// the URL given (URLTestOutbounds), each server's delay being whichever of the two came last. A
// selector without a URL test (a rule of one server) has each of its choices tested alone
// (selectorDelays). Any other group is asked itself. The round ends at wait from now; a URL test
// already in a round of its own answers {} at once. Without a network no server is tested and what is
// known of them stays: {"result": "not_tested"}, as of one server.
func groupLatency(caller *engineCaller, tag string, wait time.Duration) []byte {
	start := time.Now()
	deadline := start.Add(wait)
	content := caller.list(min(wait, 10*time.Second))
	var listed struct {
		Proxies map[string]clashProxy `json:"proxies"`
	}
	_ = json.Unmarshal(content, &listed)
	test := tag
	if proxy := listed.Proxies[tag]; proxy.Type == "Selector" {
		test = ""
		for _, choice := range proxy.All {
			if listed.Proxies[choice].Type == "URLTest" {
				test = choice
				break
			}
		}
		if test == "" {
			delays, answered := selectorDelays(caller, listed.Proxies, proxy.All, start.Add(min(wait, oneOffBudget)))
			if !answered {
				return nil
			}
			return jsonText(delays)
		}
	}
	left := time.Until(deadline)
	if left <= 0 {
		return nil
	}
	round := caller.round(test, left, left+answerSlack)
	switch {
	case round == nil:
		return nil
	case round.NotTested:
		return jsonText(oneOff{Result: api.TestNotTested, Message: noNetwork})
	case round.Error != "":
		return jsonText(map[string]string{"message": round.Error})
	case round.Delays == nil:
		round.Delays = map[string]uint16{}
	}
	return jsonText(round.Delays)
}

// jsonText is a value as JSON, its text as it is, with no escapes for HTML (a URL keeps its &).
func jsonText(value any) []byte {
	var content bytes.Buffer
	encoder := json.NewEncoder(&content)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil
	}
	return content.Bytes()
}
