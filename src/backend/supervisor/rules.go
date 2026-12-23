package supervisor

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/sagernet/sing/common/json/badoption"
)

// The state of the rules for the dashboard (api.RulesState): what the planner made of each rule,
// joined with what the engine chose and what its URL tests found. No server is tested for it, and a
// result is told with its age: the engine checks the servers of a rule once an interval while
// something goes through its URL test, and stops when nothing has for 30 minutes, so that a delay it
// keeps may be hours old. What goes through a server chosen by hand passes the URL test by.

const (
	// testMost is how long a check of a server may take: the time limit of a URL test of the
	// engine (constant.TCPTimeout of sing-box).
	testMost = 15 * time.Second
	// deadRounds is how many rounds old a result may be that rounds go on renewing: the engine passes
	// over a server that stays down in 7 rounds of 8 while another one answers
	// (urltestgroup.deadRoundsMost), and its failure is still the last word. In a long round the
	// answer of a living server gets old too: 281 s with 100 servers, 30 of them silent, and an
	// interval of a minute (2026-12-22). What is older was found before the rule rested, and the
	// rounds that have just begun again did not get to the server yet.
	deadRounds = 8
)

// ruleSet is what the state of the rules is worked out of, of a configuration that runs. It is
// made once an apply and only read after.
type ruleSet struct {
	interval time.Duration
	// links are the check URLs of the settings, for a server no URL test asks with its own
	links []string
	rules []plan.RuleExit
	tags  plan.Tags
	// udpThrough are the servers that send their UDP through another outbound (plan.Result.
	// UDPThrough), quicRefused whether the settings refuse QUIC
	udpThrough  map[string]string
	quicRefused bool
	notices     []api.Notice
	// sources are the source interfaces as the settings name them, sourceDevices the devices behind them
	sources, sourceDevices []string
}

// ruleSetOf is the ruleSet of a state that runs.
func ruleSetOf(current *running) *ruleSet {
	rules := &ruleSet{interval: serverCheckInterval(current.settings.Settings.Check.Interval), links: checkLinks(current.settings), rules: current.result.Rules, tags: current.result.Tags,
		udpThrough: current.result.UDPThrough, quicRefused: current.settings.Settings.DisableQUIC,
		sources: current.settings.Settings.SourceNetworkInterfaces, sourceDevices: current.result.Dataplane.Interfaces}
	if len(rules.sources) == 0 {
		// the default
		rules.sources = rules.sourceDevices
	}
	for _, source := range current.result.AnyHostKey {
		rules.notices = append(rules.notices, api.Notice{Code: api.NoticeSSHHostKey, Source: source})
	}
	return rules
}

// serverCheckInterval is the interval of the server check as the engine reads it; none is the engine's
// own (constant.DefaultURLTestInterval).
func serverCheckInterval(text string) time.Duration {
	var interval badoption.Duration
	encoded, _ := json.Marshal(text)
	if interval.UnmarshalJSON(encoded) != nil || interval <= 0 {
		return 3 * time.Minute
	}
	return time.Duration(interval)
}

// checkLinks are the check URLs of the settings.
func checkLinks(settings *model.Config) []string {
	if links := settings.Settings.Check.TestingURLs; len(links) > 0 {
		return links
	}
	return model.DefaultTestingURLs
}

// Rules tells the state of the rules (api.RulesBackend). It may be called from any goroutine.
func (s *Supervisor) Rules(context.Context) api.RulesState {
	live, rules := s.liveRuleSet()
	s.statusAccess.Lock()
	retryAt := s.retryAt
	s.statusAccess.Unlock()
	state := api.RulesState{Rules: []api.RuleState{}}
	if routed, known := s.options.System.DefaultRoute(); known {
		state.Uplink = &routed
	}
	if !retryAt.IsZero() {
		state.RetryIn = seconds(time.Until(retryAt))
	}
	if live == nil || rules == nil {
		return state
	}
	look, err := rules.look(live)
	if err != nil {
		// it was closed meanwhile: another one runs in a moment, or none does
		return state
	}
	state.SourcesWithoutAddress = s.options.System.SourcesWithoutAddress(rules.sources, rules.sourceDevices)
	state.Interval, state.FreshFor = int(rules.interval/time.Second), int(rules.fresh()/time.Second)
	state.Rules = rules.states(look, time.Now(), live.StartedAt())
	state.Tags = rules.named(state.Rules)
	state.Notices = rules.notices
	state.LineOut = s.line.wasOut() && s.line.told(live, rules.lastPassed(look), s.survive)
	return state
}

// ServerStates tell what the last test of each server came to (api.OutboundBackend).
func (s *Supervisor) ServerStates() (map[string]api.ServerState, bool) {
	live, rules := s.liveRuleSet()
	if live == nil {
		return nil, false
	}
	tags := rules.outbounds()
	for tag := range rules.tags.Outbounds {
		tags = append(tags, tag)
	}
	states, err := live.OutboundStates(tags)
	if err != nil {
		return nil, false
	}
	now := time.Now()
	told := make(map[string]api.ServerState, len(states))
	for tag, state := range states {
		result, when := rules.result(state, now)
		if state.Group || result == api.ResultUntested {
			continue
		}
		answer := api.ServerState{Result: result, Age: seconds(now.Sub(when)), AtRest: !state.Rounds}
		if state.Failed.IsZero() {
			answer.Delay = int(state.Delay)
		}
		told[tag] = answer
	}
	return told, true
}

// liveRuleSet is the instance that runs and its rules, both nil when none does.
func (s *Supervisor) liveRuleSet() (Instance, *ruleSet) {
	s.statusAccess.Lock()
	defer s.statusAccess.Unlock()
	if s.live == nil || s.liveRules == nil {
		return nil, nil
	}
	return s.live, s.liveRules
}

// look reads the outbounds of the rules, and answers for the state of each.
func (r *ruleSet) look(live Instance) (func(tag string) engine.OutboundState, error) {
	states, err := live.OutboundStates(r.outbounds())
	if err != nil {
		return nil, err
	}
	return func(tag string) engine.OutboundState {
		found, known := states[tag]
		if !known {
			// a member of a group that is no server of a rule
			more, _ := live.OutboundStates([]string{tag})
			found = more[tag]
			states[tag] = found
		}
		return found
	}, nil
}

func (r *ruleSet) fresh() time.Duration { return r.interval + testMost }

// result is what the last check of an outbound came to, and when that was; zero for none. A result
// that rounds renew is the last word until the next one; one nobody renews tells nothing of now after
// an interval and the time of a check.
func (r *ruleSet) result(state engine.OutboundState, now time.Time) (string, time.Time) {
	result, when := api.ResultAnswer, state.Passed
	if !state.Failed.IsZero() {
		// the engine keeps a failure only while nothing passed since
		result, when = api.ResultSilent, state.Failed
	}
	limit := r.fresh()
	if state.Rounds {
		limit = deadRounds*r.interval + testMost
	}
	switch {
	case when.IsZero():
		return api.ResultUntested, when
	case now.Sub(when) > limit:
		return api.ResultOld, when
	}
	return result, when
}

// outbounds are the tags of the outbounds the state of the rules is read of.
func (r *ruleSet) outbounds() []string {
	var tags []string
	for _, exit := range r.rules {
		names, found := r.tags.Rules[exit.Section]
		if !found {
			continue
		}
		tags = append(tags, names.Selector)
		if names.Test != "" {
			tags = append(tags, names.Test)
		}
		tags = append(tags, exit.Servers...)
		for _, tier := range exit.Tiers {
			tags = append(append(tags, tier.Tag), tier.Servers...)
		}
	}
	return tags
}

// states are the states of the rules at a time; look tells the state of an outbound, started is when
// what runs was started.
func (r *ruleSet) states(look func(tag string) engine.OutboundState, now time.Time, started time.Time) []api.RuleState {
	all := make([]api.RuleState, 0, len(r.rules))
	for _, exit := range r.rules {
		state := api.RuleState{Rule: exit.Section, Name: exit.Name, Exit: exit.Exit, TakesNothing: exit.Takes}
		if state.Exit == model.ExitNone {
			state.Exit = "none"
		}
		if names, found := r.tags.Rules[exit.Section]; found && exit.Exit == model.ExitServers {
			view := &ruleView{ruleSet: r, exit: exit, names: names, look: look, now: now}
			view.fill(&state)
			state.TestDue = view.testDue(&state, started)
		}
		all = append(all, state)
	}
	return all
}

// named are the tags the states name, with what they are (plan.TagOf), as JSON.
func (r *ruleSet) named(states []api.RuleState) json.RawMessage {
	named := make(map[string]plan.TagOf)
	add := func(tag string) {
		if of, known := r.tags.Outbounds[tag]; known {
			named[tag] = of
		}
	}
	for _, state := range states {
		if state.Now != nil {
			add(state.Now.Tag)
		}
		for _, server := range state.Balance {
			add(server.Tag)
		}
		if state.UDP != nil {
			add(state.UDP.Server)
			if state.UDP.Lost != nil {
				add(state.UDP.Lost.Server)
				add(state.UDP.Lost.Through)
			}
		}
	}
	if len(named) == 0 {
		return nil
	}
	encoded, err := json.Marshal(named)
	if err != nil {
		return nil
	}
	return encoded
}

// ruleView is a rule that goes through servers at a time.
type ruleView struct {
	*ruleSet
	exit  plan.RuleExit
	names plan.RuleTags
	look  func(tag string) engine.OutboundState
	now   time.Time
}

// result is ruleSet.result of the outbound of a tag.
func (v *ruleView) result(tag string) (string, time.Time) {
	return v.ruleSet.result(v.look(tag), v.now)
}

// age is how long ago a result was, in seconds; none for one never made.
func (v *ruleView) age(when time.Time) *int {
	if when.IsZero() {
		return nil
	}
	return seconds(v.now.Sub(when))
}

// members are the servers of the rule and of its fallbacks, direct among them: what a round of its
// URL test checks.
func (v *ruleView) members() []string {
	members := slices.Clone(v.exit.Servers)
	for _, tier := range v.exit.Tiers {
		if v.tags.KindOf(tier.Tag) == plan.KindDirect {
			members = append(members, tier.Tag)
		}
		members = append(members, tier.Servers...)
	}
	return members
}

func (v *ruleView) fill(state *api.RuleState) {
	state.Selector = v.names.Selector
	state.Mode = v.look(v.names.Test).Mode
	state.AtRest = v.names.Test == "" || !v.look(v.names.Test).Rounds
	state.Servers = v.count(v.exit.Servers)
	for _, tier := range v.exit.Tiers {
		state.Fallbacks = append(state.Fallbacks, v.fallback(tier))
	}
	if len(v.members()) == 0 {
		// nothing to go through: no fallback, or only Block, which refuses its connections the same
		state.State, state.AtRest = api.StateNoServers, false
		return
	}
	goes := v.goes(false)
	state.Pinned = v.pinned()
	if goes.tag == "" {
		state.State = stateOfResult(v.summary(state.Servers))
		return
	}
	at := v.describe(goes)
	state.Now = &at
	switch {
	case state.Pinned:
		state.State = stateOfResult(at.Result)
		if at.Result == api.ResultSilent && slices.ContainsFunc(v.members(), func(tag string) bool {
			result, _ := v.result(tag)
			return result != api.ResultSilent
		}) {
			state.State = api.StatePinnedSilent
		}
	case at.Kind == plan.KindBlock:
		// the engine took Block when nothing before it answered. It stays there while the rule rests,
		// hours after those failures. A server that answered since is taken by the next round: until
		// then the connections are refused
		state.State = stateOfResult(v.summary(v.count(v.members())))
		if state.State == api.StateAnswers {
			state.State = api.StateSilent
		}
	case goes.tier > 0 && at.Result == api.ResultAnswer:
		state.State = api.StateFallback
	case goes.tier > 0:
		state.State = stateOfResult(at.Result)
	default:
		state.State = stateOfResult(v.summary(state.Servers))
	}
	if !state.Pinned {
		for _, member := range v.look(v.groupOf(goes.tier)).Balance {
			state.Balance = append(state.Balance, api.BalanceServer{Tag: member.Tag, Devices: member.Devices})
		}
	}
	state.UDP = v.udp(state)
}

// testDue tells that the state of a rule is known only once somebody asks for a test of where it goes:
// nobody tests that now, and the last result is an interval old, so that the open page asks for the next
// one before this one tells nothing any more. A rule that chooses by itself and stays on a server that
// failed leaves it by a test of its own only: that another rule's tests found it so moves nothing here.
// started is when what runs was started: a URL test asks its servers once then.
func (v *ruleView) testDue(state *api.RuleState, started time.Time) bool {
	if state.Now == nil || state.TakesNothing != "" {
		return false
	}
	at := v.look(state.Now.Tag)
	if at.NoNetwork {
		return false
	}
	if state.Now.Kind == plan.KindBlock {
		// nothing to test: a round tells whether a server is back (TestServer)
		newest := v.count(v.members()).Age
		return state.AtRest && (newest == nil || *newest >= int(v.interval/time.Second))
	}
	switch state.Now.Result {
	case api.ResultUntested:
		return state.Mode == "" || !at.Rounds && v.now.Sub(started) > v.fresh()
	case api.ResultSilent:
		if state.AtRest && state.Mode != "" && !state.Pinned {
			return true
		}
	}
	return state.Now.AtRest && *state.Now.Age >= int(v.interval/time.Second)
}

// goal is where a rule sends its connections: the outbound, and the number of the fallback it is
// of, 0 for a server of the rule.
type goal struct {
	tag  string
	tier int
}

// goes tells where the TCP of the rule goes now, or its UDP; without a tag when nothing takes it.
func (v *ruleView) goes(udp bool) goal {
	chosen := func(tag string) string {
		if udp {
			return v.look(tag).NowUDP
		}
		return v.look(tag).Now
	}
	first := chosen(v.names.Selector)
	if v.names.Test == "" || first != v.names.Test {
		return goal{tag: first, tier: v.tierOf(first)}
	}
	second := chosen(first)
	for index, tier := range v.exit.Tiers {
		if tier.Tag != second {
			continue
		}
		if v.isGroup(tier) {
			second = chosen(second)
		}
		return goal{tag: second, tier: index + 1}
	}
	return goal{tag: second}
}

// isGroup tells a fallback that is a URL test of its own.
func (v *ruleView) isGroup(tier plan.RuleTier) bool { return v.tags.Outbounds[tier.Tag].Rule != "" }

// tierOf is the number of the first fallback a server chosen by hand is of, 0 for a server of the
// rule.
func (v *ruleView) tierOf(tag string) int {
	if slices.Contains(v.exit.Servers, tag) {
		return 0
	}
	return 1 + slices.IndexFunc(v.exit.Tiers, func(tier plan.RuleTier) bool {
		return tier.Tag == tag || slices.Contains(tier.Servers, tag)
	})
}

// groupOf is the URL test that chooses among the servers of the rule, or of a fallback of several.
func (v *ruleView) groupOf(tier int) string {
	if tier > 0 {
		return v.exit.Tiers[tier-1].Tag
	}
	return v.names.Test
}

// pinned tells that a server was chosen by hand. A rule with one server for good has nothing to
// choose from, though its test and its server are both there (plan.RuleTags.Only).
func (v *ruleView) pinned() bool {
	chosen := v.look(v.names.Selector).Now
	return v.names.Test != "" && v.names.Only == "" && chosen != "" && chosen != v.names.Test
}

func (v *ruleView) describe(goes goal) api.RuleNow {
	at := api.RuleNow{Tag: goes.tag, Kind: v.tags.KindOf(goes.tag), Tier: goes.tier}
	if at.Kind == plan.KindBlock {
		return at
	}
	result, when := v.result(goes.tag)
	at.Result, at.Age = result, v.age(when)
	state := v.look(goes.tag)
	at.AtRest = !state.Rounds
	if state.Failed.IsZero() {
		at.Delay = int(state.Delay)
	}
	return at
}

func (v *ruleView) fallback(tier plan.RuleTier) api.FallbackState {
	kind := v.tags.KindOf(tier.Tag)
	switch {
	case kind == plan.KindBlock:
		return api.FallbackState{Kind: kind}
	case kind == plan.KindDirect:
		result, when := v.result(tier.Tag)
		return api.FallbackState{Kind: kind, Result: result, Age: v.age(when)}
	case tier.Tag == v.names.Pool:
		kind = "pool"
	case v.isGroup(tier):
		kind = "servers"
	}
	return api.FallbackState{Kind: kind, Servers: v.count(tier.Servers)}
}

// count counts servers by their results.
func (v *ruleView) count(tags []string) *api.ServerCount {
	counted := &api.ServerCount{All: len(tags)}
	var newest time.Time
	for _, tag := range tags {
		result, when := v.result(tag)
		switch result {
		case api.ResultAnswer:
			counted.Answer++
		case api.ResultSilent:
			counted.Silent++
		case api.ResultOld:
			counted.Old++
		default:
			counted.Untested++
		}
		if when.After(newest) {
			newest = when
		}
	}
	counted.Age = v.age(newest)
	return counted
}

// summary is the result of servers as one: an answer of any is an answer, an old one or a server
// not checked yet leaves it open, and only when each is silent they are.
func (v *ruleView) summary(counted *api.ServerCount) string {
	switch {
	case counted.Answer > 0:
		return api.ResultAnswer
	case counted.Old > 0:
		return api.ResultOld
	case counted.Untested > 0 || counted.All == 0:
		return api.ResultUntested
	}
	return api.ResultSilent
}

func stateOfResult(result string) string {
	switch result {
	case api.ResultAnswer:
		return api.StateAnswers
	case api.ResultSilent:
		return api.StateSilent
	case api.ResultOld:
		return api.StateOld
	}
	return api.StateUntested
}

// seconds is a duration in whole seconds, not below 0.
func seconds(duration time.Duration) *int {
	whole := max(0, int(duration/time.Second))
	return &whole
}
