package supervisor

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	podkop "github.com/podkop-net/podkop-experimental/src/backend"
	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"

	"github.com/stretchr/testify/require"
)

// ruleSettings is a rule of a list with two servers, a fallback of two servers, one of one, and
// Directly or Block after them, as config_version 2 has them; more is of the settings.
func ruleSettings(directory string, last string, more string) string {
	member := func(role string, source string) string {
		return "\nconfig member\n\toption section 'main'\n\toption role '" + role + "'\n\toption source '" + source + "'\n"
	}
	text := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n" +
		"\toption cache_path '" + directory + "/cache.db'\n\toption yacd_secret_key 'k'\n" + more +
		"\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.1:1#n1'\n\tlist link 'socks5://203.0.113.2:1#n2'\n" +
		"\nconfig source 'spare'\n\toption label 'spare'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.3:1#s1'\n\tlist link 'socks5://203.0.113.4:1#s2'\n" +
		"\nconfig source 'one'\n\toption label 'one'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.5:1#o1'\n" +
		"\nconfig section 'main'\n\toption label 'Video'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n" +
		member("server", "own") + member("fallback", "spare") + member("fallback", "one")
	if last != "" {
		text += member("fallback", last)
	}
	return text
}

func passed(age time.Duration, delay uint16) engine.OutboundState {
	return engine.OutboundState{Type: "socks", UDP: true, Passed: time.Now().Add(-age), Delay: delay}
}

func failed(age time.Duration) engine.OutboundState {
	return engine.OutboundState{Type: "socks", UDP: true, Failed: time.Now().Add(-age)}
}

// renewed is a state that the rounds of a URL test renew.
func renewed(state engine.OutboundState) engine.OutboundState { state.Rounds = true; return state }

func groupOf(now string) engine.OutboundState {
	return engine.OutboundState{Type: "urltest", UDP: true, Group: true, Now: now, NowUDP: now, Mode: "fastest"}
}

// The state of a rule that goes through servers, in every case the dashboard tells apart: which of
// its servers answered the last check, how long ago, and where its connections go. An answer older
// than an interval and the 15 s of a check does not count as one, of a fallback neither.
func TestRulesStates(t *testing.T) {
	const (
		n1, n2, s1, s2, o1   = "own: n1", "own: n2", "spare: s1", "spare: s2", "one"
		selector, urltest    = "Video-out", "Video-urltest-out"
		spare, direct, block = "Video-fallback-1-out", "direct-out", "block"
	)
	const fresh, old = 40 * time.Second, 80 * time.Second // the interval is a minute
	untested := untestedState
	type states = map[string]engine.OutboundState
	silent := states{n1: failed(fresh), n2: failed(fresh), s1: failed(fresh), s2: failed(fresh), o1: failed(fresh), spare: groupOf(s1)}
	for name, test := range map[string]struct {
		last   string
		goes   string // of the URL test; pinned: of the selector
		pinned string
		states states
		want   func(t *testing.T, rule api.RuleState)
	}{
		"answers": {last: "direct", goes: n2, states: states{n1: failed(fresh), n2: passed(fresh, 80)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateAnswers, rule.State)
			require.Equal(t, api.RuleNow{Tag: n2, Kind: "server", Result: "answer", Delay: 80, Age: rule.Now.Age, AtRest: true}, *rule.Now)
			require.True(t, rule.AtRest)
			require.InDelta(t, 40, *rule.Now.Age, 2)
			require.Equal(t, api.ServerCount{All: 2, Answer: 1, Silent: 1, Age: rule.Servers.Age}, *rule.Servers)
			require.Equal(t, api.ServerCount{All: 2, Answer: 0, Untested: 2}, *rule.Fallbacks[0].Servers)
			require.Equal(t, []string{"servers", "server", "direct"}, []string{rule.Fallbacks[0].Kind, rule.Fallbacks[1].Kind, rule.Fallbacks[2].Kind})
		}},
		// nothing goes through the rule: the engine stopped its rounds, and the delays are of then
		"an old answer is none": {last: "direct", goes: n2, states: states{n1: passed(3*time.Hour, 50), n2: passed(3*time.Hour, 40), s1: passed(3*time.Hour, 9)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.Equal(t, api.ResultOld, rule.Now.Result)
			require.Equal(t, 40, rule.Now.Delay)
			require.InDelta(t, 3*3600, *rule.Now.Age, 2)
			require.Equal(t, api.ServerCount{All: 2, Old: 2, Age: rule.Servers.Age}, *rule.Servers)
			require.Equal(t, api.ServerCount{All: 2, Old: 1, Untested: 1, Age: rule.Fallbacks[0].Servers.Age}, *rule.Fallbacks[0].Servers)
		}},
		// the page asks for the next test an interval after the last one, and the result counts until it
		// is there: the tile of a server that works does not flicker
		"a test is due before the result is old": {last: "direct", goes: n2, states: states{n1: passed(old, 50), n2: passed(65*time.Second, 40)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateAnswers, rule.State)
			require.Equal(t, api.ResultAnswer, rule.Now.Result)
			require.True(t, rule.TestDue)
		}},
		"past an interval and the time of a check": {last: "direct", goes: n2, states: states{n1: passed(old, 50), n2: passed(old, 40)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
		}},
		"not checked yet": {last: "direct", goes: n1, states: states{n1: untested, n2: untested}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateUntested, rule.State)
			require.Equal(t, api.RuleNow{Tag: n1, Kind: "server", Result: "untested", AtRest: true}, *rule.Now)
			require.Equal(t, api.ServerCount{All: 2, Untested: 2}, *rule.Servers)
		}},
		"a fallback of several servers": {last: "direct", goes: spare, states: states{n1: failed(fresh), n2: failed(fresh), spare: groupOf(s2), s1: failed(fresh), s2: passed(fresh, 70)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateFallback, rule.State)
			require.Equal(t, api.RuleNow{Tag: s2, Kind: "server", Tier: 1, Result: "answer", Delay: 70, Age: rule.Now.Age, AtRest: true}, *rule.Now)
			require.False(t, rule.Pinned)
		}},
		"directly": {last: "direct", goes: direct, states: states{n1: failed(fresh), n2: failed(fresh), spare: groupOf(s1), s1: failed(fresh), s2: failed(fresh), o1: failed(fresh), direct: passed(fresh, 20)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateFallback, rule.State)
			require.Equal(t, api.RuleNow{Tag: direct, Kind: "direct", Tier: 3, Result: "answer", Delay: 20, Age: rule.Now.Age, AtRest: true}, *rule.Now)
			require.Equal(t, api.FallbackState{Kind: "direct", Result: "answer", Age: rule.Now.Age}, rule.Fallbacks[2])
		}},
		"an old answer of a fallback is none": {last: "direct", goes: direct, states: states{n1: failed(time.Hour), n2: failed(time.Hour), direct: passed(time.Hour, 20)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.Equal(t, "old", rule.Fallbacks[2].Result)
			require.NotNil(t, rule.Fallbacks[2].Age)
			require.InDelta(t, 3600, *rule.Fallbacks[2].Age, 2)
		}},
		"block": {last: "block", goes: block, states: silent, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateSilent, rule.State)
			require.Equal(t, api.RuleNow{Tag: block, Kind: "block", Tier: 3}, *rule.Now)
			require.Equal(t, api.FallbackState{Kind: "block"}, rule.Fallbacks[2])
		}},
		// the engine stopped its rounds with Block chosen: the servers may be back since
		"block, at rest": {last: "block", goes: block, states: states{n1: failed(3 * time.Hour), n2: failed(3 * time.Hour), s1: failed(3 * time.Hour), s2: failed(3 * time.Hour), o1: failed(3 * time.Hour)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.Equal(t, api.RuleNow{Tag: block, Kind: "block", Tier: 3}, *rule.Now)
		}},
		"block, a fallback not checked yet": {last: "block", goes: block, states: states{n1: failed(fresh), n2: failed(fresh), s1: failed(fresh), s2: failed(fresh), o1: untested}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateUntested, rule.State)
		}},
		// the next round takes it, until then the connections are refused
		"block, a server answers again": {last: "block", goes: block, states: states{n1: passed(time.Second, 80), n2: failed(3 * time.Hour), s1: failed(3 * time.Hour), s2: failed(3 * time.Hour), o1: failed(3 * time.Hour)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateSilent, rule.State)
			require.Equal(t, 1, rule.Servers.Answer)
		}},
		"silent": {goes: n1, states: silent, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateSilent, rule.State)
			require.True(t, rule.TestDue, "nothing else tells it that a server is back")
			require.Equal(t, api.ServerCount{All: 2, Silent: 2, Age: rule.Servers.Age}, *rule.Servers)
		}},
		// the engine checks a server that stays down at every 8th round while another one answers
		"a dead server rests": {goes: n2, states: states{urltest: renewed(groupOf(n2)), n1: renewed(failed(8 * time.Minute)), n2: renewed(passed(fresh, 80))}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.ServerCount{All: 2, Answer: 1, Silent: 1, Age: rule.Servers.Age}, *rule.Servers)
			require.False(t, rule.AtRest)
			require.False(t, rule.Now.AtRest)
			require.False(t, rule.TestDue)
		}},
		// a round of 100 servers, 30 of them silent, took 281 s: the servers that answer are not old
		"a long round": {goes: n2, states: states{urltest: renewed(groupOf(n2)), n1: renewed(failed(281 * time.Second)), n2: renewed(passed(281*time.Second, 80))}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateAnswers, rule.State)
			require.Equal(t, api.ResultAnswer, rule.Now.Result)
			require.False(t, rule.TestDue)
		}},
		// the rounds have just begun again: what was found hours ago is no result of theirs
		"in use again": {goes: n2, states: states{urltest: renewed(groupOf(n2)), n1: renewed(passed(3*time.Hour, 50)), n2: renewed(passed(3*time.Hour, 80))}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.False(t, rule.AtRest)
			require.False(t, rule.TestDue, "the rounds come to it")
		}},
		"a failure of a rule at rest is old": {goes: n1, states: states{n1: failed(8 * time.Minute), n2: failed(8 * time.Minute)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.Zero(t, rule.Now.Delay)
		}},
		"pinned, answers": {pinned: n1, goes: n2, states: states{n1: passed(fresh, 300), n2: passed(fresh, 80)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateAnswers, rule.State)
			require.True(t, rule.Pinned)
			require.Equal(t, n1, rule.Now.Tag)
		}},
		"pinned to a dead one": {pinned: n1, goes: n2, states: states{n1: failed(fresh), n2: passed(fresh, 80)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StatePinnedSilent, rule.State)
			require.True(t, rule.Pinned)
			require.Equal(t, api.RuleNow{Tag: n1, Kind: "server", Result: "silent", Age: rule.Now.Age, AtRest: true}, *rule.Now)
		}},
		"pinned and nothing answers": {pinned: n1, goes: n2, states: silent, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateSilent, rule.State)
			require.True(t, rule.Pinned)
		}},
		"pinned to a fallback's server": {pinned: s2, goes: n2, states: states{n2: passed(fresh, 80), s2: passed(fresh, 90)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateAnswers, rule.State)
			require.Equal(t, 1, rule.Now.Tier)
		}},
		"pinned long ago": {pinned: n1, goes: n2, states: states{n1: passed(time.Hour, 80), n2: passed(fresh, 80)}, want: func(t *testing.T, rule api.RuleState) {
			require.Equal(t, api.StateOld, rule.State)
			require.True(t, rule.TestDue)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s, fake, system, _ := fakeFixture(t)
			directory := t.TempDir()
			require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(ruleSettings(directory, test.last, "\toption urltest_check_interval '1m'\n")), 0o600))
			require.True(t, s.Boot().OK)
			defer s.Stop()
			fake.states = states{urltest: groupOf(test.goes), selector: groupOf(urltest)}
			if test.pinned != "" {
				fake.states[selector] = groupOf(test.pinned)
			}
			for tag, state := range test.states {
				fake.states[tag] = state
			}
			told := s.Rules(context.Background())
			require.Equal(t, 60, told.Interval)
			require.Equal(t, 75, told.FreshFor)
			require.True(t, *told.Uplink)
			require.Nil(t, told.RetryIn)
			require.Len(t, told.Rules, 1)
			rule := told.Rules[0]
			require.Equal(t, []string{"main", "Video", "servers", "", selector}, []string{rule.Rule, rule.Name, rule.Exit, rule.TakesNothing, rule.Selector})
			test.want(t, rule)
			if rule.Now != nil && rule.Now.Kind == "server" {
				// the page names a server by what the tag is
				var tags map[string]struct{ Source, Server string }
				require.NoError(t, json.Unmarshal(told.Tags, &tags))
				require.Contains(t, tags, rule.Now.Tag)
				require.NotEmpty(t, tags[rule.Now.Tag].Source)
			}
			system.noUplink = true
			require.False(t, *s.Rules(context.Background()).Uplink)
			system.netifdSilent = true
			require.Nil(t, s.Rules(context.Background()).Uplink, "netifd does not answer: not known")
		})
	}
}

// The dashboard is told that podkop gets no traffic of the LAN, with the names of the settings, and
// nothing while one of the source interfaces has an address or while nothing runs.
func TestRulesTellOfALANThatMoved(t *testing.T) {
	for name, test := range map[string]struct {
		more string
		want []string
	}{
		"the default":     {want: []string{"br-lan"}},
		"of the settings": {more: "\tlist source_network_interfaces 'lan'\n\tlist source_network_interfaces 'br-guest'\n", want: []string{"lan", "br-guest"}},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, system, _ := fakeFixture(t)
			require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(ruleSettings(t.TempDir(), "direct", test.more)), 0o600))
			system.lanMoved = true
			require.Nil(t, s.Rules(context.Background()).SourcesWithoutAddress, "nothing runs")
			require.True(t, s.Boot().OK)
			defer s.Stop()
			told := s.Rules(context.Background())
			require.Equal(t, test.want, told.SourcesWithoutAddress)
			require.Len(t, told.Rules, 1)
			system.lanMoved = false
			encoded, err := json.Marshal(s.Rules(context.Background()))
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "sources_without_address")
		})
	}
}

// testedRule is a supervisor that runs the rule of ruleSettings, its URL test on goes and its selector on
// chosen ("": the URL test).
func testedRule(t *testing.T, goes string, chosen string) (*Supervisor, *fakeEngine) {
	t.Helper()
	s, fake, _, _ := fakeFixture(t)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(ruleSettings(t.TempDir(), "block", "\tlist urltest_testing_url 'https://check.example/1'\n\tlist urltest_testing_url 'https://check.example/2'\n")), 0o600))
	require.True(t, s.Boot().OK)
	t.Cleanup(func() { s.Stop() })
	if chosen == "" {
		chosen = "Video-urltest-out"
	}
	fake.states = map[string]engine.OutboundState{"Video-urltest-out": groupOf(goes), "Video-out": groupOf(chosen), "Video-fallback-1-out": groupOf("spare: s1")}
	return s, fake
}

// The list of the servers is told what the last test of each came to, how old that is, and whether a new
// one comes: a server that was never tested is not in it, a group neither.
func TestServerStates(t *testing.T) {
	const n1, n2, s1, s2, o1 = "own: n1", "own: n2", "spare: s1", "spare: s2", "one"
	s, fake := testedRule(t, n2, "")
	for tag, state := range map[string]engine.OutboundState{n1: failed(40 * time.Second), n2: passed(40*time.Second, 80), s1: passed(11*time.Hour, 129),
		s2: renewed(passed(4*time.Minute, 70)), o1: untestedState, "direct-out": passed(time.Second, 5)} {
		fake.states[tag] = state
	}
	// what the engine tells of a group is of the server it goes to
	for _, tag := range []string{"Video-out", "Video-urltest-out"} {
		group := fake.states[tag]
		group.Passed, group.Delay = time.Now(), 80
		fake.states[tag] = group
	}
	states, running := s.ServerStates()
	require.True(t, running)
	for tag, want := range map[string]api.ServerState{n1: {Result: "silent", AtRest: true}, n2: {Result: "answer", Delay: 80, AtRest: true},
		s1: {Result: "old", Delay: 129, AtRest: true}, s2: {Result: "answer", Delay: 70}} {
		require.Contains(t, states, tag)
		got := states[tag]
		require.NotNil(t, got.Age, tag)
		got.Age = nil
		require.Equal(t, want, got, tag)
	}
	require.InDelta(t, 11*3600, *states[s1].Age, 2)
	require.NotContains(t, states, o1)
	require.NotContains(t, states, "Video-out")
	require.NotContains(t, states, "Video-urltest-out")
}

// What the state of the rules tells of the rules that go through no server, and of the backend
// while nothing runs.
func TestRulesOfOtherExits(t *testing.T) {
	s, fake, _, _ := fakeFixture(t)
	write := func(text string) {
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n"+
			"\toption cache_path '"+t.TempDir()+"/cache.db'\n\toption yacd_secret_key 'k'\n"+text), 0o600))
	}
	member := func(name string, role string, source string) string {
		return "\nconfig member\n\toption section '" + name + "'\n\toption role '" + role + "'\n\toption source '" + source + "'\n"
	}
	rule := func(name string, sources []string, options string) string {
		text := "\nconfig section '" + name + "'\n" + options
		for _, source := range sources {
			text += member(name, "server", source)
		}
		return text
	}
	const list = "\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n"
	const own = "\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.1:1#n1'\n"
	told := s.Rules(context.Background())
	require.Empty(t, told.Rules)
	require.NotNil(t, told.Rules, "a list, not null")
	require.Zero(t, told.Interval)

	write(own + "\nconfig source 'empty'\n\toption type 'subscription'\n\toption url 'https://sub.example/a'\n" +
		rule("one", []string{"own"}, list) + rule("dir", []string{"direct"}, list) + rule("blk", []string{"block"}, list) +
		rule("nosrc", nil, list) + rule("nolist", []string{"own"}, "") + rule("routed", []string{"own"}, "\tlist fully_routed_ips '192.168.1.7'\n") +
		rule("nosub", []string{"empty"}, list) + rule("nosubblk", []string{"empty"}, list) + member("nosubblk", "fallback", "block") +
		rule("nosubdir", []string{"empty"}, list) + member("nosubdir", "fallback", "direct") + rule("off", []string{"own"}, list+"\toption enabled '0'\n"))
	require.True(t, s.Boot().OK)
	defer s.Stop()
	fake.states = map[string]engine.OutboundState{"one-out": groupOf("own"), "nolist-out": groupOf("own"), "routed-out": groupOf("own"), "nosub-out": groupOf("block"),
		"nosubblk-out": groupOf("nosubblk-urltest-out"), "nosubblk-urltest-out": groupOf("block"),
		"nosubdir-out": groupOf("nosubdir-urltest-out"), "nosubdir-urltest-out": groupOf("direct-out"), "direct-out": passed(time.Second, 5)}
	told = s.Rules(context.Background())
	got := make(map[string][]string)
	for _, state := range told.Rules {
		got[state.Rule] = []string{state.Exit, state.TakesNothing, state.State}
	}
	require.Equal(t, map[string][]string{
		"one": {"servers", "", "untested"}, "dir": {"direct", "", ""}, "blk": {"block", "", ""}, "nosrc": {"none", "", ""},
		"nolist": {"servers", "no_list", "untested"}, "routed": {"servers", "", "untested"}, "nosub": {"servers", "", "no_servers"},
		"nosubblk": {"servers", "", "no_servers"}, "nosubdir": {"servers", "", "fallback"},
	}, got)
	for _, state := range told.Rules {
		require.False(t, state.Pinned, "%s: one server for good is no choice", state.Rule)
	}

	// a start that failed is tried again: in how long
	fake.failing = []string{`"rewrite_ttl": 61`}
	write("\toption dns_rewrite_ttl '61'\n" + own + rule("one", []string{"own"}, list))
	s.Stop()
	require.False(t, s.Boot().OK)
	told = s.Rules(context.Background())
	require.Empty(t, told.Rules)
	require.InDelta(t, 60, *told.RetryIn, 2)
	require.Equal(t, api.OutcomeRetrying, s.Status().Last.Code)
}

// A Tor outbound the engine does not permit, beside a rule of its own server: that rule runs, the
// one of the Tor source is closed, and the page is told why. The setting tor_unrestricted brings the
// server with a new sing-box: the engine reads the permission at its start.
func TestTorRestrictedLeavesTheRules(t *testing.T) {
	if podkop.Build == "slim" {
		t.Skip("this build has no Tor")
	}
	// the program is looked for on the PATH and not started: sing-box is not there (fakeEngine)
	programs := t.TempDir()
	require.NoError(t, os.WriteFile(programs+"/tor", nil, 0o755))
	t.Setenv("PATH", programs)
	s, fake, _, _ := fakeFixture(t)
	directory := t.TempDir()
	write := func(option string) {
		rule := func(name string, source string) string {
			return "\nconfig section '" + name + "'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains '" + name + ".lab.example'\n" +
				"\nconfig member\n\toption section '" + name + "'\n\toption role 'server'\n\toption source '" + source + "'\n"
		}
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n"+
			"\toption cache_path '"+directory+"/cache.db'\n\toption yacd_secret_key 'k'\n"+option+
			"\nconfig source 'own'\n\toption label 'own'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.1:1#n1'\n"+
			"\nconfig source 'quiet'\n\toption label 'quiet'\n\toption type 'json'\n\toption outbound_json '{\"type\":\"tor\",\"extra_args\":[\"--quiet\"]}'\n"+
			rule("one", "own")+rule("dark", "quiet")), 0o600))
	}
	stateOf := func(name string) string {
		for _, rule := range s.Rules(context.Background()).Rules {
			if rule.Rule == name {
				return rule.State
			}
		}
		return ""
	}
	write("")
	require.True(t, s.Boot().OK, s.Status().Last.Message)
	defer s.Stop()
	fake.states = map[string]engine.OutboundState{"one-out": groupOf("own"), "own": passed(time.Second, 20), "dark-out": groupOf("block")}
	// the page has it at one place: the last result
	require.Equal(t, []notice.Item{{Code: notice.TorRestricted, Section: "quiet", Field: "outbound_json", Count: 1, Args: []string{"extra_args: arguments for tor"}},
		{Code: notice.RuleLeftRefused, Section: "dark", Field: "servers", Count: 1}}, s.Status().Last.Notices)
	require.Empty(t, s.Rules(context.Background()).Notices)
	require.Equal(t, api.StateAnswers, stateOf("one"))
	require.Equal(t, "no_servers", stateOf("dark"))
	require.NotContains(t, string(fake.built[0].config), "extra_args")

	write("\toption tor_unrestricted '1'\n")
	require.True(t, s.Apply().OK, s.Status().Last.Message)
	require.Len(t, fake.built, 2, "a new sing-box, not a swap of the outbound")
	require.Empty(t, fake.swaps)
	require.Contains(t, string(fake.built[1].config), "extra_args")
	require.Empty(t, s.Status().Last.Notices)
}

// The UDP of a rule whose TCP goes through a server: where the engine sends it, and why not through
// that server. The choice of the engine is told, with what a user has to know of it: UDP past the
// proxy, or lost, is a warning; through a fallback, or refused, a note; a server that carries
// both, nothing.
func TestRulesUDP(t *testing.T) {
	const (
		http, vless, spare, stls = "own: n1", "own: n2", "one", "stls"
		selector, urltest        = "Video-out", "Video-urltest-out"
		direct, block            = "direct-out", "block"
	)
	const fresh = 40 * time.Second
	tcpOnly := func(state engine.OutboundState) engine.OutboundState { state.UDP = false; return state }
	udpTest := func(state engine.OutboundState, passed bool, age time.Duration) engine.OutboundState {
		state.UDPTested, state.UDPPassed = time.Now().Add(-age), passed
		return state
	}
	chooses := func(tcp string, udp string) engine.OutboundState {
		return engine.OutboundState{Type: "urltest", UDP: udp != "", Group: true, Now: tcp, NowUDP: udp, Mode: "fastest"}
	}
	type states = map[string]engine.OutboundState
	for name, test := range map[string]struct {
		tcp, udp string
		pinned   string
		more     string
		through  map[string]string
		states   states
		want     *api.RuleUDP
	}{
		"both through one server": {tcp: vless, udp: vless, states: states{vless: passed(fresh, 50)}},
		// a healthy mixed rule: the fastest carries only TCP, another server of the rule has the UDP
		"through another server of the rule": {tcp: http, udp: vless, states: states{http: tcpOnly(passed(fresh, 9)), vless: udpTest(passed(fresh, 50), true, fresh)}},
		"only TCP, and Directly": {tcp: http, udp: direct, states: states{http: tcpOnly(passed(fresh, 9)), vless: tcpOnly(passed(fresh, 9)), direct: passed(fresh, 5)},
			want: &api.RuleUDP{Code: "direct", Warning: true, Cause: "tcp_only"}},
		"HTTP/3 is refused already": {tcp: http, udp: direct, more: "\toption disable_quic '1'\n", states: states{http: tcpOnly(passed(fresh, 9)), vless: tcpOnly(passed(fresh, 9)), direct: passed(fresh, 5)},
			want: &api.RuleUDP{Code: "direct", Warning: true, Cause: "tcp_only", QUICRefused: true}},
		// the choice stays while the rule rests, and so does what is told
		"at rest": {tcp: http, udp: direct, states: states{http: tcpOnly(passed(time.Hour, 9)), vless: tcpOnly(passed(time.Hour, 9)), direct: passed(time.Hour, 5)},
			want: &api.RuleUDP{Code: "direct", Warning: true, Cause: "tcp_only"}},
		"the server that carries UDP is down": {tcp: http, udp: direct, states: states{http: tcpOnly(passed(fresh, 9)), vless: failed(fresh), direct: passed(fresh, 5)},
			want: &api.RuleUDP{Code: "direct", Warning: true, Cause: "answering_tcp_only"}},
		"UDP fails its test": {tcp: vless, udp: direct, states: states{http: tcpOnly(failed(fresh)), vless: udpTest(passed(fresh, 9), false, fresh), direct: passed(fresh, 5)},
			want: &api.RuleUDP{Code: "direct", Warning: true, Cause: "failed"}},
		"UDP fails its test: it goes through a server of only TCP": {tcp: vless, udp: direct, through: map[string]string{vless: stls},
			states: states{http: tcpOnly(failed(fresh)), vless: udpTest(passed(fresh, 9), false, fresh), direct: passed(fresh, 5), stls: tcpOnly(untestedState)},
			want:   &api.RuleUDP{Code: "direct", Warning: true, Cause: "failed", Lost: &api.UDPLoss{Server: vless, Through: stls}}},
		"through a fallback": {tcp: http, udp: spare, states: states{http: tcpOnly(passed(fresh, 9)), vless: tcpOnly(passed(fresh, 9)), spare: passed(fresh, 5)},
			want: &api.RuleUDP{Code: "fallback", Cause: "tcp_only", Server: spare}},
		"through the fallback the TCP goes through": {tcp: spare, udp: spare, states: states{http: tcpOnly(failed(fresh)), vless: failed(fresh), spare: passed(fresh, 5)}},
		"refused by Block":                          {tcp: http, udp: block, states: states{http: tcpOnly(passed(fresh, 9)), vless: tcpOnly(passed(fresh, 9))}, want: &api.RuleUDP{Code: "refused", Cause: "tcp_only"}},
		"nothing takes it":                          {tcp: http, udp: "", states: states{http: tcpOnly(passed(fresh, 9)), vless: tcpOnly(passed(fresh, 9))}, want: &api.RuleUDP{Code: "refused", Cause: "tcp_only"}},
		"the chosen server":                         {tcp: vless, udp: vless, pinned: http, states: states{http: tcpOnly(passed(fresh, 9)), vless: passed(fresh, 9)}, want: &api.RuleUDP{Code: "refused", Server: http}},
		"left on a server that is down":             {tcp: http, udp: vless, states: states{http: tcpOnly(passed(fresh, 9)), vless: failed(fresh)}, want: &api.RuleUDP{Code: "failed", Warning: true, Server: vless}},
		"left on a server whose UDP fails":          {tcp: vless, udp: vless, states: states{vless: udpTest(passed(fresh, 9), false, 8*time.Minute)}, want: &api.RuleUDP{Code: "failed", Warning: true, Server: vless}},
		"a failure of its UDP of long ago":          {tcp: vless, udp: vless, states: states{vless: udpTest(passed(fresh, 9), false, time.Hour)}},
		"Shadowsocks through ShadowTLS": {tcp: vless, udp: vless, through: map[string]string{vless: stls}, states: states{vless: passed(fresh, 9), stls: tcpOnly(untestedState)},
			want: &api.RuleUDP{Code: "lost", Warning: true, Lost: &api.UDPLoss{Server: vless, Through: stls}}},
		"Shadowsocks through the best of a source": {tcp: vless, udp: vless, through: map[string]string{vless: "best"}, states: states{vless: passed(fresh, 9), "best": chooses(stls, ""), stls: tcpOnly(untestedState)},
			want: &api.RuleUDP{Code: "lost", Warning: true, Lost: &api.UDPLoss{Server: vless, Through: stls}}},
		"Shadowsocks through a server that carries UDP": {tcp: vless, udp: vless, through: map[string]string{vless: "best"}, states: states{vless: passed(fresh, 9), "best": chooses(stls, spare), spare: passed(fresh, 9)}},
		"a chain of two":            {tcp: vless, udp: vless, through: map[string]string{vless: spare, spare: stls}, states: states{vless: passed(fresh, 9), spare: passed(fresh, 9), stls: tcpOnly(untestedState)}, want: &api.RuleUDP{Code: "lost", Warning: true, Lost: &api.UDPLoss{Server: vless, Through: stls}}},
		"the TCP goes directly too": {tcp: direct, udp: direct, states: states{http: tcpOnly(failed(fresh)), vless: failed(fresh), direct: passed(fresh, 5)}},
		"nothing answers":           {tcp: http, udp: "", states: states{http: tcpOnly(failed(fresh)), vless: tcpOnly(failed(fresh)), spare: tcpOnly(failed(fresh)), direct: failed(fresh)}},
	} {
		t.Run(name, func(t *testing.T) {
			s, fake, _, _ := fakeFixture(t)
			require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(ruleSettings(t.TempDir(), "direct", test.more)), 0o600))
			require.True(t, s.Boot().OK)
			defer s.Stop()
			s.liveRules.udpThrough = test.through
			fake.states = states{urltest: chooses(test.tcp, test.udp), selector: chooses(urltest, urltest)}
			if test.pinned != "" {
				fake.states[selector] = chooses(test.pinned, "")
			}
			for tag, state := range test.states {
				fake.states[tag] = state
			}
			told := s.Rules(context.Background())
			require.Equal(t, test.want, told.Rules[0].UDP)
		})
	}
}

// untestedState is a server no check was made of.
var untestedState = engine.OutboundState{Type: "socks", UDP: true}
