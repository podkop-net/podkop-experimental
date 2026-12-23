package supervisor

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
)

// A firewall that could not be set up at a change is told, not called applied, and the regular check
// sets it up: at its next look, then after 1, 2, 4, 8 and every 10 minutes, not at every look while
// the cause stays.
func TestCheckFinishesAFailedFirewall(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	var log []string
	s.options.Log = func(level string, message string) { log = append(log, "["+level+"] "+message) }
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	// the first look takes the DNS over again
	s.keepDataplane()
	system.take()

	settings("two.lab.example", "61")
	system.firewallFails = 1000
	result := s.Apply()
	require.Equal(t, api.OutcomeIncomplete, result.Code)
	require.False(t, result.OK)
	require.Equal(t, "sing-box runs the settings, but podkop could not set up the firewall: the firewall fails; it is tried again by itself", result.Message)
	require.Equal(t, result, s.Status().Last)
	require.True(t, s.Running())
	require.Equal(t, []string{"routing", "firewall update"}, system.take())

	// how many checks of one each 30 seconds the cause stays for: the time is moved, not waited for
	var tried []time.Duration
	for after := checkInterval; after <= 40*time.Minute; after += checkInterval {
		if !s.finishAt.IsZero() {
			s.finishAt = s.finishAt.Add(-checkInterval)
		}
		s.keepDataplane()
		if calls := system.take(); len(calls) > 0 {
			require.Equal(t, []string{"routing", "firewall"}, calls, "a try sets the whole table up")
			tried = append(tried, after)
		}
	}
	require.Len(t, tried, 7, "%v", tried)
	for place, wait := range []time.Duration{1, 2, 4, 8, 10, 10} {
		require.InDelta(t, wait*time.Minute, tried[place+1]-tried[place], float64(checkInterval), "%v", tried)
	}
	require.Equal(t, checkInterval, tried[0])
	require.Equal(t, api.OutcomeIncomplete, s.Status().Last.Code)
	errorsTold := 0
	for _, line := range log {
		if strings.HasPrefix(line, "[error]") {
			errorsTold++
		}
	}
	require.Equal(t, 1, errorsTold, "%v", log)

	// the cause is gone
	system.firewallFails = 0
	s.finishAt = time.Now()
	s.keepDataplane()
	require.Equal(t, []string{"routing", "firewall", "dns"}, system.take())
	require.NotNil(t, s.current.firewall)
	last := s.Status().Last
	require.True(t, last.OK)
	require.Equal(t, api.OutcomeApplied, last.Code)
	require.Contains(t, last.Message, "is set up")
	s.keepDataplane()
	require.Empty(t, system.take())
}

// What may have changed the cause is a try at once, whatever the last tries came to: an apply, a
// change of the network, another list. An apply that is refused stays the last result.
func TestFinishAtOnce(t *testing.T) {
	s, fake, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	fail := func() {
		t.Helper()
		system.firewallFails = 3
		require.Equal(t, api.OutcomeIncomplete, s.Apply().Code)
		s.keepDataplane()
		s.finishAt = time.Now()
		s.keepDataplane()
		require.Zero(t, system.firewallFails)
		system.take()
		s.keepDataplane()
		require.Empty(t, system.take(), "not at the next look")
	}
	fail()
	require.True(t, s.Apply().OK)
	fail()
	require.Contains(t, s.restoreRouting(), "what could not be set up before is set up now")
	require.True(t, s.Status().Last.OK)
	fail()
	s.refreshFirewall()
	require.True(t, s.Status().Last.OK)
	fail()
	fake.refuse[`"rewrite_ttl": 61`] = os.ErrInvalid
	settings("one.lab.example", "61")
	require.Equal(t, api.OutcomeRefused, s.Apply().Code)
	s.refreshFirewall()
	require.Nil(t, s.current.unfinished)
	require.Equal(t, api.OutcomeRefused, s.Status().Last.Code, "the settings read last are still refused")
}

// The sets that could not be brought to a new list, and a table that could not be put back, are told
// and tried again the same way.
func TestCheckFinishesFailedSets(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	// the first look takes the DNS over again
	s.keepDataplane()
	system.take()
	system.firewallFails = 1
	s.refreshFirewall()
	require.Equal(t, []string{"firewall update"}, system.take())
	last := s.Status().Last
	require.Equal(t, api.OutcomeIncomplete, last.Code)
	require.Contains(t, last.Message, "could not update the firewall sets: the firewall fails")
	s.keepDataplane()
	require.Equal(t, []string{"routing", "firewall", "dns"}, system.take())
	require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)

	system.firewallGone, system.firewallFails = true, 1
	s.keepDataplane()
	require.Equal(t, []string{"firewall"}, system.take())
	require.Equal(t, api.OutcomeIncomplete, s.Status().Last.Code)
	s.keepDataplane()
	require.Empty(t, system.take(), "that was the first try")
	s.finishAt = time.Now()
	s.keepDataplane()
	require.Equal(t, []string{"routing", "firewall", "dns"}, system.take())
	require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
}

// The routing that could not be set up keeps the firewall from being set up: both are done once it can.
func TestCheckFinishesAFailedRouting(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	// the first look takes the DNS over again
	s.keepDataplane()
	system.take()
	system.routingError = errors.New("no such device")
	settings("two.lab.example", "61")
	result := s.Apply()
	require.Equal(t, api.OutcomeIncomplete, result.Code)
	require.Contains(t, result.Message, "could not set up the routing: no such device")
	system.take()
	system.routingError = nil
	s.keepDataplane()
	require.Equal(t, []string{"routing", "firewall", "dns"}, system.take())
	require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
}

// A firewall that fails with IPv6 and then without it did not fail for IPv6: once the cause is gone,
// IPv6 goes through podkop again too. One that fails for IPv6 alone leaves IPv6 out, as at a start.
func TestCheckFinishesWithIPv6(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	system.ipv6 = true
	write := func(name string, ttl string) {
		settings(name, ttl)
		content, err := os.ReadFile(s.options.SettingsPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(string(content), "config settings 'settings'\n", "config settings 'settings'\n\toption ipv6_routing 'podkop'\n", 1)), 0o644))
	}
	write("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	// the first look takes the DNS over again
	s.keepDataplane()
	require.True(t, s.current.ipv6())
	fail := func(ttl string) {
		t.Helper()
		system.firewallFails = 1000
		write("two.lab.example", ttl)
		result := s.Apply()
		require.Equal(t, api.OutcomeIncomplete, result.Code)
		s.keepDataplane()
		system.firewallFails = 0
		system.take()
		s.finishAt = time.Now()
		s.keepDataplane()
		require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
	}
	fail("61")
	require.Equal(t, []string{"routing ipv6", "firewall", "dns"}, system.take())
	require.True(t, s.current.ipv6())
	require.True(t, system.plans[len(system.plans)-1].IPv6)
	require.Empty(t, s.Status().Last.Notices)

	system.firewallFailsIPv6 = true
	fail("62")
	require.Equal(t, []string{"routing ipv6", "firewall", "routing", "firewall", "dns"}, system.take())
	require.False(t, s.current.ipv6())
	require.Equal(t, notice.IPv6Failed, s.Status().Last.Notices[0].Code)
	s.keepDataplane()
	require.Empty(t, system.take())
}

// Settings that cannot even be read are refused as well: a repair afterwards does not tell them as
// applied, and what waits for an apply that takes the lists goes on waiting.
func TestFinishAfterUnreadableSettings(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	system.firewallFails = 1
	s.refreshFirewall()
	require.Equal(t, api.OutcomeIncomplete, s.Status().Last.Code)
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte("config settings 'settings"), 0o644))
	refused := s.Apply()
	require.Equal(t, api.OutcomeRefused, refused.Code)
	s.subscriptions.applyFailures = 1
	s.keepDataplane()
	require.Nil(t, s.current.unfinished)
	require.Equal(t, refused, s.Status().Last)
	require.Equal(t, 1, s.subscriptions.applyFailures)
	settings("one.lab.example", "60")
	require.Equal(t, api.OutcomeApplied, s.Apply().Code)
}

// While the check waits for its next try, a table that went is a try at its next look, as is one that came
// back: it is not left away for ten minutes, with nothing that takes the FakeIP traffic. A table that is not
// there and cannot be made is not tried at every look.
func TestCheckFinishesAGoneTableAtOnce(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	system.firewallFails = 1000
	s.refreshFirewall()
	for range 5 {
		s.finishAt = time.Now()
		s.keepDataplane()
	}
	system.take()
	s.keepDataplane()
	require.Empty(t, system.take(), "nothing changed")

	for _, gone := range []bool{true, false, true} {
		system.firewallGone = gone
		s.keepDataplane()
		require.Equal(t, []string{"routing", "firewall"}, system.take(), "gone: %v", gone)
		s.keepDataplane()
		require.Empty(t, system.take(), "gone: %v, still", gone)
	}

	system.firewallGone, system.firewallFails = false, 0
	s.keepDataplane()
	require.Nil(t, s.current.unfinished)
	require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
}

// What the regular check cannot put back is told as what an apply could not set up: the names of the rules
// go directly while dnsmasq does not ask podkop, and the status said that all is well. Once a look brings it
// back the settings are told as applied at that look, not at the next due try.
func TestCheckTellsWhatItCannotPutBack(t *testing.T) {
	for name, test := range map[string]struct {
		take, cure func(system *recorder)
		message    string
	}{
		"dns": {
			take: func(system *recorder) {
				system.dnsStamp, system.dnsOurs, system.dnsError = "other", false, errors.New("no space left on device")
			},
			cure:    func(system *recorder) { system.dnsError = nil },
			message: "point the DNS of the LAN at the backend: no space left on device",
		},
		"routing": {
			take:    func(system *recorder) { system.routingGone, system.routingError = true, errors.New("no such device") },
			cure:    func(system *recorder) { system.routingGone, system.routingError = false, nil },
			message: "put the routing back: no such device",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, system, settings := fakeFixture(t)
			var log []string
			s.options.Log = func(level string, message string) { log = append(log, "["+level+"] "+message) }
			settings("one.lab.example", "60")
			require.True(t, s.Boot().OK)
			defer s.Stop()
			s.keepDataplane()
			system.take()
			test.take(system)
			for range 5 {
				s.keepDataplane()
			}
			last := s.Status().Last
			require.Equal(t, api.OutcomeIncomplete, last.Code)
			require.Equal(t, "sing-box runs the settings, but podkop could not "+test.message+"; it is tried again by itself", last.Message)
			require.NotContains(t, system.take(), "firewall", "the table is as it should be")
			told := 0
			for _, line := range log {
				if strings.HasPrefix(line, "[error]") {
					told++
				}
			}
			require.LessOrEqual(t, told, 2, "%v", log)
			test.cure(system)
			s.keepDataplane()
			if name == "routing" {
				s.finishAt = time.Now()
				s.keepDataplane()
			}
			require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
			require.Nil(t, s.current.unfinished)
			system.take()
			s.keepDataplane()
			require.Empty(t, system.take())
		})
	}
}

// A DNS an apply could not point at podkop, taken over by the next look of the check, ends "in part" then.
func TestCheckFinishesWithTheDNS(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	settings("two.lab.example", "61")
	system.dnsStamp, system.dnsOurs, system.dnsError = "other", false, errors.New("no space left on device")
	require.Equal(t, api.OutcomeIncomplete, s.Apply().Code)
	for range 3 {
		s.finishAt = time.Now()
		s.keepDataplane()
	}
	require.True(t, s.finishAt.After(time.Now().Add(checkInterval)), "the next try is not due at the next look")
	system.dnsError = nil
	s.keepDataplane()
	require.True(t, system.dnsOurs)
	require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
}

// While the DNS is what is missing, a try that fails at the firewall leaves a table that may be half filled:
// the next apply sets the whole table up, not what differs from the plan of before.
func TestApplyAfterAFirewallThatFailedBesideTheDNS(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	system.dnsStamp, system.dnsOurs, system.dnsError = "other", false, errors.New("no space left on device")
	s.keepDataplane()
	require.NotNil(t, s.current.firewall, "the table is as it should be")
	system.firewallFails = 1
	s.refreshFirewall()
	require.ErrorContains(t, s.current.unfinished, "set up the firewall")
	require.Nil(t, s.current.firewall)
	system.dnsError = nil
	system.take()
	settings("two.lab.example", "60")
	require.Equal(t, api.OutcomeApplied, s.Apply().Code)
	calls := system.take()
	require.Contains(t, calls, "firewall")
	require.NotContains(t, calls, "firewall update")
}

// A rule-set file that cannot be written while sing-box runs (a full /tmp) is told and tried again, by the
// check, by an apply and by a new sing-box: the name added to the list went directly while podkop said
// "applied", until it was started anew. Nothing around sing-box is set up again for it.
func TestCheckWritesAFileAgain(t *testing.T) {
	for _, way := range []string{"check", "apply", "restart", "another sing-box meanwhile"} {
		t.Run(way, func(t *testing.T) {
			s, fake, system, settings := fakeFixture(t)
			settings("one.lab.example", "60")
			require.True(t, s.Boot().OK)
			defer s.Stop()
			s.keepDataplane()
			told := 0
			s.options.Log = func(level string, message string) {
				if level == "error" {
					told++
				}
			}
			path := s.current.result.FileOrder[0]
			holds := func(name string) {
				t.Helper()
				content, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Contains(t, string(content), name)
			}
			holds("one.lab.example")
			full, tries := true, 0
			defer func(write func(path string, content []byte) error) { writeRuleSet = write }(writeRuleSet)
			write := writeRuleSet
			writeRuleSet = func(path string, content []byte) error {
				if tries++; full {
					return &os.PathError{Op: "write", Path: path + "." + strconv.Itoa(tries), Err: syscall.ENOSPC}
				}
				return write(path, content)
			}
			settings("two.lab.example", "60")
			result := s.Apply()
			require.Len(t, fake.built, 1)
			require.Equal(t, api.OutcomeIncomplete, result.Code)
			require.Equal(t, "sing-box runs the settings, but podkop could not write the rule-set file "+path+": no space left on device; it is tried again by itself", result.Message)
			system.take()
			s.keepDataplane()
			require.Equal(t, api.OutcomeIncomplete, s.Status().Last.Code)
			require.NotContains(t, strings.Join(system.take(), " "), "firewall")
			holds("one.lab.example")
			if way == "another sing-box meanwhile" {
				// it runs with the list as it was, and is not given up for it: with none every site goes directly
				settings("three.lab.example", "61")
				require.Equal(t, api.OutcomeIncomplete, s.Apply().Code)
				require.Len(t, fake.built, 2)
				settings("two.lab.example", "62")
				fake.silent = []string{`"rewrite_ttl": 62`}
				require.Equal(t, api.OutcomeReturned, s.Apply().Code)
				require.Contains(t, string(s.current.result.Files[path]), "three.lab.example")
				holds("one.lab.example")
				full = false
				s.finishAt = time.Now()
				s.keepDataplane()
				holds("three.lab.example")
				require.Equal(t, api.OutcomeReturned, s.Status().Last.Code)
				return
			}
			full = false
			switch way {
			case "check":
				full = true
				for range 3 {
					s.finishAt = time.Now()
					s.keepDataplane()
				}
				require.Equal(t, 1, told, "one line for one failure")
				full = false
				s.finishAt = time.Now()
				s.keepDataplane()
			case "apply":
				require.Equal(t, api.OutcomeApplied, s.Apply().Code)
			case "restart":
				settings("two.lab.example", "61")
				require.Equal(t, api.OutcomeApplied, s.Apply().Code)
				require.Len(t, fake.built, 2)
			}
			holds("two.lab.example")
			require.Equal(t, api.OutcomeApplied, s.Status().Last.Code)
		})
	}
}

// A file that is not there at all keeps sing-box from starting: nothing runs, and the start is tried again.
func TestStartWithoutAFile(t *testing.T) {
	s, fake, _, settings := fakeFixture(t)
	defer func(write func(path string, content []byte) error) { writeRuleSet = write }(writeRuleSet)
	writeRuleSet = func(path string, content []byte) error { return errors.New("no space left on device") }
	settings("one.lab.example", "60")
	result := s.Boot()
	require.Equal(t, api.OutcomeRetrying, result.Code)
	require.Contains(t, result.Message, "no space left on device")
	require.Empty(t, fake.built)
	require.False(t, s.Running())
}
