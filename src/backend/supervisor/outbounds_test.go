package supervisor

import (
	"context"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"

	"github.com/stretchr/testify/require"
)

// The page and the commands ask the sing-box that runs of its outbounds, in process: what it
// answers, and why it did not, comes as they read it; with nothing running there is no answer.
func TestOutboundsOfWhatRuns(t *testing.T) {
	s, fake, _, settings := fakeFixture(t)
	fake.delays = map[string]uint16{"s1": 42}
	_, running := s.Outbounds()
	require.False(t, running)
	_, running = s.TestOutbound("s1", "http://check.example/", time.Second)
	require.False(t, running)
	_, running = s.TestGroup(context.Background(), "main-urltest-out", time.Second)
	require.False(t, running)
	_, running = s.Choose("main-out", "s1")
	require.False(t, running)

	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	listed, running := s.Outbounds()
	require.True(t, running)
	require.JSONEq(t, `{"proxies":{"direct-out":{"type":"Direct"}}}`, string(listed))
	tested, running := s.TestOutbound("s1", "http://check.example/", time.Second)
	require.True(t, running)
	require.Equal(t, api.OutboundTest{Delay: 42}, tested)
	tested, running = s.TestOutbound("s2", "http://check.example/", time.Second)
	require.True(t, running)
	require.Equal(t, api.OutboundTest{Error: "Resource not found"}, tested)
	round, running := s.TestGroup(context.Background(), "main-urltest-out", time.Second)
	require.True(t, running)
	require.Equal(t, api.GroupTest{Delays: map[string]uint16{"s1": 42}}, round)
	fake.offline = true
	round, _ = s.TestGroup(context.Background(), "main-urltest-out", time.Second)
	require.Equal(t, api.GroupTest{NotTested: true}, round, "no server is silent for that")
	round, _ = s.TestGroup(context.Background(), "s1", time.Second)
	require.Equal(t, api.GroupTest{Error: "Resource not found"}, round)
	for choice, want := range map[[2]string]string{
		{"main-out", "s1"}: "", {"main-out", "s2"}: api.ChoiceNoMember,
		{"main-urltest-out", "s1"}: api.ChoiceNotSelector, {"other-out", "s1"}: api.ChoiceNoGroup,
	} {
		got, running := s.Choose(choice[0], choice[1])
		require.True(t, running)
		require.Equal(t, want, got.Error, choice)
	}
	require.Equal(t, []map[string]string{{"main-out": "s1"}}, fake.selected)

	s.Stop()
	_, running = s.Outbounds()
	require.False(t, running)
}
