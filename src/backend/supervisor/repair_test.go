package supervisor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// One update that fails, at a change or for a list that came, is not told as applied, and the next look
// of the check repairs it: the table stayed as it was before, so nothing looked amiss to the check.
func TestOneFailedUpdateIsRepaired(t *testing.T) {
	s, _, system, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	require.True(t, s.Boot().OK)
	defer s.Stop()
	s.keepDataplane()
	for _, change := range []func(){
		func() { settings("two.lab.example", "61"); s.Apply() },
		s.refreshFirewall,
	} {
		system.firewallFails = 1
		change()
		require.Zero(t, system.firewallFails)
		require.False(t, s.Status().Last.OK, "%v", s.Status().Last)
		system.take()
		s.keepDataplane()
		require.Contains(t, system.take(), "firewall")
		require.True(t, s.Status().Last.OK, "%v", s.Status().Last)
	}
}
