package plan

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The engine refuses a URL test whose interval is longer than its idle timeout, 30 minutes when none
// is given: every group of a longer interval has it as its timeout, and one of a shorter interval has
// none, as before.
func TestIdleTimeoutOfLongInterval(t *testing.T) {
	t.Parallel()
	for interval, idle := range map[string]string{"1m": "", "30m": "", "0.5h": "", "31m": "31m", "1h": "1h", "1d": "1d", "x": ""} {
		result, err := buildRules(t, "\toption urltest_check_interval '"+interval+"'\n"+fallbackSources+
			ruleText("x", row("server", "own", "via pair"), row("fallback", "trio")), nil)
		require.NoError(t, err, interval)
		_, outbounds := outboundsOf(t, result)
		groups := 0
		for tag, outbound := range outbounds {
			if outbound.Type == "urltest" {
				groups++
				require.Equal(t, interval, outbound.Interval, tag)
				require.Equal(t, idle, outbound.IdleTimeout, "%s: %s", interval, tag)
			}
		}
		// the servers of the rule, its fallback and the source it connects through
		require.Equal(t, 3, groups, interval)
	}
}
