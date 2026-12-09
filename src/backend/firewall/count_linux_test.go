package firewall

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/stretchr/testify/require"
)

// What Lost tells of a Fingerprint seen and one now.
func TestLost(t *testing.T) {
	seen := Fingerprint{Present: true, Table: 6, Chains: map[string]uint32{"mangle": 6, "mangle_output": 7, "proxy": 4}}
	same := Fingerprint{Present: true, Table: 6, Chains: map[string]uint32{"mangle": 6, "mangle_output": 7, "proxy": 4}}
	require.Empty(t, seen.Lost(same))
	require.Equal(t, "the table", seen.Lost(Fingerprint{}))
	require.Equal(t, "the table", Fingerprint{}.Lost(Fingerprint{}), "nothing seen: the table is still looked at")
	require.Empty(t, Fingerprint{}.Lost(same), "nothing seen: a table that is there is all that is asked")
	require.Equal(t, "the chain proxy", seen.Lost(Fingerprint{Present: true, Table: 5, Chains: map[string]uint32{"mangle": 6, "mangle_output": 7}}))
	require.Equal(t, "rules of the chain mangle (4 of 6 counted), the chain proxy",
		seen.Lost(Fingerprint{Present: true, Table: 5, Chains: map[string]uint32{"mangle": 4, "mangle_output": 7}}))
	require.Equal(t, "a set of the table (5 of 6 objects)", seen.Lost(Fingerprint{Present: true, Table: 5, Chains: same.Chains}))
	// more than was seen (another program's rule or chain) is no loss
	require.Empty(t, seen.Lost(Fingerprint{Present: true, Table: 7, Chains: map[string]uint32{"mangle": 7, "mangle_output": 7, "proxy": 4, "theirs": 1}}))
}

// Count reads what the kernel counts of the table: the use of each chain is its rules (and
// the jumps to it), the elements of a set change nothing, and what goes of the table shows.
func TestCount(t *testing.T) {
	needNft(t)
	_ = Remove()
	t.Cleanup(func() { _ = Remove() })
	none, err := Count()
	require.NoError(t, err)
	require.False(t, none.Present)
	require.Equal(t, "the table", none.Lost(none))

	first := &Plan{Intent: dataplane.Intent{Interfaces: []string{"br-lan"}, ExcludeNTP: true}, Subnets: RangesOf(prefixes("8.8.8.0/24")),
		Groups: []Group{{Set: "voice", Protocol: 17, Ports: []PortRange{{50000, 65535}}, Ranges: RangesOf(prefixes("66.22.192.0/18"))}}}
	require.NoError(t, Update(nil, first))
	seen, err := Count()
	require.NoError(t, err)
	require.True(t, seen.Present)
	require.Empty(t, seen.Lost(seen))
	// each chain of nft's listing is counted, with at least its rules
	listing := nft(t, "-a", "list", "table", "inet", tableName)
	chains := regexp.MustCompile(`(?m)^\tchain (\S+) \{`).FindAllStringSubmatch(listing, -1)
	require.Len(t, seen.Chains, len(chains), listing)
	// the rules of a chain are the lines two tabs in (the table and the chain have handles too)
	ruleLine := regexp.MustCompile(`(?m)^\t\t[^\t].*# handle \d+$`)
	for _, chain := range chains {
		rules := len(ruleLine.FindAllString(nft(t, "-a", "list", "chain", "inet", tableName, chain[1]), -1))
		require.NotZero(t, rules, "chain %s: %s", chain[1], listing)
		require.GreaterOrEqual(t, seen.Chains[chain[1]], uint32(rules), "chain %s: %s", chain[1], listing)
	}
	require.NotZero(t, seen.Table)

	// a set refilled by what differs: the counts stay
	second := &Plan{Intent: first.Intent, Subnets: RangesOf(prefixes("8.8.8.0/24", "1.1.1.0/24")), Groups: first.Groups}
	require.NoError(t, Update(first, second))
	now, err := Count()
	require.NoError(t, err)
	require.Equal(t, seen, now, "a change of a set's elements changed the counts")

	// a rule deleted by hand
	handle := regexp.MustCompile(`udp dport 123 .*# handle (\d+)`).FindStringSubmatch(nft(t, "-a", "list", "chain", "inet", tableName, "mangle"))
	require.NotNil(t, handle, "no NTP rule in mangle")
	nft(t, "delete", "rule", "inet", tableName, "mangle", "handle", handle[1])
	now, err = Count()
	require.NoError(t, err)
	want := "rules of the chain mangle (" + strconv.FormatUint(uint64(seen.Chains["mangle"]-1), 10) + " of " + strconv.FormatUint(uint64(seen.Chains["mangle"]), 10) + " counted)"
	require.Equal(t, want, seen.Lost(now))

	// set up again; another program's rule in the table is no loss
	require.NoError(t, Update(nil, second))
	seen, err = Count()
	require.NoError(t, err)
	nft(t, "add", "rule", "inet", tableName, "mangle", "counter")
	now, err = Count()
	require.NoError(t, err)
	require.Empty(t, seen.Lost(now))

	// the table deleted (fw4 flush)
	nft(t, "delete", "table", "inet", tableName)
	now, err = Count()
	require.NoError(t, err)
	require.Equal(t, "the table", seen.Lost(now))
}
