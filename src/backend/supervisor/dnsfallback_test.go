package supervisor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The status tells that the engine does not ask the provider's DNS in place of silent servers, which it
// was told when the process began (the init script by dns_fallback of the settings): the check of the DNS
// says who looks the names up by it.
func TestStatusTellsTheDNSFallback(t *testing.T) {
	var log []string
	s, _, _ := endsFixture(t, t.TempDir(), &log)
	t.Setenv("SING_BOX_DNS_FALLBACK", "1")
	require.False(t, s.Status().DNSFallbackOff)
	t.Setenv("SING_BOX_DNS_FALLBACK", "")
	require.True(t, s.Status().DNSFallbackOff)
}

// The DNS servers of the provider are those the instance that runs asks; none when nothing runs.
func TestProviderDNSOfWhatRuns(t *testing.T) {
	var log []string
	s, _, _ := endsFixture(t, t.TempDir(), &log)
	require.Empty(t, s.ProviderDNS())
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Equal(t, []string{"192.0.2.53"}, s.ProviderDNS())
	s.Stop()
	require.Empty(t, s.ProviderDNS())
}
