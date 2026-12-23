//go:build with_utls

package engine

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/cpu"
)

// withoutAES hides the AES instructions of this CPU from AESHardware for a test; the engine itself
// looked at them when the program started.
func withoutAES(t *testing.T) {
	x86, arm64 := cpu.X86.HasAES, cpu.ARM64.HasAES
	cpu.X86.HasAES, cpu.ARM64.HasAES = false, false
	t.Cleanup(func() { cpu.X86.HasAES, cpu.ARM64.HasAES = x86, arm64 })
	require.False(t, AESHardware())
}

// REALITY takes no hello of android and 360. On a CPU without the AES instructions such a link connects
// with that of Chrome, so it can be used, unless the settings keep its own.
func TestCheckLinkWithTheHelloInUse(t *testing.T) {
	const reality = "vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@example.org:443?security=reality&sni=example.org&pbk=jYM97hnBoGvH3Wyf0ExRqCn75nTpzcUVIVb0_q18RvY&sid=01&fp="
	// (a 32-bit ARM or a MIPS has none of these instructions: the second half is all there is)
	if AESHardware() {
		for _, fingerprint := range []string{"android", "360"} {
			require.ErrorContains(t, CheckLink(reality+fingerprint, false), "is unsupported in reality")
		}
		require.NoError(t, CheckLink(reality+"safari", false))
	}
	withoutAES(t)
	for _, fingerprint := range []string{"android", "360", "safari", "chrome"} {
		require.NoError(t, CheckLink(reality+fingerprint, false))
	}
	require.ErrorContains(t, CheckLink(reality+"android", true), "is unsupported in reality")
	// what else is wrong with a link is told as ever
	require.Error(t, CheckLink("vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@example.org:443?security=reality&pbk=none&fp=android", false))
}

func TestHelloInUse(t *testing.T) {
	const own = `{"type":"vless","server_port":443,"tls":{"utls":{"enabled":true,"fingerprint":"qq"}}}`
	const ordered = `{"tls":{"utls":{"fingerprint":"qq","cipher_order":"auto"}}}`
	const legs = `{"tls":{"utls":{"fingerprint":"firefox"}},"transport":{"download":{"tls":{"utls":{"fingerprint":"ios"}}}}}`
	if AESHardware() {
		require.Equal(t, own, string(HelloInUse([]byte(own))))
	}
	withoutAES(t)
	require.JSONEq(t, `{"type":"vless","server_port":443,"tls":{"utls":{"enabled":true,"fingerprint":"chrome"}}}`, string(HelloInUse([]byte(own))))
	require.JSONEq(t, `{"tls":{"utls":{"fingerprint":"firefox"}},"transport":{"download":{"tls":{"utls":{"fingerprint":"chrome"}}}}}`, string(HelloInUse([]byte(legs))))
	for _, same := range []string{ordered, `{"type":"direct"}`, `{"tls":true,"transport":"ws"}`, `null`, `no JSON`} {
		require.Equal(t, same, string(HelloInUse([]byte(same))))
	}
}
