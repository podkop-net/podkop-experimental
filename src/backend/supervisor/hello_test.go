//go:build with_quic && with_utls

package supervisor

import (
	"os"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/cpu"
)

const androidLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.16:443?security=reality&sni=a.example&pbk=jYM97hnBoGvH3Wyf0ExRqCn75nTpzcUVIVb0_q18RvY&sid=01&fp=android#Phone"

// A link with REALITY and the fingerprint of android is refused where it is used as it is. On a CPU
// without the AES instructions it connects with that of Chrome: nothing is told as left out, the
// detector names the hello in use, and only the setting that asks for AES has it refused; the setting
// taken back, it is a server again.
func TestAndroidLinkByTheCPU(t *testing.T) {
	x86, arm64 := cpu.X86.HasAES, cpu.ARM64.HasAES
	defer func() { cpu.X86.HasAES, cpu.ARM64.HasAES = x86, arm64 }()
	f := newFixture(t)
	s := f.supervisor
	write := func(order string) {
		text := leftOutSettings(f.directory, map[string][]string{"own": {goodLink, androidLink}}, [][]string{{"one", "server own"}})
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(strings.Replace(text, "\nconfig source", order+"\nconfig source", 1)), 0o644))
	}
	codes := func(result Result) (found []notice.Code) {
		for _, item := range result.Notices {
			found = append(found, item.Code)
		}
		return found
	}
	fingerprint := func() string {
		for _, server := range engine.ServersOf(s.current.result.Config) {
			if server.Tag == "own: Phone" {
				return server.Fingerprint
			}
		}
		return "no server"
	}

	// with the instructions: refused, as before
	if engine.AESHardware() {
		write("")
		result := s.Boot()
		require.True(t, result.OK, "%s %v", result.Message, f.lines())
		require.Equal(t, []notice.Code{notice.ServerRefused}, codes(result))
		require.Equal(t, "no server", fingerprint())
		s.Stop()
	}

	cpu.X86.HasAES, cpu.ARM64.HasAES = false, false
	f = newFixture(t)
	s = f.supervisor
	write("")
	result := s.Boot()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	defer s.Stop()
	require.Empty(t, codes(result), "%v", f.lines())
	require.Equal(t, "chrome", fingerprint())
	require.Equal(t, 1, f.count("its servers with the TLS fingerprint android connect with that of chrome"), "%v", f.lines())

	write("\toption tls_cipher_order 'aes_first'\n")
	result = s.Apply()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	require.Equal(t, []notice.Code{notice.ServerRefused}, codes(result))
	require.Equal(t, "no server", fingerprint())

	write("")
	result = s.Apply()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	require.Empty(t, codes(result), "%v", f.lines())
	require.Equal(t, "chrome", fingerprint())

	// beside a link that is refused for good: only that one is
	bad := leftOutSettings(f.directory, map[string][]string{"own": {goodLink, androidLink, badRealityLink}}, [][]string{{"one", "server own"}})
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(bad), 0o644))
	result = s.Apply()
	require.True(t, result.OK, "%s %v", result.Message, f.lines())
	require.Len(t, result.Notices, 1)
	require.Equal(t, []string{"Bad"}, result.Notices[0].Names)
	require.Equal(t, "chrome", fingerprint())
}

// The servers of a list are judged with the hello they connect with too.
func TestCheckServersByTheCPU(t *testing.T) {
	x86, arm64 := cpu.X86.HasAES, cpu.ARM64.HasAES
	defer func() { cpu.X86.HasAES, cpu.ARM64.HasAES = x86, arm64 }()
	reasons := func() []string {
		list, err := subscription.ParseList(t.Context(), []byte(androidLink+"\n"+badRealityLink+"\n"), subscription.Codec{Decode: engine.DecodeLink, Normalize: engine.NormalizeOutbound})
		require.NoError(t, err)
		require.Len(t, list.Servers, 2)
		realEngine{}.CheckServers(list.Servers, nil)
		return []string{list.Servers[0].Reason, list.Servers[1].Reason}
	}
	if engine.AESHardware() {
		require.Contains(t, reasons()[0], "unsupported in reality")
	}
	cpu.X86.HasAES, cpu.ARM64.HasAES = false, false
	found := reasons()
	require.Empty(t, found[0])
	require.NotEmpty(t, found[1])
}
