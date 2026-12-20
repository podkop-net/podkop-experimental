package subscription

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStore(t *testing.T) {
	t.Parallel()
	store := Store{Dir: filepath.Join(t.TempDir(), "subscriptions")}
	_, found := store.Load("prov1", "https://a.example/sub/1")
	require.False(t, found)
	servers, err := Parse([]byte("vless://u1@a.example:443#A\nbad://b#B\n"), fakeDecode)
	require.NoError(t, err)
	saved := &Saved{Address: AddressKey("https://a.example/sub/1"), Changed: time.Unix(1700000000, 0).UTC(), Route: "direct", Servers: servers}
	require.NoError(t, store.Save("prov1", saved))
	info, err := os.Stat(filepath.Join(store.Dir, "prov1.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	loaded, found := store.Load("prov1", "https://a.example/sub/1")
	require.True(t, found)
	require.Equal(t, saved.Servers[0].Name, loaded.Servers[0].Name)
	require.True(t, SameServers(servers, loaded.Servers))
	// another address: the list is not of it
	_, found = store.Load("prov1", "https://a.example/sub/2")
	require.False(t, found)
	require.NoError(t, store.Save("prov2", saved))
	store.Keep([]string{"prov2"})
	_, found = store.Load("prov1", "https://a.example/sub/1")
	require.False(t, found)
	_, found = store.Load("prov2", "https://a.example/sub/1")
	require.True(t, found)
}

func TestCheck(t *testing.T) {
	t.Parallel()
	servers, err := Parse([]byte("vless://u1@a.example:443#A\nvmess://u2@b.example:443#B\nbad://c#C\n"), fakeDecode)
	require.NoError(t, err)
	var configurations []string
	checkAll := func(configuration []byte) error {
		configurations = append(configurations, string(configuration))
		if strings.Contains(string(configuration), "vmess") {
			return errors.New("outbounds[1]: unknown outbound type: vmess")
		}
		return nil
	}
	checkOne := func(link string) error {
		if strings.HasPrefix(link, "vmess") {
			return errors.New("vmess outbound is not included in this build: podkop-exp-full has it")
		}
		return nil
	}
	verdicts := Check(servers, nil, checkAll, checkOne)
	require.Len(t, configurations, 1)
	require.Contains(t, configurations[0], `{"tag":"check-0","server":"a.example"`)
	require.True(t, servers[0].Usable())
	require.Equal(t, "vmess outbound is not included in this build: podkop-exp-full has it", servers[1].Reason)
	require.False(t, servers[2].Usable())
	require.Len(t, verdicts, 2)
	// known servers are not built again
	again, err := Parse([]byte("vless://u1@a.example:443#A2\nvmess://u2@b.example:443#B2\n"), fakeDecode)
	require.NoError(t, err)
	Check(again, verdicts, checkAll, checkOne)
	require.Len(t, configurations, 1)
	require.Equal(t, "vmess outbound is not included in this build: podkop-exp-full has it", again[1].Reason)
}

// A list kept by another sing-box is made ready to be checked again: a server with an ID is
// decoded again and loses the reason it had, or takes the one it gets now; one without an ID
// keeps its own. Check then builds the servers decoded again, with nothing known.
func TestSavedAgain(t *testing.T) {
	t.Parallel()
	store := Store{Dir: filepath.Join(t.TempDir(), "subscriptions")}
	servers, err := Parse([]byte("vless://u1@a.example:443#A\nbad://b#B\nvless://u3@c.example:443#C\n"), fakeDecode)
	require.NoError(t, err)
	servers[0].Reason = "the other sing-box could not build it"
	address := "https://a.example/sub/1"
	require.NoError(t, store.Save("prov1", &Saved{Address: AddressKey(address), Servers: servers, Engine: "other"}))
	kept, found := store.Load("prov1", address)
	require.True(t, found)
	id := kept.Servers[0].ID
	require.Equal(t, 1, kept.Again(fakeDecode), "C only was usable")
	require.Equal(t, "", kept.Servers[0].Reason)
	require.Equal(t, id, kept.Servers[0].ID)
	require.Equal(t, "unsupported link type", kept.Servers[1].Reason, "a link that could not be decoded keeps its reason")
	built := 0
	verdicts := Check(kept.Servers, nil, func(configuration []byte) error {
		built++
		return errors.New("refused")
	}, func(link string) error {
		if strings.Contains(link, "c.example") {
			return errors.New("unknown transport")
		}
		return nil
	})
	require.Equal(t, 1, built)
	require.Equal(t, map[string]string{id: "", kept.Servers[2].ID: "unknown transport"}, verdicts)

	refusing := func(link string) ([]byte, []string, error) { return nil, nil, errors.New("unsupported link type") }
	again, found := store.Load("prov1", address)
	require.True(t, found)
	again.Again(refusing)
	require.Equal(t, "unsupported link type", again.Servers[0].Reason)
	require.Equal(t, id, again.Servers[0].ID)
}
