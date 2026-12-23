package supervisor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"

	"github.com/stretchr/testify/require"
)

// A change that is refused leaves the lists of the subscriptions kept for the settings before: the user
// takes the change back, or the router restarts and he does it then, and the servers are there without
// a download. An accepted one forgets what it has no use for.
func TestRefusedChangeKeepsTheLists(t *testing.T) {
	const listA, listB = "vless://u1@nl1.example:443?security=tls&sni=nl1.example#NL%201\n", "vless://u2@de1.example:443?security=tls&sni=de1.example#DE%201\n"
	const addressA, addressB = "https://sub.example/A", "https://sub.example/B"
	directory := t.TempDir()
	source := &provider{body: listA}
	options := Options{
		SettingsPath: filepath.Join(directory, "podkop"), RuleSetDir: filepath.Join(directory, "rulesets"),
		StagingDir: filepath.Join(directory, "candidate"), StatePath: filepath.Join(directory, "state"),
		ConfigDir: filepath.Join(directory, "run"), ReadyTimeout: time.Second, System: new(recorder), Engine: &fakeEngine{refuse: map[string]error{}, failing: []string{"dead.lab.example"}},
		SubscriptionDir: filepath.Join(directory, "subscriptions"), Download: source.download,
	}
	dns := "127.0.0.1:9"
	settings := func(name string, address string, tolerance string) {
		text := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '" + dns + "'\n" +
			"\toption cache_path '" + filepath.Join(directory, "cache.db") + "'\n\toption yacd_secret_key 'k'\n\toption urltest_tolerance '" + tolerance + "'\n" +
			"\nconfig source '" + name + "'\n\toption type 'subscription'\n\toption label 'prov'\n\toption url '" + address + "'\n" +
			"\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'main.lab.example'\n" +
			"\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source '" + name + "'\n"
		require.NoError(t, os.WriteFile(options.SettingsPath, []byte(text), 0o644))
	}
	const good, bad = "50", "fast"
	kept := func() []string {
		entries, err := os.ReadDir(options.SubscriptionDir)
		require.NoError(t, err)
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	settings("first", addressA, good)
	s := New(options)
	require.True(t, s.Boot().OK)
	downloadNow(t, s)
	require.Contains(t, string(s.current.result.Config), "nl1.example")

	// renamed in a change whose configuration does not come up, the one before started again
	dns = "dead.lab.example"
	settings("second", addressA, good)
	require.Equal(t, api.OutcomeReturned, s.Apply().Code)
	dns = "127.0.0.1:9"
	require.Equal(t, []string{"first.json"}, kept())

	// renamed in a change that is refused, then a restart with the change taken back
	settings("second", addressA, bad)
	require.Equal(t, api.OutcomeRefused, s.Apply().Code)
	require.Equal(t, []string{"first.json"}, kept())
	require.Equal(t, api.OutcomeRefused, New(options).Boot().Code)
	require.Equal(t, []string{"first.json"}, kept(), "refused at a start")
	settings("first", addressA, good)
	source.refuseAll = true
	s = New(options)
	require.True(t, s.Boot().OK)
	require.Contains(t, string(s.current.result.Config), "nl1.example")
	source.refuseAll = false

	// another address in a change that is refused, its list downloaded all the same: with the change
	// taken back the list is the one of before, with no download
	source.serve(listB)
	settings("first", addressB, bad)
	require.Equal(t, api.OutcomeRefused, s.Apply().Code)
	downloadNow(t, s)
	require.Equal(t, []string{"first.json", "first.old.json"}, kept())
	settings("first", addressA, good)
	require.True(t, s.Apply().OK)
	require.Contains(t, string(s.current.result.Config), "nl1.example")
	require.NotContains(t, string(s.current.result.Config), "de1.example")
	require.Equal(t, []string{"first.json"}, kept())

	// accepted: what the settings no longer have goes
	settings("second", addressB, good)
	require.True(t, s.Apply().OK)
	require.Empty(t, kept())
	downloadNow(t, s)
	require.Equal(t, []string{"second.json"}, kept())
}
