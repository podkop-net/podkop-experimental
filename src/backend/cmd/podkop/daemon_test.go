//go:build linux

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/clock"
	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq"
	"github.com/podkop-net/podkop-experimental/src/backend/logbuf"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/supervisor"
	"github.com/stretchr/testify/require"
)

// The name of the process that started the test is read from the kernel: the daemon refuses
// to run when it is rpcd.
func TestParentName(t *testing.T) {
	require.NotEmpty(t, parentName())
	require.NotEqual(t, "rpcd", parentName())
}

// The daemon and the release command read the files the init script writes and waits by: with another
// path, or none, a restart gives the DNS of the LAN back for a moment, and the release after the stop does
// so in the midst of it. Nothing else would tell: each of them works by itself.
func TestOptionsOfTheInitScript(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../../../../podkop/files/etc/init.d/podkop")
	require.NoError(t, err)
	script := string(content)
	require.Contains(t, script, "\nSTOP_REASON="+stopReasonPath+"\n")
	require.Contains(t, script, "<"+statePath+"\n")

	var told []string
	say := func(level string, message string) { told = append(told, level+": "+message) }
	watch := dnsmasq.NewWatch(say)
	daemon := daemonOptions(say, logbuf.New(1<<10), probe.NewWatcher(), &clock.Keeper{}, watch)
	require.Equal(t, statePath, daemon.StatePath)
	require.Equal(t, endsPath, daemon.EndsPath)
	require.Same(t, watch, daemon.Dnsmasq)
	// beside the others in RAM: a look at the clock of the boot before says nothing
	require.Equal(t, clockPath, clockKeeper(say).UnansweredPath)
	require.Equal(t, filepath.Dir(statePath), filepath.Dir(clockPath))
	release := releaseOptions(say)
	require.NotNil(t, release.Dnsmasq)
	for name, options := range map[string]supervisor.Options{"daemon": daemon, "release": release} {
		require.Equal(t, stopReasonPath, options.StopReasonPath, name)
		// what dnsmasq's part has to say reaches the log
		told = nil
		options.System.(supervisor.Router).DNS.Tell("info", name)
		require.Equal(t, []string{"info: " + name}, told)
	}
}

// A backend that does not get the lock waits for it before it ends: procd starts it again right after, for
// good, and nothing counts such an end. The two are the 5 s at least that lay between two starts before.
func TestLockPatience(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../../../../podkop/files/etc/init.d/podkop")
	require.NoError(t, err)
	respawn := regexp.MustCompile(`procd_set_param respawn 600 (\d+) 0\n`).FindSubmatch(content)
	require.NotNil(t, respawn)
	pause, err := strconv.Atoi(string(respawn[1]))
	require.NoError(t, err)
	require.GreaterOrEqual(t, time.Duration(pause)*time.Second+lockPatience, 5*time.Second)
	require.Greater(t, releasePatience, lockPatience)

	path := filepath.Join(t.TempDir(), "lock")
	held, err := lockFile(path, 0)
	require.NoError(t, err)
	_, err = lockFile(path, 0)
	require.Error(t, err, "another one runs")
	time.AfterFunc(200*time.Millisecond, func() { held.Close() })
	waited, err := lockFile(path, 10*time.Second)
	require.NoError(t, err, "the one that ran has ended meanwhile")
	require.NoError(t, waited.Close())
}
