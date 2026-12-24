package dnsmasq

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const confFile = "/var/etc/dnsmasq.conf.cfg01411c"

// fakeProcess puts a process into a /proc under root: its name, its mount namespace, its
// command line and, when loaded is not empty, the configuration file it sees in its jail.
func fakeProcess(t *testing.T, root string, pid int, name string, namespace string, loaded string) {
	t.Helper()
	directory := filepath.Join(root, "proc", strconv.Itoa(pid))
	require.NoError(t, os.MkdirAll(filepath.Join(directory, "ns"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "comm"), []byte(name+"\n"), 0o644))
	require.NoError(t, os.Symlink(namespace, filepath.Join(directory, "ns", "mnt")))
	commandLine := "/usr/sbin/dnsmasq\x00-C\x00" + confFile + "\x00-k\x00-x\x00/var/run/dnsmasq/dnsmasq.cfg01411c.pid\x00"
	require.NoError(t, os.WriteFile(filepath.Join(directory, "cmdline"), []byte(commandLine), 0o644))
	if loaded != "" {
		inJail := filepath.Join(directory, "root", confFile)
		require.NoError(t, os.MkdirAll(filepath.Dir(inJail), 0o755))
		require.NoError(t, os.WriteFile(inJail, []byte(loaded), 0o644))
	}
}

func fakeRoot(t *testing.T, written string) string {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "proc", "self", "ns"), 0o755))
	require.NoError(t, os.Symlink("mnt:[4026531840]", filepath.Join(root, "proc", "self", "ns", "mnt")))
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, confFile)), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, confFile), []byte(written), 0o644))
	return root
}

// A dnsmasq in a jail whose file differs from the file of the system is found; one that
// sees the same file, one outside a jail and another program are not.
func TestFindStale(t *testing.T) {
	root := fakeRoot(t, "server=127.0.0.42\nno-resolv\n")
	fakeProcess(t, root, 300, "ujail", "mnt:[4026532001]", "")
	fakeProcess(t, root, 310, "dnsmasq", "mnt:[4026532001]", "server=127.0.0.42\nno-resolv\n")
	_, found := findStale(root)
	require.False(t, found)

	// outside a jail it reads the file of the system: what it loaded cannot be seen
	fakeProcess(t, root, 320, "dnsmasq", "mnt:[4026531840]", "resolv-file=/tmp/resolv.conf.d/resolv.conf.auto\n")
	_, found = findStale(root)
	require.False(t, found)

	fakeProcess(t, root, 330, "dnsmasq", "mnt:[4026532002]", "resolv-file=/tmp/resolv.conf.d/resolv.conf.auto\n")
	stale, found := findStale(root)
	require.True(t, found)
	require.Equal(t, 330, stale.PID)
	require.Equal(t, confFile, stale.File)
	require.Len(t, stale.Digest, 16)

	// a new file of the system is another case
	require.NoError(t, os.WriteFile(filepath.Join(root, confFile), []byte("server=127.0.0.42\nno-resolv\ncache-size=0\n"), 0o644))
	again, found := findStale(root)
	require.True(t, found)
	require.NotEqual(t, stale.Digest, again.Digest)
}

// A dnsmasq whose init script would start a process, with none running, is absent; not one
// whose script is gone or not enabled, nor one whose every section is disabled, nor one that
// runs.
func TestFindAbsent(t *testing.T) {
	root := fakeRoot(t, "server=127.0.0.42\n")
	fakeProcess(t, root, 300, "ujail", "mnt:[4026532001]", "")
	dhcp := func(content string) {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "etc", "config"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "config", "dhcp"), []byte(content), 0o644))
	}
	dhcp("config dnsmasq\n\toption domainneeded '1'\n\nconfig dhcp 'lan'\n\toption interface 'lan'\n")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc", "rc.d"), 0o755))
	require.NoError(t, os.Symlink("../init.d/dnsmasq", filepath.Join(root, "etc", "rc.d", "S19dnsmasq")))
	require.False(t, absent(root), "the init script is gone (the link dangles)")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc", "init.d"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "init.d", "dnsmasq"), []byte("#!/bin/sh /etc/rc.common\n"), 0o755))
	require.True(t, absent(root))
	require.NoError(t, os.Remove(filepath.Join(root, "etc", "rc.d", "S19dnsmasq")))
	require.False(t, absent(root), "not enabled")
	require.NoError(t, os.Symlink("../init.d/dnsmasq", filepath.Join(root, "etc", "rc.d", "S19dnsmasq")))

	// the DNS moved to another server: the section disabled, the service still enabled
	dhcp("config dnsmasq\n\toption disabled '1'\n\nconfig dhcp 'lan'\n\toption interface 'lan'\n")
	require.False(t, absent(root), "every section disabled")
	dhcp("config dnsmasq\n\toption disabled '1'\n\nconfig dnsmasq 'guest'\n\toption disabled 'no'\n")
	require.True(t, absent(root), "another section starts one")

	fakeProcess(t, root, 310, "dnsmasq", "mnt:[4026532001]", "server=127.0.0.42\n")
	require.False(t, absent(root))
}

// watchFixture is a Watch whose dnsmasq is made up: what Find returns, whether an init
// script runs, the restarts and the log.
type watchFixture struct {
	access   sync.Mutex
	stale    Stale
	found    bool
	busy     bool
	restarts int
	log      []string
	watch    *Watch
}

func newWatchFixture() *watchFixture {
	f := &watchFixture{}
	f.watch = &Watch{
		Find: func() (Stale, bool) {
			f.access.Lock()
			defer f.access.Unlock()
			return f.stale, f.found
		},
		Busy: func() bool {
			f.access.Lock()
			defer f.access.Unlock()
			return f.busy
		},
		Restart: func() error {
			f.access.Lock()
			defer f.access.Unlock()
			f.restarts++
			// the restart takes: the process runs with its file
			f.found = false
			return nil
		},
		Log: func(level string, message string) {
			f.access.Lock()
			defer f.access.Unlock()
			f.log = append(f.log, "["+level+"] "+message)
		},
		Every: time.Hour, Hold: 6 * time.Second, Poll: 2 * time.Second,
		Limit: 3, Window: 10 * time.Minute,
		wake: make(chan struct{}, 1),
	}
	return f
}

func (f *watchFixture) set(stale Stale, found bool, busy bool) {
	f.access.Lock()
	defer f.access.Unlock()
	f.stale, f.found, f.busy = stale, found, busy
}

func (f *watchFixture) counts() (int, string) {
	f.access.Lock()
	defer f.access.Unlock()
	return f.restarts, strings.Join(f.log, "\n")
}

// A difference is a restart only when the same process keeps the same file for Hold and
// no init script runs; a new process or a new file starts the wait again.
func TestWatchLook(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	t0 := time.Unix(1_800_000_000, 0)
	require.Equal(t, time.Hour, w.look(t0))

	first := Stale{PID: 310, File: confFile, Digest: "aa"}
	f.set(first, true, false)
	require.Equal(t, 6*time.Second, w.look(t0))
	require.Equal(t, 4*time.Second, w.look(t0.Add(2*time.Second)))
	// procd started it again meanwhile, with the old file as well: the wait starts again
	second := Stale{PID: 320, File: confFile, Digest: "aa"}
	f.set(second, true, false)
	require.Equal(t, 6*time.Second, w.look(t0.Add(6*time.Second)))
	// an init script runs: what it does is not done yet
	f.set(second, true, true)
	require.Equal(t, 2*time.Second, w.look(t0.Add(12*time.Second)))
	restarts, _ := f.counts()
	require.Zero(t, restarts)
	f.set(second, true, false)
	require.Equal(t, 8*time.Second, w.look(t0.Add(14*time.Second)))
	restarts, log := f.counts()
	require.Equal(t, 1, restarts)
	require.Contains(t, log, "dnsmasq (pid 320) runs with an older configuration than "+confFile+": procd did not start it again after a change; restarting it")
	require.Equal(t, time.Hour, w.look(t0.Add(22*time.Second)))
}

// While the backend has the DNS of the LAN, a dnsmasq that does not run for Hold while no
// init script runs is started again, at most once in Every while it keeps not running; not
// while the backend does not have it, nor once it runs.
func TestWatchAbsent(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	w.Every = 5 * time.Minute
	var wanted, missing bool
	w.Wanted = func() bool { f.access.Lock(); defer f.access.Unlock(); return wanted }
	w.Absent = func() bool { f.access.Lock(); defer f.access.Unlock(); return missing }
	// the start does not take: procd gives it up again
	dropped := 0
	w.Drop = func() {
		restarts, _ := f.counts()
		require.Equal(t, dropped, restarts, "the lines of the backend go before the start")
		dropped++
	}
	w.Restart = func() error { f.access.Lock(); defer f.access.Unlock(); f.restarts++; return nil }
	set := func(w, m bool) { f.access.Lock(); defer f.access.Unlock(); wanted, missing = w, m }
	t0 := time.Unix(1_800_000_000, 0)
	set(false, true)
	require.Equal(t, 5*time.Minute, w.look(t0), "the backend does not have the DNS of the LAN")
	require.Equal(t, 5*time.Minute, w.look(t0.Add(time.Minute)))
	set(true, true)
	require.Equal(t, 6*time.Second, w.look(t0.Add(2*time.Minute)))
	// it runs again meanwhile (procd's respawn): the wait starts again
	set(true, false)
	require.Equal(t, 5*time.Minute, w.look(t0.Add(2*time.Minute+3*time.Second)))
	set(true, true)
	at := t0.Add(3 * time.Minute)
	require.Equal(t, 6*time.Second, w.look(at))
	f.set(Stale{}, false, true)
	require.Equal(t, 2*time.Second, w.look(at.Add(6*time.Second)), "an init script runs")
	f.set(Stale{}, false, false)
	require.Equal(t, 8*time.Second, w.look(at.Add(8*time.Second)))
	restarts, log := f.counts()
	require.Equal(t, 1, restarts)
	require.Contains(t, log, "[warn] dnsmasq does not run while the backend has the DNS of the LAN")
	started := at.Add(8 * time.Second)
	// the start did not take: the next is Every after it, and Hold from the look then
	require.Equal(t, 6*time.Second, w.look(started.Add(8*time.Second)))
	require.Equal(t, 5*time.Minute-14*time.Second, w.look(started.Add(14*time.Second)))
	restarts, _ = f.counts()
	require.Equal(t, 1, restarts)
	require.Equal(t, 6*time.Second, w.look(started.Add(5*time.Minute)))
	restarts, _ = f.counts()
	require.Equal(t, 1, restarts, "one look after the wait is no proof")
	require.Equal(t, 8*time.Second, w.look(started.Add(5*time.Minute+6*time.Second)))
	restarts, _ = f.counts()
	require.Equal(t, 2, restarts)
	// it runs: nothing more
	set(true, false)
	require.Equal(t, 5*time.Minute, w.look(started.Add(5*time.Minute+14*time.Second)))
	restarts, _ = f.counts()
	require.Equal(t, 2, restarts)
	require.Equal(t, 2, dropped)
}

// The first dnsmasq is gone at two pulses, with no init script at work: its configuration is looked
// through, once in Every. One that refuses it for a line of the backend is started at once; one gone
// for another reason is left to the look, which is asked for now and not in Every.
func TestWatchPulse(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	w.Every, w.Pulse = 5*time.Minute, 2*time.Second
	var wanted, gone, refused bool
	looked, asked := 0, 0
	w.Wanted = func() bool { return wanted }
	w.Gone = func() bool { looked++; return gone }
	w.Refused = func() bool { asked++; return refused }
	t0 := time.Unix(1_800_000_000, 0)
	gone = true
	require.Equal(t, 2*time.Second, w.pulse(t0))
	require.Zero(t, looked, "the backend does not have the DNS of the LAN")
	wanted, gone = true, false
	require.Equal(t, 2*time.Second, w.pulse(t0))
	// one that procd replaces is there again at the next pulse
	gone = true
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(2*time.Second)))
	gone = false
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(4*time.Second)))
	gone = true
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(6*time.Second)))
	require.Zero(t, asked)
	f.set(Stale{}, false, true)
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(8*time.Second)), "an init script runs")
	require.Zero(t, asked)
	f.set(Stale{}, false, false)
	refused = true
	require.Equal(t, 6*time.Second, w.pulse(t0.Add(10*time.Second)))
	restarts, _ := f.counts()
	require.Equal(t, 1, restarts)
	require.True(t, w.asked.IsZero())

	// the start took, and dnsmasq goes again for a reason of its own
	gone, refused = false, false
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(16*time.Second)))
	gone = true
	require.Equal(t, 2*time.Second, w.pulse(t0.Add(20*time.Second)))
	require.Equal(t, 6*time.Second, w.pulse(t0.Add(22*time.Second)))
	require.Equal(t, 2, asked)
	require.False(t, w.asked.IsZero(), "the look is asked for")
	require.Equal(t, 6*time.Second, w.pulse(t0.Add(28*time.Second)))
	require.Equal(t, 2, asked, "that was a moment ago")
	require.Equal(t, 6*time.Second, w.pulse(t0.Add(23*time.Second+5*time.Minute)))
	require.Equal(t, 3, asked)
	restarts, _ = f.counts()
	require.Equal(t, 1, restarts)
}

// To look through the configuration may take longer than procd waits before it starts dnsmasq again (5 s
// from its end): one that runs by then is not started a second time, whatever was found, nor is one
// an init script starts now.
func TestWatchPulseTooLate(t *testing.T) {
	for _, refused := range []bool{true, false} {
		f := newWatchFixture()
		w := f.watch
		w.Every, w.Pulse = 5*time.Minute, 2*time.Second
		gone, asked := true, 0
		var meanwhile func()
		w.Wanted = func() bool { return true }
		w.Gone = func() bool { return gone }
		w.Refused = func() bool { asked++; meanwhile(); return refused }
		t0 := time.Unix(1_800_000_000, 0)
		meanwhile = func() { gone = false }
		require.Equal(t, 2*time.Second, w.pulse(t0))
		require.Equal(t, 2*time.Second, w.pulse(t0.Add(2*time.Second)))
		require.True(t, w.asked.IsZero(), "it runs: nothing to look for")
		// it goes again at once: a new case
		gone, meanwhile = true, func() { f.set(Stale{}, false, true) }
		require.Equal(t, 2*time.Second, w.pulse(t0.Add(4*time.Second)))
		require.Equal(t, 6*time.Second, w.pulse(t0.Add(6*time.Second)))
		require.Equal(t, 2, asked)
		require.False(t, w.asked.IsZero(), "the look sees what comes of the init script")
		restarts, _ := f.counts()
		require.Zero(t, restarts)
	}
}

// In the loop: a dnsmasq that refuses its configuration is started two pulses after it went, one gone
// otherwise after Hold more, and nothing waits for Every.
func TestWatchLoopPulse(t *testing.T) {
	for _, refused := range []bool{true, false} {
		f := newWatchFixture()
		w := f.watch
		w.Every, w.Hold, w.Poll, w.Pulse = time.Hour, 300*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
		runs := func() bool { restarts, _ := f.counts(); return restarts > 0 }
		w.Wanted = func() bool { return true }
		w.Gone = func() bool { return !runs() }
		w.Absent = w.Gone
		w.Refused = func() bool { return refused }
		w.Drop = func() {}
		started := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		go w.Loop(ctx)
		require.Eventually(t, runs, 5*time.Second, 5*time.Millisecond)
		cancel()
		if refused {
			require.Less(t, time.Since(started), w.Hold)
		} else {
			require.GreaterOrEqual(t, time.Since(started), w.Hold)
		}
	}
}

// The process of the first dnsmasq is found by the configuration of its section, remembered, and
// found again after procd replaced it. Another section's, or a dnsmasq of another program, is not it.
func TestProcessGone(t *testing.T) {
	root := fakeRoot(t, "")
	asked := 0
	name := "cfg01411c"
	p := &process{root: root, section: func() (string, error) { asked++; return name, nil }}
	fakeProcess(t, root, 300, "ujail", "mnt:[4026532001]", "")
	require.True(t, p.gone())
	fakeProcess(t, root, 310, "dnsmasq", "mnt:[4026532001]", "")
	require.False(t, p.gone())
	require.Equal(t, 2, asked)
	require.False(t, p.gone())
	require.Equal(t, 2, asked, "one that is known is looked at alone")
	require.NoError(t, os.RemoveAll(filepath.Join(root, "proc", "310")))
	require.True(t, p.gone())
	// its PID taken by another program
	fakeProcess(t, root, 320, "dnsmasq", "mnt:[4026532002]", "")
	require.False(t, p.gone())
	require.NoError(t, os.WriteFile(filepath.Join(root, "proc", "320", "comm"), []byte("sh\n"), 0o644))
	require.True(t, p.gone())

	require.NoError(t, os.WriteFile(filepath.Join(root, "proc", "320", "comm"), []byte("dnsmasq\n"), 0o644))
	name = "guest"
	require.True(t, p.gone(), "it is another section's")
	p.section = func() (string, error) { return "", os.ErrInvalid }
	require.False(t, p.gone(), "nobody tells which it is")
}

// At most Limit restarts in Window; the log says once that it is left as it is, and a
// restart is tried again once the window has passed.
func TestWatchLimit(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	at := time.Unix(1_800_000_000, 0)
	stale := Stale{PID: 310, File: confFile, Digest: "aa"}
	// a restart that does not take
	w.Restart = func() error {
		f.access.Lock()
		defer f.access.Unlock()
		f.restarts++
		return nil
	}
	f.set(stale, true, false)
	for range 6 {
		w.look(at)
		at = at.Add(7 * time.Second)
		w.look(at)
		at = at.Add(time.Second)
	}
	restarts, log := f.counts()
	require.Equal(t, 3, restarts)
	require.Equal(t, 1, strings.Count(log, "after 3 restarts in 10m0s: left as it is"), log)
	at = at.Add(10 * time.Minute)
	w.look(at)
	w.look(at.Add(7 * time.Second))
	restarts, _ = f.counts()
	require.Equal(t, 4, restarts)
}

// A Kick brings the next look forward; the loop restarts a dnsmasq that stays stale and
// ends with its context.
func TestWatchLoop(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	w.Hold, w.Poll = 50*time.Millisecond, 20*time.Millisecond
	f.set(Stale{PID: 310, File: confFile, Digest: "aa"}, true, false)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		w.Loop(ctx)
		close(ended)
	}()
	time.Sleep(100 * time.Millisecond)
	restarts, _ := f.counts()
	require.Zero(t, restarts, "nothing looks before Every unless kicked")
	w.Kick(0)
	require.Eventually(t, func() bool { restarts, _ := f.counts(); return restarts == 1 }, 2*time.Second, 10*time.Millisecond)
	cancel()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the loop did not end with its context")
	}
}

// At the stop: nothing to do when dnsmasq runs with its file; a process procd replaces
// (right after a reload) is no difference; one that stays is restarted once; a budget that
// runs out is told.
func TestWatchSettle(t *testing.T) {
	f := newWatchFixture()
	w := f.watch
	w.Hold, w.Poll = 60*time.Millisecond, 40*time.Millisecond
	started := time.Now()
	w.Settle(time.Second)
	require.Less(t, time.Since(started), 50*time.Millisecond)

	// procd starts dnsmasq again with the new file after 30 ms
	f.set(Stale{PID: 310, File: confFile, Digest: "aa"}, true, false)
	go func() {
		time.Sleep(30 * time.Millisecond)
		f.set(Stale{}, false, false)
	}()
	w.Settle(time.Second)
	restarts, _ := f.counts()
	require.Zero(t, restarts)

	f.set(Stale{PID: 320, File: confFile, Digest: "aa"}, true, false)
	w.Settle(time.Second)
	restarts, log := f.counts()
	require.Equal(t, 1, restarts)
	require.Contains(t, log, "dnsmasq (pid 320) runs with an older configuration")

	// an init script that holds its lock past the budget
	f.set(Stale{PID: 330, File: confFile, Digest: "aa"}, true, true)
	w.Settle(150 * time.Millisecond)
	restarts, log = f.counts()
	require.Equal(t, 1, restarts)
	require.Contains(t, log, "dnsmasq (pid 330) runs with an older configuration than "+confFile+" at the stop of the backend: left as it is")
}

// The cost of one look on the system the test runs on, for the period of the watch: built
// with "go test -c" and run on a router as
// ./dnsmasq.test -test.run '^$' -test.bench FindStale -test.benchmem
func BenchmarkFindStale(b *testing.B) {
	for b.Loop() {
		findStale("/")
	}
}

// The cost of one pulse while the first dnsmasq runs, as above; a dnsmasq has to run there.
func BenchmarkPulse(b *testing.B) {
	p := &process{root: "/", section: Router{}.Section}
	if p.gone() {
		b.Skip("no dnsmasq runs here")
	}
	for b.Loop() {
		p.gone()
	}
}
