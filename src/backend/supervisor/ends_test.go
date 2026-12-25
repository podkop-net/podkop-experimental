package supervisor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/render"

	"github.com/stretchr/testify/require"
)

// endsFixture is a supervisor of a fake engine whose state file is in directory, as a new
// process of the backend would find it; what it logs goes to log.
func endsFixture(t *testing.T, directory string, log *[]string) (*Supervisor, *fakeEngine, *recorder) {
	fake, system := &fakeEngine{refuse: map[string]error{}}, &recorder{endCause: "memory 241 MB, available 12 MB"}
	s := New(Options{
		SettingsPath: filepath.Join(directory, "podkop"), RuleSetDir: filepath.Join(directory, "rulesets"),
		StagingDir: filepath.Join(directory, "candidate"), StatePath: filepath.Join(directory, "state"),
		EndsPath: filepath.Join(directory, "ends"), StopReasonPath: filepath.Join(directory, "stop-reason"), ConfigDir: filepath.Join(directory, "run"),
		ReadyTimeout: time.Second, System: system, Engine: fake,
		Log: func(level string, message string) { *log = append(*log, "["+level+"] "+message) },
	})
	s.endWait = time.Millisecond
	text := "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n\toption dns_rewrite_ttl '60'\n" +
		"\toption cache_path '" + filepath.Join(directory, "cache.db") + "'\n\toption yacd_secret_key 'k'\n" +
		"\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://203.0.113.15:1080'\n" +
		"\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n"
	require.NoError(t, os.WriteFile(filepath.Join(directory, "podkop"), []byte(text), 0o644))
	return s, fake, system
}

// ended writes the state a backend that is gone left: another process, the state, since when.
func ended(t *testing.T, directory string, state string, ago time.Duration) {
	line := state + " 999999 " + strconv.FormatInt(time.Now().Add(-ago).Unix(), 10) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(directory, "state"), []byte(line), 0o600))
}

// endsCount is how many ends the directory of the count holds: an empty file each.
func endsCount(t *testing.T, directory string) string {
	entries, err := os.ReadDir(filepath.Join(directory, "ends"))
	if os.IsNotExist(err) {
		return "none"
	}
	require.NoError(t, err)
	for _, entry := range entries {
		info, err := entry.Info()
		require.NoError(t, err)
		require.Zero(t, info.Size(), "an end is an empty file")
	}
	return strconv.Itoa(len(entries))
}

// endsAt makes the count of ends the given number, the last at the time.
func endsAt(t *testing.T, directory string, count int, last time.Time) {
	path := filepath.Join(directory, "ends")
	require.NoError(t, os.RemoveAll(path))
	require.NoError(t, os.MkdirAll(path, 0o700))
	for index := range count {
		at := last.Add(-time.Duration(index) * time.Second)
		require.NoError(t, os.WriteFile(filepath.Join(path, strconv.FormatInt(at.UnixNano(), 10)), nil, 0o600))
	}
}

// A backend that ended without its stop is started again at once the first time and after a short
// wait the next few times; after them the router is given back before anything else and the start
// waits. An end long after the one before (and its wait) starts the count again, and so does a stop.
func TestBeginEnds(t *testing.T) {
	directory := t.TempDir()
	var log []string
	// the first start since boot: no state file
	s, _, _ := endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Equal(t, "none", endsCount(t, directory))
	s.Stop()

	// four ends in a row, each soon after the backend came up: started again
	for round := 1; round <= 4; round++ {
		log = nil
		ended(t, directory, stateRunning, 30*time.Second)
		s, fake, _ := endsFixture(t, directory, &log)
		require.True(t, s.Begin(t.Context()).OK, "%v", log)
		require.Len(t, fake.built, 1)
		require.Equal(t, strconv.Itoa(round), endsCount(t, directory))
		told := "[warn] the backend before this one (pid 999999) ended without its stop, running for 30s: memory 241 MB, available 12 MB; "
		if round == 1 {
			require.Equal(t, told+"procd started this one", log[0])
		} else {
			require.Equal(t, told+strconv.Itoa(round)+" such ends in a row: procd started this one, which waits 1ms before it comes up", log[0])
		}
		s.Stop()
	}

	// the fifth: the router is given back, nothing starts, the start waits a minute
	log = nil
	ended(t, directory, stateRunning, 30*time.Second)
	s, fake, system := endsFixture(t, directory, &log)
	system.dnsOurs = true
	result := s.Begin(t.Context())
	require.False(t, result.OK)
	require.Equal(t, "5 ends without a stop in a row: the router is given back", result.Message)
	require.Empty(t, fake.built)
	require.Equal(t, []string{"no dns", "no firewall", "no routing"}, system.take())
	require.False(t, system.dnsOurs)
	require.Equal(t, stateFailed, state(t, s))
	require.Contains(t, log[len(log)-1], "[error] the backend before this one (pid 999999) ended without its stop, running for 30s: memory 241 MB, available 12 MB; "+
		"5 such ends in a row: the router is given back, the DNS of the LAN is its own, the next start at ")
	due, ok := s.retryDue()
	require.True(t, ok)
	require.Equal(t, s.failedAt.Add(time.Minute), due)
	require.Contains(t, s.restoreRouting(), "the start failed 4 times in a row: it is tried again from ")
	require.Empty(t, fake.built)
	// when it is due it starts
	s.failedAt = s.failedAt.Add(-time.Minute)
	require.Contains(t, s.retryFailed(), "the start that had failed was tried again: started")
	require.True(t, s.Running())
	s.Stop()

	// the sixth, from a backend that was trying again, soon after: two minutes
	log = nil
	ended(t, directory, stateBooting, 5*time.Second)
	s, _, _ = endsFixture(t, directory, &log)
	require.False(t, s.Begin(t.Context()).OK)
	require.Equal(t, "6", endsCount(t, directory))
	due, _ = s.retryDue()
	require.Equal(t, s.failedAt.Add(2*time.Minute), due)

	// an end that came a while after the one before and its wait does not count with it
	log = nil
	ended(t, directory, stateRunning, endWindow)
	endsAt(t, directory, 6, time.Now().Add(-endWindow-2*time.Minute-time.Second))
	s, _, _ = endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Equal(t, "1", endsCount(t, directory))
	// and a stop forgets it
	s.Stop()
	s, _, _ = endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Equal(t, "none", endsCount(t, directory))
	s.Stop()
}

// stopsFor has the init script tell what a stop is for, with a process that stands behind it.
func stopsFor(t *testing.T, directory string, word string, pid int) {
	require.NoError(t, os.WriteFile(filepath.Join(directory, "stop-reason"), []byte(word+" "+strconv.Itoa(pid)+"\n"), 0o644))
}

// runs runs a backend until it has come up, and stops it as procd does, with before in between.
func runs(t *testing.T, s *Supervisor, before func()) {
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- s.Run(ctx, nil) }()
	require.Eventually(t, func() bool { return s.Status().Running }, 10*time.Second, 5*time.Millisecond)
	before()
	cancel()
	require.NoError(t, <-ended)
}

// In a restart the DNS of the LAN stays with podkop: the backend that stops leaves it, so does the
// release command after it, and the next one tells the init script that it has it. Any other stop
// gives it back, and so does a next backend that cannot start.
func TestRestartKeepsTheDNS(t *testing.T) {
	directory := t.TempDir()
	reason := filepath.Join(directory, "stop-reason")
	var log []string
	s, _, system := endsFixture(t, directory, &log)
	runs(t, s, func() { stopsFor(t, directory, "restart", os.Getpid()) })
	require.True(t, system.dnsOurs)
	calls := system.take()
	require.Equal(t, []string{"dns stays", "no firewall", "no routing"}, calls[len(calls)-3:])
	require.Contains(t, log[len(log)-1], "[info] a restart: the DNS of the LAN goes on asking podkop, where the next backend answers")
	require.Equal(t, stateStopped, state(t, s))

	log = nil
	s, _, system = endsFixture(t, directory, &log)
	system.dnsOurs = true
	s.Release()
	require.Equal(t, []string{"dns stays", "no firewall", "no routing"}, system.take())
	require.Empty(t, log)
	require.FileExists(t, reason, "for the next backend")

	// the next one has it, and is stopped for good
	s, _, system = endsFixture(t, directory, &log)
	system.dnsOurs = true
	runs(t, s, func() { require.NoFileExists(t, reason) })
	require.False(t, system.dnsOurs)
	require.Contains(t, system.take(), "no dns")

	// one that cannot start gives it back, and the init script has nothing to do any more
	stopsFor(t, directory, "restart", os.Getpid())
	s, fake, system := endsFixture(t, directory, &log)
	fake.refuse[`"rewrite_ttl": 60`] = os.ErrInvalid
	system.dnsOurs = true
	require.False(t, s.Begin(t.Context()).OK)
	require.False(t, system.dnsOurs)
	require.NoFileExists(t, reason)
}

// The file of the init script counts with the process that waits behind it only, and a backend that
// was not waited for leaves it: the restart that comes is the next one's.
func TestStopReason(t *testing.T) {
	directory := t.TempDir()
	reason := filepath.Join(directory, "stop-reason")
	var log []string
	s, _, system := endsFixture(t, directory, &log)
	require.Equal(t, stopForGood, s.stopReason())
	gone := exec.Command("true")
	require.NoError(t, gone.Run())
	for _, content := range []string{"", "restart", "restart x", "restart 0", "restart -1", "restart " + strconv.Itoa(gone.Process.Pid), "else 1", "restart 1 1"} {
		require.NoError(t, os.WriteFile(reason, []byte(content), 0o644))
		require.Equal(t, stopForGood, s.stopReason(), content)
	}
	require.True(t, s.Begin(t.Context()).OK)
	// the restart begins while the settings are applied
	stopsFor(t, directory, "restart", os.Getpid())
	require.True(t, s.apply(true).OK)
	require.FileExists(t, reason)
	require.Equal(t, stopForRestart, s.stopReason())
	s.stop(s.stopReason())
	require.True(t, system.dnsOurs)

	// an update by opkg: given back, and the release command after the stop knows it too
	s, _, system = endsFixture(t, directory, &log)
	runs(t, s, func() { stopsFor(t, directory, "update", os.Getpid()) })
	require.False(t, system.dnsOurs)
	require.Contains(t, system.take(), "no dns for an update")
	s, _, system = endsFixture(t, directory, &log)
	s.Release()
	require.Equal(t, []string{"no dns for an update", "no firewall", "no routing"}, system.take())
	require.FileExists(t, reason)

	// what could not be left is given back, and told
	log = nil
	s, _, system = endsFixture(t, directory, &log)
	system.handOverError = errors.New("no space left on device")
	runs(t, s, func() { stopsFor(t, directory, "restart", os.Getpid()) })
	require.False(t, system.dnsOurs)
	require.Contains(t, strings.Join(log, "\n"), "[error] leave the DNS of the LAN to the next backend: no space left on device\n[info] the DNS of the LAN is as it was before the backend")
}

// looks is a Clock whose look before the start runs a function.
type looks func(ctx context.Context, lanWaits bool)

func (l looks) AtStart(ctx context.Context, lanWaits bool) { l(ctx, lanWaits) }
func (looks) Kick()                                        {}

// The look at the clock before the start is told whether the DNS of the LAN waits for this backend:
// at a restart and after an end without a stop it does; at the first start, at a start after a stop
// and when the router has been given back it does not.
func TestLookOfAWaitingLAN(t *testing.T) {
	for name, test := range map[string]struct {
		before string
		ends   int
		reason bool
		want   bool
	}{
		"the first start":                    {},
		"a start after a stop":               {before: stateStopped},
		"a restart":                          {before: stateStopped, reason: true, want: true},
		"an end without a stop":              {before: stateRunning, want: true},
		"the second in a row":                {before: stateRunning, ends: 1, want: true},
		"an end in the midst of a restart":   {before: stateRunning, reason: true, want: true},
		"the router has been given back":     {before: stateRunning, ends: 4},
		"given back, and a restart asked it": {before: stateRunning, ends: 4, reason: true},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			var log []string
			if test.before != "" {
				ended(t, directory, test.before, 30*time.Second)
			}
			if test.ends > 0 {
				endsAt(t, directory, test.ends, time.Now())
			}
			if test.reason {
				stopsFor(t, directory, "restart", os.Getpid())
			}
			s, _, _ := endsFixture(t, directory, &log)
			var told []bool
			s.options.Clock = looks(func(_ context.Context, lanWaits bool) { told = append(told, lanWaits) })
			s.Begin(t.Context())
			require.Equal(t, []bool{test.want}, told, "%v", log)
			s.Stop()
		})
	}
}

// The wait of a backend after the second end in a row or a later one, the constant of the
// product: endWait and procd's 1 s are the 5 s that lay between two starts before.
func TestEndWait(t *testing.T) {
	require.Equal(t, 4*time.Second, New(Options{}).endWait)
	directory := t.TempDir()
	var log []string
	// the first end: no wait
	ended(t, directory, stateRunning, 30*time.Second)
	s, _, _ := endsFixture(t, directory, &log)
	s.endWait = time.Hour
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	s.Stop()
	// the second: it waits, and what can end it meanwhile is counted, also in the look at the clock
	ended(t, directory, stateRunning, 30*time.Second)
	s, fake, _ := endsFixture(t, directory, &log)
	s.endWait = 300 * time.Millisecond
	looked := ""
	s.options.Clock = looks(func(context.Context, bool) { looked = state(t, s) + " " + endsCount(t, directory) })
	started := time.Now()
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.GreaterOrEqual(t, time.Since(started), s.endWait)
	require.Equal(t, stateBooting+" 2", looked)
	require.Len(t, fake.built, 1)
	s.Stop()

	// a stop meanwhile ends the wait, and nothing is brought up
	for _, count := range []int{2, 0} {
		log = nil
		ended(t, directory, stateRunning, 30*time.Second)
		endsAt(t, directory, count, time.Now())
		s, fake, _ = endsFixture(t, directory, &log)
		ctx, cancel := context.WithCancel(t.Context())
		if count > 0 {
			s.endWait = time.Hour
			time.AfterFunc(10*time.Millisecond, cancel)
			s.options.Clock = looks(func(context.Context, bool) { t.Error("the clock is looked at in a stop") })
		} else {
			s.options.Clock = looks(func(context.Context, bool) { cancel() })
		}
		require.False(t, s.Begin(ctx).OK)
		require.Empty(t, fake.built)
		require.False(t, s.Running())
		_, due := s.retryDue()
		require.False(t, due)
		cancel()
	}

	// a router given back: the clock is looked at all the same, for the start to come
	ended(t, directory, stateRunning, 30*time.Second)
	endsAt(t, directory, 4, time.Now())
	s, fake, system := endsFixture(t, directory, &log)
	s.options.Clock = looks(func(context.Context, bool) { looked = strings.Join(system.calls, ", ") })
	require.False(t, s.Begin(t.Context()).OK)
	require.Equal(t, "no dns, no firewall, no routing", looked)
	require.Empty(t, fake.built)
}

// A start that failed is tried again by the clock: a minute after the first few failures,
// then as retryPause says. Nothing is due while something runs, or after a stop.
func TestRetryDue(t *testing.T) {
	s, fake, _, settings := fakeFixture(t)
	settings("one.lab.example", "60")
	_, ok := s.retryDue()
	require.False(t, ok)
	fake.silent = []string{`"rewrite_ttl": 60`}
	require.False(t, s.Boot().OK)
	due, ok := s.retryDue()
	require.True(t, ok)
	require.Equal(t, s.failedAt.Add(time.Minute), due)
	s.failures = 6
	due, _ = s.retryDue()
	require.Equal(t, s.failedAt.Add(4*time.Minute), due)
	s.failures = 1
	fake.silent = nil
	s.failedAt = s.failedAt.Add(-time.Minute)
	require.Contains(t, s.retryFailed(), "started")
	_, ok = s.retryDue()
	require.False(t, ok)
	s.Stop()
	_, ok = s.retryDue()
	require.False(t, ok)
}

// An end that cannot be recorded (here the directory of the count cannot be made: a file is where
// its parent should be) gives the router back at once: the next would not be counted either. The
// count a backend before 0.8.25 wrote into a file is replaced by the directory.
func TestBeginEndUnrecorded(t *testing.T) {
	directory := t.TempDir()
	var log []string
	ended(t, directory, stateRunning, 30*time.Second)
	s, fake, system := endsFixture(t, directory, &log)
	blocker := filepath.Join(directory, "full")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	s.options.EndsPath = filepath.Join(blocker, "ends")
	system.dnsOurs = true
	result := s.Begin(t.Context())
	require.False(t, result.OK)
	require.Equal(t, "5 ends without a stop in a row: the router is given back", result.Message)
	require.Empty(t, fake.built)
	require.False(t, system.dnsOurs)
	require.Contains(t, log[len(log)-1], "; its end could not be recorded in "+s.options.EndsPath+" (no inode left in its file system?), so it counts as 5; "+
		"5 such ends in a row: the router is given back")

	// the file of the count of an older backend
	log = nil
	require.NoError(t, os.WriteFile(filepath.Join(directory, "ends"), []byte("2 1700000000\n"), 0o600))
	ended(t, directory, stateRunning, 30*time.Second)
	s, _, _ = endsFixture(t, directory, &log)
	require.True(t, s.Begin(t.Context()).OK, "%v", log)
	require.Equal(t, "1", endsCount(t, directory))
	s.Stop()
}

// Settings whose check could not write its files (a full /tmp: ENOSPC) are not refused as
// settings that cannot be used: the start failed, and it is tried again as one that failed is.
func TestBootRetriesAnUnwrittenCheck(t *testing.T) {
	directory := t.TempDir()
	var log []string
	s, fake, _ := endsFixture(t, directory, &log)
	writeStaged = func(path string, content []byte) error {
		return &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}
	}
	defer func() { writeStaged = render.WriteFile }()
	result := s.Boot()
	require.False(t, result.OK)
	require.Contains(t, result.Message, "the settings could not be checked: write a rule-set file to check: write ")
	require.Contains(t, result.Message, "no space left on device")
	require.Empty(t, fake.built)
	require.Equal(t, stateFailed, state(t, s))
	_, due := s.retryDue()
	require.True(t, due, "the start is tried again")
	require.Contains(t, log[len(log)-1], "; the start is tried again")

	writeStaged = render.WriteFile
	s.failedAt = s.failedAt.Add(-time.Minute)
	require.Contains(t, s.retryFailed(), "the start that had failed was tried again: started")
	require.True(t, s.Running())
	s.Stop()

	// another error of the check is of the settings: not tried again
	require.False(t, notChecked(&unwritten{os.ErrPermission}))
	require.False(t, notChecked(syscall.ENOSPC), "a space error that is not of the check")
	require.True(t, notChecked(&unwritten{&os.PathError{Op: "write", Path: "x", Err: syscall.EIO}}))
}
