package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/zone"
)

// A backend that ends without its stop (a panic, the kernel's OOM-killer, a SIGKILL) leaves
// the DNS of the LAN asking it, where nothing listens any more. procd starts it again 1 s
// later, and never gives up (respawn ... 0 in /etc/init.d/podkop): the backend that starts
// tells such an end by the state file of the one before, and gives the router back itself
// when they keep ending. A procd that gave up would leave the LAN without DNS, and nothing
// in the process could help it.
//
// An end counts towards a loop when the backend before it lived less than endWindow after
// the end before (and after the wait that end was given, givenBackFor); a later end starts the
// count again. The backend after the first end of a loop comes up at once, those after the next
// few wait endWait first; after them the router is given back first, and the next start waits as
// long as givenBackFor says.
//
// endWindow: an end costs the LAN its DNS for procd's 1 s and the start of the next
// backend, 0.1-6 s on the stands and routers measured, 23 s the slowest seen. Ends that come
// endWindow apart or more are not held back: they cost the LAN (1 + 6) / 600 = 1.2 % of the
// time, (1 + 23) / 600 = 4 % with the slowest start. It is the window procd judged the
// backend's crashes by before (respawn 600 5 5).
const endWindow = 10 * time.Minute

// endWait is what a backend waits before it comes up when the one before was not the first to
// end in a row. With procd's 1 s these are the 5 s that lay between any two of them before: one
// end is over soonest with a start at once, but a cause that stays for some seconds ends every
// start, and the starts are few. Memory short for 12 s (a stand-in for the OOM-killer, OpenWrt
// 24.10.8 in a container; lab/v0830/D, d4.py): with 5 s between the starts three backends ended
// and the fourth stayed, the LAN had its DNS back after 15.2 s; with 1 s between all of them four
// ended in 3.2 s, the router was given back and the sites of the rules went past podkop for a
// minute. A backend that waits has not started sing-box yet: 2.5 MB of its own there, not 5.9.
const endWait = 4 * time.Second

// givenBackFor is how long the router stays given back after count ends in a row, 0 for a start
// without that. The first end is one more than a start that failed is allowed (retryPause): it was
// followed after 1 s, so a cause that stays for some seconds takes one backend more than it did.
func givenBackFor(count int) time.Duration { return retryPause(count - 1) }

// previousState is what the state file says of a backend.
type previousState struct {
	state string
	pid   int
	since time.Time
}

// readState reads the state file (writeState); false when there is none, or it is malformed.
func readState(path string) (previousState, bool) {
	content, err := os.ReadFile(path)
	if err != nil {
		return previousState{}, false
	}
	fields := strings.Fields(string(content))
	if len(fields) != 3 {
		return previousState{}, false
	}
	pid, err := strconv.Atoi(fields[1])
	if err != nil {
		return previousState{}, false
	}
	since, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return previousState{}, false
	}
	return previousState{state: fields[0], pid: pid, since: time.Unix(since, 0)}, true
}

// ends are the ends of the backend without its stop in a row, the last at last; kept in
// Options.EndsPath, a directory in RAM with an empty file an end, named by its time (Unix
// nanoseconds): a reboot starts the count again. An empty file takes an inode and no block, and
// tmpfs counts its inodes apart from its blocks, so a /tmp full of data does not keep an end from
// being counted (F106: a count written into a file stayed at 1 after 5 ends, and the router was
// never given back).
type ends struct {
	count int
	last  time.Time
}

func readEnds(path string) ends {
	entries, err := os.ReadDir(path)
	if err != nil {
		return ends{}
	}
	var counted ends
	for _, entry := range entries {
		nanos, err := strconv.ParseInt(entry.Name(), 10, 64)
		if err != nil {
			continue
		}
		counted.count++
		if at := time.Unix(0, nanos); at.After(counted.last) {
			counted.last = at
		}
	}
	return counted
}

// recordEnd adds an end at the time to the count, after the ends before when alone is false, in
// place of them when it is true; false when it could not be recorded.
func recordEnd(path string, at time.Time, alone bool) bool {
	if info, err := os.Lstat(path); err == nil && (alone || !info.IsDir()) {
		// a count of its own, or the file of the count of a backend before 0.8.25
		_ = os.RemoveAll(path)
	}
	if os.MkdirAll(path, 0o700) != nil {
		return false
	}
	file, err := os.OpenFile(filepath.Join(path, strconv.FormatInt(at.UnixNano(), 10)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

// countEnd tells whether the backend before this one ended without its stop, and how many
// such ends came in a row; unrecorded when this end could not be counted. Called once, before
// this backend writes its own state.
func (s *Supervisor) countEnd() (before previousState, count int, ended bool, unrecorded bool) {
	path := s.options.EndsPath
	before, known := readState(s.options.StatePath)
	if !known || before.pid == os.Getpid() || before.state == stateStopped {
		// the first start since boot, or one after a stop: a count of its own
		if path != "" {
			_ = os.RemoveAll(path)
		}
		return before, 0, false, false
	}
	now := time.Now()
	counted := ends{}
	if path != "" {
		counted = readEnds(path)
	}
	if now.Sub(counted.last)-givenBackFor(counted.count) >= endWindow {
		counted.count = 0
	}
	counted.count++
	counted.last = now
	if path != "" && !recordEnd(path, now, counted.count == 1) {
		// the next end would not be counted either, and the backend could end and be started
		// again for ever with the LAN asking it: the router is given back now
		counted.count = max(counted.count, retriesAtOnce+2)
		unrecorded = true
	}
	return before, counted.count, true, unrecorded
}

// Begin is the start of the process: the backend before it, when it ended without its stop,
// is told in the log; after a few such ends in a row the router is given back and the start
// waits (see endWindow), otherwise the router is brought up from the settings (Boot). It ends
// early, with nothing brought up, when the context does.
func (s *Supervisor) Begin(ctx context.Context) Result {
	before, count, ended, unrecorded := s.countEnd()
	s.awaited = s.stopReason() == stopForRestart
	// an end from here on is counted by the next backend: whatever can end this one comes after
	s.writeState(stateBooting)
	if !ended {
		return s.comeUp(ctx, 0, s.awaited)
	}
	told := "the backend before this one (pid " + strconv.Itoa(before.pid) + ") ended without its stop, " +
		before.state + " for " + time.Since(before.since).Truncate(time.Second).String()
	if cause := s.options.System.EndCause(before.pid); cause != "" {
		told += ": " + cause
	}
	if unrecorded {
		told += "; its end could not be recorded in " + s.options.EndsPath + " (no inode left in its file system?), so it counts as " + strconv.Itoa(count)
	}
	pause := givenBackFor(count)
	if pause == 0 && count == 1 {
		s.log("warn", told, "; procd started this one")
		return s.comeUp(ctx, 0, true)
	}
	if pause == 0 {
		s.log("warn", told, "; ", count, " such ends in a row: procd started this one, which waits ", s.endWait, " before it comes up")
		return s.comeUp(ctx, s.endWait, true)
	}
	s.retireConfig()
	s.release()
	// retryPause of as many failures is the pause of so many ends (givenBackFor)
	s.failed, s.failures, s.failedAt = true, count-1, time.Now()
	s.log("error", told, "; ", count, " such ends in a row: the router is given back, the DNS of the LAN is its own, the next start at ",
		time.Now().Add(pause).In(zone.Local()).Format(time.TimeOnly))
	s.setClock(ctx, false)
	return s.done(api.OutcomeRetrying, false, count, " ends without a stop in a row: the router is given back")
}

// comeUp brings the router up (Boot) after a wait and with the clock looked at; not when the
// context ends meanwhile (a stop). lanWaits tells that the DNS of the LAN asks this backend already:
// the one before it left it so for a restart, or by ending without its stop.
func (s *Supervisor) comeUp(ctx context.Context, wait time.Duration, lanWaits bool) Result {
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	if ctx.Err() == nil {
		s.setClock(ctx, lanWaits)
	}
	if ctx.Err() != nil {
		return Result{Message: "the backend is stopping"}
	}
	return s.Boot()
}

// setClock sets a clock that is wrong before sing-box downloads lists and speaks TLS
// (Options.Clock).
func (s *Supervisor) setClock(ctx context.Context, lanWaits bool) {
	if s.options.Clock != nil {
		s.options.Clock.AtStart(ctx, lanWaits)
	}
}

// retryAtLeast is the shortest wait of a start that failed for the next try by the clock
// (retryDue): the first pause of retryPause. The first few failures are tried again at once
// when the network changes; a cause that no change of the network ends (a port another
// program held) waits for this.
const retryAtLeast = time.Minute

// retryDue tells when a start that failed is tried again by the clock; false when none is
// to be tried.
func (s *Supervisor) retryDue() (time.Time, bool) {
	if !s.failed || s.current != nil {
		return time.Time{}, false
	}
	return s.failedAt.Add(max(retryPause(s.failures), retryAtLeast)), true
}
