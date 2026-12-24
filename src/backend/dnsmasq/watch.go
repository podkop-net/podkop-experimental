package dnsmasq

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	E "github.com/sagernet/sing/common/exceptions"
)

// Stale is a dnsmasq process that runs with another configuration than its file has now.
type Stale struct {
	PID  int
	File string
	// Digest tells the contents of the file apart: a new file is a new case
	Digest string
}

// Watch keeps dnsmasq running with the configuration written for it. procd starts dnsmasq in
// a jail of its own (ujail) where the configuration file of its start is mounted; the init
// script writes a new file at every start and reload, and procd starts dnsmasq again when
// the content changed. A restart of dnsmasq that comes while procd starts it again for an
// interface that came up leaves the process started with the old file running, and no new
// configuration replaces it after that: only a restart does. The backend never restarts
// dnsmasq to change it (Router.Apply); another program may.
//
// The watch looks a while after each change of dnsmasq by the backend and each change of
// the network (Kick: the interfaces that come up are what procd starts dnsmasq again for),
// and every Every otherwise. A difference that stays Hold with the same process and the
// same file, while no init script of dnsmasq runs, is no start in progress: dnsmasq is
// restarted, at most Limit times in Window. The look reads a few files of /proc and starts
// no program.
//
// While the backend has the DNS of the LAN (Wanted), the LAN has no DNS without dnsmasq: a
// dnsmasq whose init script starts a process (FindAbsent: enabled at boot, a section of it not
// disabled) of which no process runs, Hold long while no init script runs, is started again
// (Absent). procd gives up a service that keeps ending at its start (a crash
// loop: an init script that could not write the file of dnsmasq into a full /tmp starts it
// without its settings, and it ends on the port of the backend), and nothing starts it again
// once the cause has gone. A dnsmasq that does not run serves nothing a restart could
// interrupt; while the cause stays, each restart ends as the first: one in Every at most.
// A dnsmasq stopped by hand while the backend has the DNS of the LAN is started again. Any process
// named dnsmasq counts as running: a second instance (another section of dnsmasq, a dnsmasq in a
// container of the router) hides the first one gone, and that is left as before.
//
// Meanwhile the process of the first dnsmasq is looked at every Pulse (pulse): one that is gone is
// not found only after Every. When none came in its place by the next pulse (procd and the init script
// replace one in less) and it does not take its configuration for a line of the backend in it, the
// line goes and dnsmasq is started at once (Refused); gone for another reason, it is looked for as
// above from then on, and without a line of the backend when it is started (Drop). One that procd has
// started again by then (after 5 s) is left alone.
type Watch struct {
	// Find returns the first dnsmasq process that runs with an older configuration than its
	// file has (FindStale).
	Find func() (Stale, bool)
	// Busy tells that an init script of dnsmasq runs (InitScriptRuns).
	Busy func() bool
	// Wanted tells that the backend has the DNS of the LAN (nil: never); set before Loop.
	Wanted func() bool
	// Absent tells that dnsmasq would run and no process of it does (FindAbsent).
	Absent func() bool
	// Gone tells that no process of the first dnsmasq runs (process.gone; nil: not looked at).
	Gone func() bool
	// Refused tells that dnsmasq does not take its configuration for a line of the backend, which
	// is taken out then (dropRefused); Drop takes them out whatever is in it (removeLines).
	Refused func() bool
	Drop    func()
	// Restart restarts dnsmasq (Router.Restart).
	Restart func() error
	Log     func(level string, message string)
	// Every is the time between two looks nothing asked for, Hold how long a difference has
	// to stay, Poll the time between two looks while an init script runs, Pulse the time between two
	// looks at the process of the first dnsmasq.
	Every, Hold, Poll, Pulse time.Duration
	// Limit restarts in Window at most.
	Limit  int
	Window time.Duration

	access sync.Mutex
	// asked is the earliest look a Kick asked for, zero when none waits
	asked time.Time
	wake  chan struct{}
	// pending is the difference seen, since when; restarts are the times of the restarts
	// of the last Window; told is the difference the log said is left as it is
	pending  Stale
	since    time.Time
	restarts []time.Time
	told     Stale
	// absentSince is since when no dnsmasq runs while it should, zero when it runs;
	// absentStarted the last start of a dnsmasq that did not run
	absentSince   time.Time
	absentStarted time.Time
	// goneSince is since when the first dnsmasq is gone, zero when it runs; goneAsked when its
	// configuration was looked through last (Refused)
	goneSince time.Time
	goneAsked time.Time
}

// NewWatch is a Watch of the router.
// The times of NewWatch come from the code of procd and from measurements on an emulated MIPS
// 24Kc (OpenWrt 24.10.8, a program start 9.7 ms, 5.4 times rodeo's aarch64) and an x86-64
// VM (25.12.6); research_notes/guard/README.md has the numbers.
func NewWatch(log func(level string, message string)) *Watch {
	router := Router{Log: log}
	return &Watch{
		Find:    FindStale,
		Absent:  FindAbsent,
		Busy:    InitScriptRuns,
		Gone:    (&process{root: "/", section: router.Section}).gone,
		Refused: func() bool { return dropRefused(router) },
		Drop:    func() { removeLines(router) },
		Restart: router.Restart,
		Log:     log,
		// a look costs 35-39 ms on the emulated MIPS, 0.6 ms on x86-64: every 5 minutes is
		// 0.013 % of the MIPS (the guard's shell look took 0.7 %)
		Every: 5 * time.Minute,
		// procd keeps the old process of a jailed instance it starts again until the process
		// exits or term_timeout twice over has passed (instance_term_timeout: 5 s by default,
		// which the init script of dnsmasq keeps, doubled with a jail), then kills it; the new
		// process starts within 1.5 s after (MIPS)
		Hold: 12 * time.Second,
		// an init script of dnsmasq runs 2-4 s on the MIPS
		Poll: 2 * time.Second,
		// procd has a new process up 1.35-1.50 s after the start of a changed dnsmasq there (see
		// dnsmasqAfterChange of the supervisor): one gone at two pulses is not being replaced. A
		// pulse reads one small file of /proc
		Pulse:  2 * time.Second,
		Limit:  3,
		Window: 10 * time.Minute,
		wake:   make(chan struct{}, 1),
	}
}

// Kick asks for a look after a while. A look asked for earlier stays.
func (w *Watch) Kick(after time.Duration) {
	at := time.Now().Add(after)
	w.access.Lock()
	if w.asked.IsZero() || at.Before(w.asked) {
		w.asked = at
	}
	w.access.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Loop looks until the context ends.
func (w *Watch) Loop(ctx context.Context) {
	next, pulse := time.Now().Add(w.Every), time.Now().Add(w.Pulse)
	for {
		due := next
		w.access.Lock()
		if !w.asked.IsZero() && w.asked.Before(due) {
			due = w.asked
		}
		w.access.Unlock()
		beat := w.Gone != nil && pulse.Before(due)
		if beat {
			due = pulse
		}
		timer := time.NewTimer(time.Until(due))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-w.wake:
			timer.Stop()
			continue
		case <-timer.C:
		}
		now := time.Now()
		if beat {
			pulse = now.Add(w.pulse(now))
			continue
		}
		w.access.Lock()
		if !w.asked.IsZero() && !w.asked.After(now) {
			w.asked = time.Time{}
		}
		w.access.Unlock()
		next = now.Add(w.look(now))
	}
}

// pulse looks whether the first dnsmasq runs while the backend has the DNS of the LAN, and tells
// when the next pulse is due.
func (w *Watch) pulse(now time.Time) time.Duration {
	if w.Wanted == nil || !w.Wanted() || !w.Gone() {
		w.goneSince, w.goneAsked = time.Time{}, time.Time{}
		return w.Pulse
	}
	if w.goneSince.IsZero() {
		w.goneSince = now
		return w.Pulse
	}
	if w.Busy() {
		return w.Pulse
	}
	if !w.goneAsked.IsZero() && now.Sub(w.goneAsked) < w.Every {
		// the look has it in hand, and to read a blocker's list again is not cheap
		return w.Hold
	}
	w.goneAsked = now
	refused := w.Refused()
	if !w.Gone() {
		// that took a while (a large list, a slow processor), and dnsmasq runs again
		w.goneSince, w.goneAsked = time.Time{}, time.Time{}
		return w.Pulse
	}
	if !refused || w.Busy() {
		// gone for another reason, or an init script starts it now: the look sees whether it comes
		w.Kick(0)
		return w.Hold
	}
	if err := w.Restart(); err != nil {
		w.Log("error", err.Error())
	}
	return w.Hold
}

// look does one look and tells when the next is due.
func (w *Watch) look(now time.Time) time.Duration {
	stale, found := w.Find()
	if !found {
		w.pending = Stale{}
		return w.lookAbsent(now)
	}
	w.absentSince = time.Time{}
	if stale != w.pending {
		w.pending, w.since = stale, now
		return w.Hold
	}
	if waited := now.Sub(w.since); waited < w.Hold {
		return w.Hold - waited
	}
	if w.Busy() {
		// what the init script does is not done yet
		return w.Poll
	}
	recent := w.restarts[:0]
	for _, at := range w.restarts {
		if now.Sub(at) < w.Window {
			recent = append(recent, at)
		}
	}
	w.restarts = recent
	if len(recent) >= w.Limit {
		if w.told != stale {
			w.told = stale
			w.Log("warn", "dnsmasq (pid "+strconv.Itoa(stale.PID)+") still runs with an older configuration than "+stale.File+" after "+strconv.Itoa(len(recent))+" restarts in "+w.Window.String()+": left as it is")
		}
		return w.Every
	}
	w.restarts = append(w.restarts, now)
	w.pending = Stale{}
	w.restart(stale)
	// the next look sees whether the restart took
	return w.Hold + w.Poll
}

// lookAbsent looks whether dnsmasq runs while the backend has the DNS of the LAN, and tells
// when the next look is due.
func (w *Watch) lookAbsent(now time.Time) time.Duration {
	if w.Wanted == nil || w.Absent == nil || !w.Wanted() || !w.Absent() {
		w.absentSince = time.Time{}
		return w.Every
	}
	if w.absentSince.IsZero() {
		w.absentSince = now
		return w.Hold
	}
	if waited := now.Sub(w.absentSince); waited < w.Hold {
		return w.Hold - waited
	}
	if !w.absentStarted.IsZero() {
		if waited := now.Sub(w.absentStarted); waited < w.Every {
			// a look after the wait is one look: the start counts Hold from it again
			w.absentSince = time.Time{}
			return w.Every - waited
		}
	}
	if w.Busy() {
		return w.Poll
	}
	w.absentStarted, w.absentSince = now, time.Time{}
	w.Log("warn", "dnsmasq does not run while the backend has the DNS of the LAN, which has no DNS now (procd gave it up, or it was stopped): starting it again")
	if w.Drop != nil {
		// whatever keeps it from running, it is not a line of the backend then
		w.Drop()
	}
	if err := w.Restart(); err != nil {
		w.Log("error", err.Error())
	}
	// the next look sees whether the start took
	return w.Hold + w.Poll
}

func (w *Watch) restart(stale Stale) {
	w.Log("warn", "dnsmasq (pid "+strconv.Itoa(stale.PID)+") runs with an older configuration than "+stale.File+": procd did not start it again after a change; restarting it")
	if err := w.Restart(); err != nil {
		w.Log("error", err.Error())
	}
}

// Settle looks until dnsmasq runs with its configuration or budget has passed, and restarts
// it once as a look would: at the stop of the backend, after it gave dnsmasq back, so that
// a race of that change does not leave the LAN asking a backend that is gone. Right after
// a reload the process procd is starting again still has the old file: a difference counts
// only while the same process keeps it for Hold.
func (w *Watch) Settle(budget time.Duration) {
	deadline := time.Now().Add(budget)
	var pending Stale
	var since time.Time
	for {
		now := time.Now()
		stale, found := w.Find()
		if !found {
			return
		}
		if stale != pending {
			pending, since = stale, now
		} else if now.Sub(since) >= w.Hold && !w.Busy() {
			w.restart(stale)
			return
		}
		if !now.Before(deadline) {
			w.Log("warn", "dnsmasq (pid "+strconv.Itoa(stale.PID)+") runs with an older configuration than "+stale.File+" at the stop of the backend: left as it is")
			return
		}
		time.Sleep(min(w.Poll/4, time.Until(deadline)) + time.Millisecond)
	}
}

// Restart restarts dnsmasq: a stop and a start, which replaces a process that no reload
// does (see Watch). The backend changes dnsmasq with Reload.
func (Router) Restart() error {
	output, err := exec.Command("/etc/init.d/dnsmasq", "restart").CombinedOutput()
	if err != nil {
		return E.Cause(err, "restart dnsmasq: ", strings.TrimSpace(string(output)))
	}
	return nil
}

// FindStale returns the first dnsmasq process in a jail of its own whose configuration
// file differs from the file of the system (see Watch). A dnsmasq outside a jail reads the
// file of the system: what it was started with cannot be seen, and it is left out.
func FindStale() (Stale, bool) {
	return findStale("/")
}

func findStale(root string) (Stale, bool) {
	entries, err := os.ReadDir(filepath.Join(root, "proc"))
	if err != nil {
		return Stale{}, false
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		name, err := os.ReadFile(filepath.Join(root, "proc", entry.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(name)) != "dnsmasq" || !Jailed(root, pid) {
			continue
		}
		file := ConfFile(root, pid)
		if file == "" {
			continue
		}
		loaded, err := os.ReadFile(filepath.Join(root, "proc", entry.Name(), "root", file))
		if err != nil {
			continue
		}
		written, err := os.ReadFile(filepath.Join(root, file))
		if err != nil || bytes.Equal(loaded, written) {
			continue
		}
		sum := sha256.Sum256(written)
		return Stale{PID: pid, File: file, Digest: hex.EncodeToString(sum[:8])}, true
	}
	return Stale{}, false
}

// FindAbsent tells that the init script of dnsmasq would start a process and none runs (see
// Watch): the script is there and enabled at boot (a link in /etc/rc.d), no process named
// dnsmasq runs, and a section of dnsmasq in /etc/config/dhcp is not disabled (the script skips
// one that is: a router whose DNS moved to another server that way keeps dnsmasq enabled and
// none runs). It reads the names of the processes until the first dnsmasq, as FindStale reads
// them all, and the file of dhcp only when none runs. A change of "disabled" staged and not
// committed (/tmp/.uci) is not read: the backend never stages one.
func FindAbsent() bool {
	return absent("/")
}

func absent(root string) bool {
	if _, err := os.Stat(filepath.Join(root, "etc", "init.d", "dnsmasq")); err != nil {
		return false
	}
	enabled, err := filepath.Glob(filepath.Join(root, "etc", "rc.d", "S*dnsmasq"))
	if err != nil || len(enabled) == 0 {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(root, "proc"))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		name, err := os.ReadFile(filepath.Join(root, "proc", entry.Name(), "comm"))
		if err == nil && strings.TrimSpace(string(name)) == "dnsmasq" {
			return false
		}
	}
	content, err := os.ReadFile(filepath.Join(root, "etc", "config", "dhcp"))
	if err != nil {
		return false
	}
	parsed, err := uci.Parse(content)
	if err != nil {
		return false
	}
	for _, section := range parsed.SectionsOfType("dnsmasq") {
		if !section.Bool("disabled", false) {
			return true
		}
	}
	return false
}

// Jailed tells whether a process has a file system of its own (a jail), not that of this
// process; root is where /proc is.
func Jailed(root string, pid int) bool {
	own, err := os.Readlink(filepath.Join(root, "proc", strconv.Itoa(pid), "ns", "mnt"))
	if err != nil {
		return false
	}
	this, err := os.Readlink(filepath.Join(root, "proc", "self", "ns", "mnt"))
	return err == nil && own != this
}

// process is the process of the first dnsmasq of the settings: procd starts one for each section, and
// its command line names the configuration of its section. The one found is remembered, and looked at
// again by its name alone; root is where /proc is.
type process struct {
	root    string
	section func() (string, error)
	pid     int
}

// gone tells that it does not run. When the settings do not tell which it is, it is not gone.
func (p *process) gone() bool {
	if p.pid != 0 && isDnsmasq(p.root, strconv.Itoa(p.pid)) {
		return false
	}
	p.pid = 0
	name, err := p.section()
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(p.root, "proc"))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err == nil && isDnsmasq(p.root, entry.Name()) && ConfFile(p.root, pid) == writtenFor(name) {
			p.pid = pid
			return false
		}
	}
	return true
}

// isDnsmasq tells whether the process with this PID runs and is named dnsmasq.
func isDnsmasq(root string, pid string) bool {
	name, err := os.ReadFile(filepath.Join(root, "proc", pid, "comm"))
	return err == nil && strings.TrimSpace(string(name)) == "dnsmasq"
}

// ConfFile is the configuration file of the command line of a dnsmasq process (-C,
// --conf-file); empty when there is none or the process is gone. root is where /proc is.
func ConfFile(root string, pid int) string {
	commandLine, err := os.ReadFile(filepath.Join(root, "proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return ""
	}
	arguments := strings.Split(strings.TrimRight(string(commandLine), "\x00"), "\x00")
	var file string
	for index, argument := range arguments {
		switch {
		case argument == "-C" && index+1 < len(arguments):
			file = arguments[index+1]
		case strings.HasPrefix(argument, "--conf-file="):
			file = strings.TrimPrefix(argument, "--conf-file=")
		}
	}
	return file
}

// initLock is the lock procd_lock of /etc/rc.common holds while an init script of dnsmasq
// starts, stops or reloads it.
const initLock = "/var/lock/procd_dnsmasq.lock"

// InitScriptRuns tells whether an init script of dnsmasq runs now: it holds the lock.
func InitScriptRuns() bool {
	file, err := os.Open(initLock)
	if err != nil {
		return false
	}
	defer file.Close()
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK)
	}
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	return false
}
