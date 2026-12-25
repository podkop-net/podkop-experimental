// Package dnsmasq points the DNS of the LAN at the backend and back. dnsmasq stays the
// resolver the devices ask; its upstream for every name becomes the DNS inbound of sing-box,
// and what it had before is kept in its own settings under other names, as the shell backend
// keeps it, so that either backend can undo what the other did. The servers of dnsmasq for
// the names of a domain (server=/example.com/192.168.1.5, the forwarding of Tailscale's
// MagicDNS) stay as they are: those names go where the user sent them, with the backend as
// without it. The shell backend took them too, and its restore puts back only what it kept:
// a shell backend that gives back a dnsmasq this backend took (one started after this one
// with dnsmasq still taken: a lost power, then a downgrade) drops them.
//
// The take-over is staged with the uci program and never committed: the change is kept in
// /tmp/.uci (RAM), and /etc/config/dhcp is not written. The init script of dnsmasq reads the
// settings through the uci program, which puts what is staged on the file, so dnsmasq takes the
// change at its next start; the give-back drops it again (uci revert). Measured on OpenWrt
// 23.05, 24.10 and 25.12 with procd (lab/runs/2026-12-08-dnsmasq-runtime). The backend's own
// take-over never goes to flash: it cannot empty the file on a full overlay (a "uci commit"
// there writes an empty file and exits 0; another program's commit still can, as before, and
// default_postinst commits after every package installed while podkop runs), and a power cut
// leaves the settings as the user made them; the boot step stages the
// take-over again before dnsmasq starts (Prepare). LuCI stages its own changes elsewhere
// (/var/run/rpcd/uci-<session>): its pages show the user's settings, and what it commits leaves
// the take-over staged. A "uci commit dhcp" of another program commits what is staged with its
// own change: the file then holds a take-over, which Restore takes out of the file with a write
// that is whole or not at all (uci.Edit), and gives back staged, until the next boot, when that
// write fails.
package dnsmasq

import (
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// address is where the DNS inbound of the backend listens
	address = dataplane.DNSAddress
	// what dnsmasq falls back to when nothing was kept: the resolvers netifd collects
	resolvFile = "/tmp/resolv.conf.d/resolv.conf.auto"
	section    = "dhcp.@dnsmasq[0]"
	// marker is the option the backend leaves on a dnsmasq it took over: what Restore
	// gives back is the backend's own doing, never a setting made by hand
	marker = "podkop_taken"
	// SettingsFile is the settings file of dnsmasq on a router.
	SettingsFile = "/etc/config/dhcp"
	// forwardMax is how many questions dnsmasq keeps waiting for an answer while it asks the
	// backend (dnsforwardmax; dnsmasq's default is 150). dnsmasq waits 10 s for an answer, and
	// while the DNS of the backend is silent (the first ~20 s after sing-box starts) 40
	// questions a second filled the 150: the names of the lists were refused too (F17, 16 of 30
	// answered right after a restart, lab/vmc/s3.sh). 1000 holds 100 questions a second for
	// those 10 s. A larger number of the user's own stays.
	forwardMax = 1000
)

// staged are the options of the first dnsmasq the take-over changes: what is staged for them
// is the backend's, and the give-back drops it.
var staged = []string{"server", "noresolv", "cachesize", "dnsforwardmax", "resolvfile",
	"podkop_server", "podkop_noresolv", "podkop_cachesize", "podkop_dnsforwardmax", marker}

// System is the router as this package touches it; a test has its own.
type System interface {
	// ReadSettings returns the settings of dnsmasq as dnsmasq gets them: the file with what is
	// staged on it.
	ReadSettings() ([]byte, error)
	// ReadFile returns the settings file alone, as it is on flash.
	ReadFile() ([]byte, error)
	// Batch runs commands of the uci program, one a line: they are staged, not committed.
	Batch(script string) error
	// Revert drops what is staged for these options of the first dnsmasq.
	Revert(options []string) error
	// EditFile changes the settings file with edit, whole or not at all (uci.Edit).
	EditFile(edit func(parsed *uci.Package) error) error
	// Apply has dnsmasq take its settings now.
	Apply() error
	// Gone tells that no process of the first dnsmasq runs.
	Gone() bool
	// Exists tells whether a file is there.
	Exists(path string) bool

	// What the lines of the backend in the configuration of dnsmasq need (line).

	// Section is the name of the first section of dnsmasq, by which the init script names its files.
	Section() (string, error)
	// Open opens a file to read it, Names lists a folder; what is not there is os.ErrNotExist.
	Open(name string) (io.ReadCloser, error)
	Names(folder string) ([]string, error)
	// WriteFile puts a file in place whole or not at all, with its folder; Remove deletes one.
	WriteFile(name string, content string) error
	Remove(name string) error
	// Test has dnsmasq read a text as its whole configuration, without starting. The error is what
	// dnsmasq says against it.
	Test(text string) error
	// Tell is told what the user may want to know and what is no error of the call.
	Tell(level string, message string)
}

// Router is the System of an OpenWrt router.
type Router struct {
	// Log is what Tell tells; none when nil.
	Log func(level string, message string)
}

// stagedFile is where the uci program keeps what is staged for the settings of dnsmasq.
const stagedFile = "/tmp/.uci/dhcp"

// Stamp tells the settings file and what is staged for it apart by what stat gives of each
// (inode, size, time of the last change), without reading them: two equal stamps are the
// same settings, as far as a write by the uci program or by LuCI goes. The supervisor asks
// every 30 s, and TakeOver, which runs the uci program, only when the stamp changed: a stat
// is 0.01-0.09 ms on the router VM of lab/vmc, a run of the uci program 0.6 ms of CPU
// (lab/v0825/dpcheck).
func Stamp() string {
	var stamp strings.Builder
	for _, path := range []string{SettingsFile, stagedFile} {
		info, err := os.Stat(path)
		if err != nil {
			stamp.WriteString("-;")
			continue
		}
		var inode uint64
		if system, ok := info.Sys().(*syscall.Stat_t); ok {
			inode = uint64(system.Ino)
		}
		stamp.WriteString(strconv.FormatUint(inode, 10) + ":" + strconv.FormatInt(info.Size(), 10) + ":" + strconv.FormatInt(info.ModTime().UnixNano(), 10) + ";")
	}
	return stamp.String()
}

func (Router) ReadSettings() ([]byte, error) { return Read(SettingsFile) }

func (Router) ReadFile() ([]byte, error) { return os.ReadFile(SettingsFile) }

func (Router) Batch(script string) error {
	command := exec.Command("uci", "-q", "batch")
	command.Stdin = strings.NewReader(script)
	output, err := command.CombinedOutput()
	if err != nil {
		return E.Cause(err, "uci batch: ", strings.TrimSpace(string(output)))
	}
	return nil
}

// Revert runs "uci revert" for each option in one "uci batch". It exits 0 also for an option
// with nothing staged, or one that does not exist (measured on 23.05 and 25.12).
func (r Router) Revert(options []string) error {
	var script strings.Builder
	for _, option := range options {
		script.WriteString("revert " + section + "." + option + "\n")
	}
	return r.Batch(script.String())
}

func (Router) EditFile(edit func(parsed *uci.Package) error) error {
	_, err := uci.Edit(SettingsFile, edit)
	return err
}

// Read returns the settings of dnsmasq at path as dnsmasq gets them. For the settings file of
// the router that is the file with what is staged on it ("uci export", which the init script
// of dnsmasq reads too): the take-over of the backend is staged. Any other path (a test, a
// copy) is read as a file.
func Read(path string) ([]byte, error) {
	if path != SettingsFile {
		return os.ReadFile(path)
	}
	output, err := exec.Command("uci", "-q", "export", "dhcp").Output()
	if err != nil {
		return nil, E.Cause(err, "uci export dhcp")
	}
	return output, nil
}

// FileKept tells that dnsmasq is given back until the next boot only: its settings file
// holds a take-over (committed by another program's "uci commit dhcp", or by a release before
// this one), and the file could not be written (a full overlay, say). The give-back is
// staged; the boot step gives it back again before dnsmasq starts, and a later give-back tries
// the file again.
type FileKept struct{ Cause error }

func (e *FileKept) Error() string {
	return "dnsmasq is given back until the next boot only: " + SettingsFile + " holds the take-over and could not be written: " + e.Cause.Error()
}

func (e *FileKept) Unwrap() error { return e.Cause }

// Apply runs "start" of the init script of dnsmasq: the script writes the configuration file
// from the settings and hands it to procd ("service set"), which starts dnsmasq again when the
// content changed, with the last configuration it was handed. Not "restart": its stop deletes
// the instance in procd, and one that comes while procd starts dnsmasq again for an interface
// that came up (that trigger runs "reload") leaves the process started with the old file
// running for good (on the stand "restart" 20 of 60 rounds, "start" 0 of 30, "reload" 0 of
// 30). Not "reload": it
// is the same start followed by a SIGHUP, which on a slow router reaches the new process
// before it has set its handlers and kills it; procd starts it again after its respawn
// timeout, 5 s without DNS (7 of 33 rounds on an emulated MIPS 24Kc, 0 of 15 with "start").
// A running dnsmasq that another program's restart left with an old file takes no new
// configuration at all: the watch (Watch) finds it and restarts it.
func (Router) Apply() error {
	output, err := exec.Command("/etc/init.d/dnsmasq", "start").CombinedOutput()
	if err != nil {
		return E.Cause(err, "start dnsmasq with its settings: ", strings.TrimSpace(string(output)))
	}
	return nil
}

func (r Router) Gone() bool { return (&process{root: "/", section: r.Section}).gone() }

func (Router) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// state is what the first dnsmasq of the settings has.
type state struct {
	section    *uci.Section
	servers    []string
	noResolv   string
	cacheSize  string
	resolvFile string
	forwardMax string
	// what was kept of the settings before the backend took dnsmasq over
	keptServers    []string
	keptNoResolv   string
	keptCacheSize  string
	keptForwardMax string
	// marked tells that the backend took it over
	marked bool
}

// read reads the settings as dnsmasq gets them (System.ReadSettings).
func read(system System) (*state, error) {
	return parse(system.ReadSettings)
}

// readFile reads the settings file alone (System.ReadFile).
func readFile(system System) (*state, error) {
	return parse(system.ReadFile)
}

func parse(content func() ([]byte, error)) (*state, error) {
	text, err := content()
	if err != nil {
		return nil, E.Cause(err, "read the settings of dnsmasq")
	}
	parsed, err := uci.Parse(text)
	if err != nil {
		return nil, E.Cause(err, "read the settings of dnsmasq")
	}
	first := firstDnsmasq(parsed)
	if first == nil {
		return nil, E.New("the settings have no dnsmasq")
	}
	return &state{
		section:    first,
		servers:    strings.Fields(first.Get("server")),
		noResolv:   first.Get("noresolv"),
		cacheSize:  first.Get("cachesize"),
		resolvFile: first.Get("resolvfile"),
		forwardMax: first.Get("dnsforwardmax"),
		// compat: dnsmasq-backup-keys
		keptServers:    strings.Fields(first.Get("podkop_server")),
		keptNoResolv:   first.Get("podkop_noresolv"),
		keptCacheSize:  first.Get("podkop_cachesize"),
		keptForwardMax: first.Get("podkop_dnsforwardmax"),
		marked:         first.Get(marker) == "1",
	}, nil
}

// HasDNSPort tells whether the first dnsmasq answers at port 53, its default. With another one in its
// settings (0: it answers no DNS at all) port 53 is that of some other program, AdGuard Home say. True
// when the settings cannot be read.
func HasDNSPort(system System) bool {
	text, err := system.ReadSettings()
	if err != nil {
		return true
	}
	parsed, err := uci.Parse(text)
	if err != nil {
		return true
	}
	first := firstDnsmasq(parsed)
	if first == nil {
		return true
	}
	port := first.Get("port")
	return port == "" || port == "53"
}

func firstDnsmasq(parsed *uci.Package) *uci.Section {
	sections := parsed.SectionsOfType("dnsmasq")
	if len(sections) == 0 {
		return nil
	}
	return sections[0]
}

// taken tells whether a backend took this dnsmasq over: this one leaves its marker, the
// shell backend and earlier releases of this one leave what they kept (the cache size,
// which OpenWrt sets by default, among it).
func (s *state) taken() bool {
	return s.marked || len(s.keptServers) > 0 || s.keptNoResolv != "" || s.keptCacheSize != "" || s.keptForwardMax != ""
}

// forwardsEnough tells whether dnsmasq keeps forwardMax questions waiting at least.
func (s *state) forwardsEnough() bool {
	number, err := strconv.Atoi(s.forwardMax)
	return err == nil && number >= forwardMax
}

// ours tells whether dnsmasq asks the backend for every name and nobody else, with no cache
// of its own: its servers for the names of a domain aside.
func (s *state) ours() bool {
	return AsksBackend(s.servers) && s.noResolv == "1" && s.cacheSize == "0"
}

// ForEveryName tells whether dnsmasq may ask the server of a "server=" line (a value of the
// list server of its settings) for any name. A line without a domain is ("8.8.8.8",
// "127.0.0.1#5053", "1.1.1.1@wan"), and so is one with the domain "#" or "*": dnsmasq 2.93
// asks "/#/1.1.1.1" and "/*/1.1.1.1" for every name beside the servers without a domain, and
// "/#/" answers every name itself with NXDOMAIN. A line for the names of its domains only is
// not: "/example.com/1.1.1.1" (and its subdomains), "/*.example.com/...", "/*example.com/...",
// "/a.lan/b.lan/...", "//1.1.1.1" (names without a dot), "/example.com/" (answered by dnsmasq
// itself), "/example.com/#" (asked of the servers for every name).
func ForEveryName(server string) bool {
	if !strings.HasPrefix(server, "/") {
		return true
	}
	end := strings.LastIndexByte(server, '/')
	if end == 0 {
		// a single slash names no domain: for every name, as far as it can be told
		return true
	}
	// the domains one by one, not split into a slice: a blocker's servers file is read with this
	// for each of its lines, 467 000 of adblock-fast's (diag.readForwards)
	for rest := server[1:end]; ; {
		domain, after, more := strings.Cut(rest, "/")
		if domain == "#" || domain == "*" {
			return true
		}
		if !more {
			return false
		}
		rest = after
	}
}

// Split parses a "server=" line for the names of its domains: its domains and the server it
// names ("" for none: answered by dnsmasq itself, "#": the servers for every name).
func Split(server string) (domains []string, upstream string) {
	end := strings.LastIndexByte(server, '/')
	if !strings.HasPrefix(server, "/") || end == 0 {
		return nil, server
	}
	return strings.Split(server[1:end], "/"), server[end+1:]
}

// AsksBackend tells whether the servers of dnsmasq (the list server of its settings) send
// every name to the backend alone; servers for the names of a domain may be there beside it.
func AsksBackend(servers []string) bool {
	every := 0
	for _, server := range servers {
		if !ForEveryName(server) {
			continue
		}
		if server != address {
			return false
		}
		every++
	}
	return every > 0
}

// Ours tells whether dnsmasq is set up to ask the backend.
func Ours(system System) (bool, error) {
	current, err := read(system)
	if err != nil {
		return false, err
	}
	return current.ours(), nil
}

// TakeOver makes dnsmasq ask the backend for every name: its servers for every name
// (ForEveryName), its "noresolv" and its cache size are kept under other names, and it takes
// them (Apply). Its servers for the names of a domain stay where they are, and so do those
// another program adds while the backend runs. A dnsmasq that asks the backend already is left
// alone, not started again: the shell backend restarts it on every start, which takes the DNS
// of the LAN away for three seconds each time.
// A dnsmasq taken over before and changed since (a server added by hand while the backend
// ran) keeps what was kept the first time: its "noresolv" and its cache size now are the
// backend's own, and the servers added are kept beside the others. The servers for the names
// of a domain that the shell backend or a release before this one kept go back to work.
// dnsmasq asks the backend again when an answer does not come, from its next start on (retryLine).
// The line is put in place once the settings hold: the last room of a full /tmp is theirs.
// It tells whether anything was changed.
func TakeOver(system System) (bool, error) {
	current, err := read(system)
	if err != nil {
		return false, err
	}
	kept := current.keptServers
	// taken over before, and given back by hand, or by the init script, since: what was kept
	// is stale
	stale := current.taken() && !slices.Contains(current.servers, address)
	if stale {
		kept = nil
	}
	var script strings.Builder
	write := func(line string) { script.WriteString(line + "\n") }
	var back []string
	for _, server := range kept {
		if !ForEveryName(server) && !slices.Contains(current.servers, server) && !slices.Contains(back, server) {
			back = append(back, server)
		}
	}
	if len(back) > 0 {
		write("delete " + section + ".podkop_server")
		for _, server := range kept {
			if ForEveryName(server) {
				write("add_list " + section + ".podkop_server=" + Quote(server))
			}
		}
		for _, server := range back {
			write("add_list " + section + ".server=" + Quote(server))
		}
	}
	// dnsmasq keeps more questions waiting while it asks the backend (forwardMax); a number
	// of the user's own is kept as the others are
	raise := func() {
		if current.forwardsEnough() {
			return
		}
		if current.forwardMax != "" && current.keptForwardMax == "" {
			write("set " + section + ".podkop_dnsforwardmax=" + Quote(current.forwardMax))
		}
		write("set " + section + ".dnsforwardmax='" + strconv.Itoa(forwardMax) + "'")
	}
	if current.ours() {
		if !current.taken() {
			// set to ask the backend with nothing kept and no marker (the shell backend keeps
			// only the options that were set): marked, or nothing would ever give it back
			write("set " + section + "." + marker + "='1'")
		}
		raise()
		if script.Len() == 0 {
			askAgain(system, current.section)
			return false, nil
		}
		err = stage(system, script.String())
		if err != nil {
			return false, err
		}
		askAgain(system, current.section)
		if len(back) == 0 && current.forwardsEnough() {
			return false, nil
		}
		return true, system.Apply()
	}
	if stale {
		write("delete " + section + ".podkop_server")
		write("delete " + section + ".podkop_noresolv")
		write("delete " + section + ".podkop_cachesize")
		write("delete " + section + ".podkop_dnsforwardmax")
		current.keptForwardMax = ""
	}
	// the backend first: a /tmp that fills in the middle leaves dnsmasq asking it beside the
	// user's servers (stage)
	if !slices.Contains(current.servers, address) {
		write("add_list " + section + ".server=" + Quote(address))
	}
	var moved []string
	for _, server := range current.servers {
		if server == address || !ForEveryName(server) || slices.Contains(moved, server) {
			continue
		}
		moved = append(moved, server)
		if !slices.Contains(kept, server) {
			write("add_list " + section + ".podkop_server=" + Quote(server))
		}
		write("del_list " + section + ".server=" + Quote(server))
	}
	// taken over before and still asking the backend: what was kept is the original
	again := current.taken() && !stale
	if current.noResolv != "" && !again {
		write("set " + section + ".podkop_noresolv=" + Quote(current.noResolv))
	}
	if current.cacheSize != "" && !again {
		write("set " + section + ".podkop_cachesize=" + Quote(current.cacheSize))
	}
	write("set " + section + ".noresolv='1'")
	write("set " + section + ".cachesize='0'")
	raise()
	write("set " + section + "." + marker + "='1'")
	err = stage(system, script.String())
	if err != nil {
		return false, err
	}
	askAgain(system, current.section)
	return true, system.Apply()
}

// stage stages the commands of a take-over and reads the result back. The order of the
// commands keeps dnsmasq a DNS at every step (its own servers go only after the backend is
// added, the resolvers are turned off after that), so what a /tmp too full for the uci program
// keeps of them is half a take-over that still resolves: it is told as an error.
func stage(system System, script string) error {
	err := system.Batch(script)
	if err != nil {
		return err
	}
	after, err := read(system)
	if err != nil {
		return err
	}
	if !after.ours() || !after.taken() || !after.forwardsEnough() {
		return E.New("the take-over of dnsmasq staged in /tmp/.uci did not hold (is /tmp full?)")
	}
	return nil
}

// Prepare makes dnsmasq ask the backend as TakeOver does, without Apply: at boot,
// before the service of dnsmasq starts, so that it starts that way and the backend that
// starts later finds it set and leaves it alone: dnsmasq is not started again at boot.
// It tells whether anything was changed.
func Prepare(system System) (bool, error) {
	return TakeOver(notApplied{system})
}

// GiveBackBeforeStart gives dnsmasq back as Restore does, without Apply: at boot, before the
// service of dnsmasq starts, when the backend does not start at boot and one that ended
// without its stop (power lost, a panic) left dnsmasq asking it. It tells whether anything
// was changed.
func GiveBackBeforeStart(system System) (bool, error) {
	return Restore(notApplied{system})
}

// RestoreForUpdate gives dnsmasq back as Restore does, for the time opkg takes to put a new podkop in
// place: dnsmasq gives its answers a short life meanwhile (awayLine). Asked again ("podkop release"
// after the stop) it leaves that as it is.
func RestoreForUpdate(system System) (bool, error) {
	return restore(forgetful{system}, awayLine)
}

// forgetful is a System whose dnsmasq is started with awayLine.
type forgetful struct{ System }

func (f forgetful) Apply() error {
	forget(f.System)
	return f.System.Apply()
}

// notApplied is a System whose dnsmasq is not running yet: nothing to apply.
type notApplied struct{ System }

func (notApplied) Apply() error { return nil }

// Restore gives dnsmasq back what it had before it was taken over, and applies it. Only a
// dnsmasq a backend took over is given back (see taken): one that was set to ask the
// backend by hand, with dont_touch_dhcp, is left as it is. The shell backend instead
// leaves dnsmasq alone whenever dont_touch_dhcp is set, also when it had taken it over
// before the option was turned on, and the LAN is then without DNS after the stop.
//
// A take-over that is staged is dropped (uci revert): the file has the settings as the user
// made them, also those the user saved in LuCI meanwhile. A take-over the file holds is taken
// out of it, from what was kept (giveBack), with a write that is whole or not at all; when
// that write fails the same is staged, and the answer is FileKept. The file is looked at
// whatever is staged: a give-back staged by a FileKept before, with no start since, is
// written now when the flash has room (a removal of the package after a stop on a full
// overlay). A file that asks the backend with nothing kept and no marker (podkop 0.7 left
// it so, ending without its stop) is the backend's when its take-over marked it (staged):
// 0.8.24 committed that marker, and such a file is given back as one that has it.
// The lines of the backend in dnsmasq's configuration (line) go whatever the settings say.
// It tells whether anything was changed.
func Restore(system System) (bool, error) { return restore(system) }

// restore is Restore, but for the lines that stay.
func restore(system System, but ...line) (bool, error) {
	removeLines(system, but...)
	current, err := read(system)
	if err != nil {
		return false, err
	}
	file, err := readFile(system)
	if err != nil {
		return false, err
	}
	fileTaken := takenInFile(file, current)
	if !current.taken() && !fileTaken {
		return false, nil
	}
	err = system.Revert(staged)
	if err != nil {
		return false, err
	}
	if !fileTaken {
		return true, system.Apply()
	}
	changes := giveBack(file, system.Exists(resolvFile))
	err = system.EditFile(onFirst(changes))
	if err == nil {
		return true, system.Apply()
	}
	kept := &FileKept{Cause: err}
	var script strings.Builder
	for _, change := range changes {
		script.WriteString(change.line() + "\n")
	}
	err = system.Batch(script.String())
	if err != nil {
		return false, E.Cause(err, kept.Error())
	}
	err = system.Apply()
	if err != nil {
		return true, E.Cause(err, kept.Error())
	}
	return true, kept
}

// takenInFile tells whether the settings file itself holds a take-over (Restore).
func takenInFile(file *state, current *state) bool {
	return file.taken() || current.marked && file.ours()
}

// onFirst makes the changes in the first dnsmasq of a settings file (System.EditFile).
func onFirst(changes []change) func(parsed *uci.Package) error {
	return func(parsed *uci.Package) error {
		first := firstDnsmasq(parsed)
		if first == nil {
			return E.New("the settings have no dnsmasq")
		}
		for _, change := range changes {
			change.on(first)
		}
		return nil
	}
}

// HandOver leaves dnsmasq asking the address of the backend, for one that comes in a moment (a
// restart): dnsmasq runs on with what it has. Only a take-over the settings file holds is taken out
// of it, as Restore does it, and staged again: every package apk installs commits what is staged
// (default_postinst), and the restart that follows an update of podkop itself took it out of the
// flash before. When it cannot be staged again (a full /tmp), dnsmasq is given back after all, and
// HandOver tells so.
//
// A dnsmasq that does not run is started: the page advises to restart podkop then, and a restart that
// gave the DNS back started dnsmasq as well. Left to the Watch of the next backend, the LAN had its DNS
// back 17 s after the restart (OpenWrt 24.10.8 in a container, dnsmasq stopped by hand; lab/v0830/J,
// gr.sh).
func HandOver(system System) (givenBack bool, err error) {
	current, err := read(system)
	if err != nil {
		return false, err
	}
	file, err := readFile(system)
	if err != nil {
		return false, err
	}
	inFile := takenInFile(file, current)
	if !current.ours() || !inFile && !current.taken() {
		return false, nil
	}
	if !inFile {
		return false, startGone(system)
	}
	err = system.EditFile(onFirst(giveBack(file, system.Exists(resolvFile))))
	if err != nil {
		// it stays in the file, and the next give-back tries it again
		return false, E.Cause(err, "take podkop's settings out of ", SettingsFile)
	}
	err = system.Revert(staged)
	if err == nil {
		_, err = TakeOver(notApplied{system})
	}
	if err == nil {
		return false, startGone(system)
	}
	removeLines(system)
	return true, E.Errors(err, system.Revert(staged), system.Apply())
}

// startGone starts a dnsmasq that does not run (HandOver).
func startGone(system System) error {
	if !system.Gone() {
		return nil
	}
	return system.Apply()
}

// change is one command of "uci batch" for an option of the first dnsmasq.
type change struct{ command, option, value string }

func (c change) line() string {
	if c.command == "delete" {
		return "delete " + section + "." + c.option
	}
	return c.command + " " + section + "." + c.option + "=" + Quote(c.value)
}

// on makes the change in a section read from the settings file.
func (c change) on(target *uci.Section) {
	switch c.command {
	case "set":
		target.Set(c.option, c.value)
	case "delete":
		target.Delete(c.option)
	case "add_list":
		target.SetList(c.option, append(slices.Clone(target.List(c.option)), c.value))
	case "del_list":
		target.SetList(c.option, slices.DeleteFunc(slices.Clone(target.List(c.option)), func(item string) bool { return item == c.value }))
	}
}

// giveBack is what gives back a take-over the settings hold from what was kept: with
// nothing kept dnsmasq gets the resolvers netifd collects, as the shell backend does it.
// resolvExists tells whether netifd's resolv file is there.
func giveBack(current *state, resolvExists bool) []change {
	var changes []change
	add := func(command string, option string, value string) {
		changes = append(changes, change{command, option, value})
	}
	if current.marked {
		add("delete", marker, "")
	}
	if current.keptCacheSize == "" {
		add("set", "cachesize", "150")
	} else {
		add("set", "cachesize", current.keptCacheSize)
		add("delete", "podkop_cachesize", "")
	}
	if current.keptNoResolv == "" {
		add("set", "noresolv", "0")
	} else {
		add("set", "noresolv", current.keptNoResolv)
		add("delete", "podkop_noresolv", "")
	}
	// the number of the user's own back; the backend's own goes (a user's own of exactly
	// forwardMax, which nothing tells apart from it, goes too: dnsmasq's 150 again)
	if current.keptForwardMax != "" {
		add("set", "dnsforwardmax", current.keptForwardMax)
		add("delete", "podkop_dnsforwardmax", "")
	} else if current.forwardMax == strconv.Itoa(forwardMax) {
		add("delete", "dnsforwardmax", "")
	}
	// the servers kept go back beside those that stayed: the servers for the names of a
	// domain, and what was added by hand while the backend ran
	var servers []string
	for _, server := range current.servers {
		if server != address {
			servers = append(servers, server)
		}
	}
	if slices.Contains(current.servers, address) {
		add("del_list", "server", address)
	}
	for _, server := range current.keptServers {
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
			add("add_list", "server", server)
		}
	}
	if len(current.keptServers) > 0 {
		add("delete", "podkop_server", "")
	}
	if !general(servers) && resolvExists {
		// a resolv file set by hand stays
		if current.resolvFile == "" {
			add("set", "resolvfile", resolvFile)
		}
		if uci.IsOne(current.keptNoResolv) {
			// no servers to ask and told not to read the resolvers: it would ask nobody
			add("set", "noresolv", "0")
		}
	}
	return changes
}

// general tells whether a server of a list is asked for every name (ForEveryName).
func general(servers []string) bool {
	for _, server := range servers {
		if ForEveryName(server) {
			return true
		}
	}
	return false
}

// Quote writes a value for a line of "uci batch".
func Quote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
