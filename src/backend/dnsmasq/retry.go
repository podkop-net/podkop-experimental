package dnsmasq

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// line is an option the backend has dnsmasq read beside the settings of the router: a file of one
// line in the folder of further configuration of the first dnsmasq, which is in RAM and which the
// configuration the init script writes names (conf-dir). Not in the settings: the init script has
// no option for it, and what is staged there another program's "uci commit dhcp" puts on flash,
// where it would outlive the backend.
//
// dnsmasq does not start at all with an option it does not know, nor with one given twice
// ("illegal repeated keyword"), and the LAN has no DNS then. So the line stays out where the
// configuration has the option already, and where dnsmasq does not take the line by itself (put);
// and when dnsmasq does not run, the configuration is looked through for one that came into it since
// (dropRefused, asked by the Watch).
type line struct {
	// file is its name in the folder.
	file string
	// option and value are what it says.
	option, value string
	// beside are the options it has no place beside.
	beside []string
	// set tells what in the settings of dnsmasq has the init script write one of these options, ""
	// for nothing.
	set func(first *uci.Section) string
}

// retryLine has dnsmasq ask the backend a question again when no answer came: 100 ms after it, then
// after 200, 400, 800 ms more, for 3 s. Without it dnsmasq asks once, leaves asking again to the
// device, and keeps what a device asks again for the same name from the backend for up to 2 s: a
// question that fell between two instances of sing-box (less than 0.1 s) cost a page 1-2 s after
// Save & Apply. With it that page waited 0.15 s, on OpenWrt 24.10 and 25.12 in containers, and a
// longer repeat won nothing, on a slow processor neither (lab/runs/2026-12-24-cores/G.md, chapters
// 1 and 2: no more questions reach the far servers, sing-box joins the repeats). dnsmasq has the
// option since 2.88. With DNSSEC on, dnsmasq 2.91 and later asks again by itself, for 10 s.
var retryLine = line{
	file: "podkop-retry.conf", option: "fast-dns-retry", value: "100,3000", beside: []string{"dnssec"},
	set: func(first *uci.Section) string {
		if first.Bool("dnssec", false) {
			return "DNSSEC is on in its settings"
		}
		return ""
	},
}

// awayLine has dnsmasq give its answers a life of 10 s at most while opkg updates podkop. opkg stops
// podkop before it unpacks the new files, and dnsmasq hands out the real addresses of the sites of the
// rules for that time (1.8 s on x86-64 in a container, 2.7-5.3 s in others, longer on a slow router):
// without the line devices keep them for as long as they live, 300 s say, and go past podkop with
// them after it is back; with it they ask again 10 s later at the latest, during a long update too.
var awayLine = line{
	file: "podkop-away.conf", option: "max-ttl", value: "10",
	set: func(first *uci.Section) string {
		if first.Get("max_ttl") != "" {
			return "its settings have max_ttl"
		}
		return ""
	},
}

func (l line) text() string { return l.option + "=" + l.value + "\n" }

const (
	// linesFolders are the folders the init script makes in RAM for the further configuration of
	// dnsmasq, in /tmp: one for each section (24.10, 25.12), one for all (23.05). A folder of the
	// user's own (confdir) gets no line: it may be on flash.
	linesFolders = "dnsmasq*.d"
	// linesFiles are the files of the backend there.
	linesFiles = "podkop-*.conf"
)

// writtenFor is the configuration the init script writes for a section of dnsmasq at its start.
func writtenFor(name string) string { return "/var/etc/dnsmasq.conf." + name }

// put puts the line into the folder of the first dnsmasq, for its next start. It tells why the line
// stays out, "" when it is there.
func (l line) put(system System, first *uci.Section) (kept string, err error) {
	name, err := system.Section()
	if err != nil {
		return "", err
	}
	folder, err := folderOf(system, first, name)
	if err != nil {
		return "", err
	}
	if inRAM, _ := path.Match("/tmp/"+linesFolders, folder); !inRAM {
		return "the folder of its further configuration (" + folder + ") is not the one of OpenWrt in RAM", nil
	}
	own := path.Join(folder, l.file)
	if there, err := readAll(system, own); err == nil && there == l.text() {
		return "", nil
	}
	if set := l.set(first); set != "" {
		return set, nil
	}
	where, option, err := l.against(system, first, name, folder, own)
	if err != nil {
		return "", err
	}
	if option != "" {
		return where + " has " + option, nil
	}
	if err := system.Test(l.text()); err != nil {
		return "it does not take the line: " + err.Error(), nil
	}
	return "", system.WriteFile(own, l.text())
}

// folderOf is the folder of further configuration the first dnsmasq reads at its next start, as the
// init script chooses it: that of the settings, or its own. How it names its own differs from one
// OpenWrt to another: the configuration of the last start tells it; before the first start since
// boot there is none, and it is that of 24.10 and 25.12.
func folderOf(system System, first *uci.Section, name string) (string, error) {
	if folder, _, _ := strings.Cut(first.Get("confdir"), ","); folder != "" {
		return folder, nil
	}
	folder := "/tmp/dnsmasq." + name + ".d"
	file, err := system.Open(writtenFor(name))
	if errors.Is(err, os.ErrNotExist) {
		return folder, nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	_, err = eachOption(file, []string{"conf-dir"}, func(_ string, value string) bool {
		folder, _, _ = strings.Cut(value, ",")
		return true
	})
	return folder, err
}

// against looks for the option of the line, or one it has no place beside, in all that dnsmasq
// would read at its next start: the configuration of its last start, the file of the user's own the
// next one begins with (it may be newer), the folder, the further text of the settings, and what any
// of them names. Read line by line and not by dnsmasq (--test): a blocker's list of 467 000 names
// beside them (18 MB) takes dnsmasq 40 MB, which a small router may not have twice.
func (l line) against(system System, first *uci.Section, name string, folder string, own string) (where string, option string, err error) {
	wanted := append([]string{l.option, "conf-file", "conf-dir", "conf-script"}, l.beside...)
	files := []string{writtenFor(name), "/etc/dnsmasq." + name + ".conf", "/etc/dnsmasq.conf"}
	inFolder := func(folder string) error {
		names, err := system.Names(folder)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, name := range names {
			// dnsmasq leaves the hidden ones out
			if !strings.HasPrefix(name, ".") {
				files = append(files, path.Join(folder, name))
			}
		}
		return nil
	}
	look := func(content io.Reader) (string, error) {
		var failed error
		found, err := eachOption(content, wanted, func(option string, value string) bool {
			switch option {
			case "conf-file":
				files = append(files, value)
			case "conf-dir":
				folder, _, _ := strings.Cut(value, ",")
				failed = inFolder(folder)
				return failed != nil
			default:
				// also conf-script: what the program writes is not known
				return true
			}
			return false
		})
		if failed != nil {
			return "", failed
		}
		return found, err
	}
	if err := inFolder(folder); err != nil {
		return "", "", err
	}
	// the init script writes this text into a file of the folder with "echo -e"
	option, err = look(strings.NewReader(strings.NewReplacer(`\n`, "\n", `\r`, "\n", `\t`, "\t").Replace(first.Get("extraconftext"))))
	if err != nil || option != "" {
		return "the further text of its settings (extraconftext)", option, err
	}
	read := map[string]bool{own: true}
	for len(files) > 0 {
		where, files = files[0], files[1:]
		if read[where] {
			continue
		}
		read[where] = true
		file, err := system.Open(where)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		option, err = look(file)
		file.Close()
		if err != nil || option != "" {
			return where, option, err
		}
	}
	return "", "", nil
}

// eachOption calls each for the lines of a configuration of dnsmasq that have one of the options
// wanted, with its value, until it returns true: the option it stopped at, "" at the end.
func eachOption(content io.Reader, wanted []string, each func(option string, value string) bool) (string, error) {
	reader := bufio.NewReaderSize(content, 16<<10)
	for {
		text, err := reader.ReadSlice('\n')
		if option, value, found := optionOf(text, wanted); found && each(option, value) {
			return option, nil
		}
		for err == bufio.ErrBufferFull {
			// the rest of a line longer than any option looked for
			_, err = reader.ReadSlice('\n')
		}
		if err == io.EOF {
			return "", nil
		}
		if err != nil {
			return "", E.Cause(err, "read the configuration of dnsmasq")
		}
	}
}

func optionOf(text []byte, wanted []string) (option string, value string, found bool) {
	text = bytes.TrimLeft(text, " \t")
	for _, option := range wanted {
		if !bytes.HasPrefix(text, []byte(option)) {
			continue
		}
		rest := bytes.TrimSpace(text[len(option):])
		if len(rest) == 0 || rest[0] == '#' {
			return option, "", true
		}
		if rest[0] == '=' {
			return option, string(bytes.TrimSpace(rest[1:])), true
		}
	}
	return "", "", false
}

func readAll(system System, name string) (string, error) {
	file, err := system.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	return string(content), err
}

// askAgain puts retryLine in place for the next start of dnsmasq. The take-over goes on without it:
// dnsmasq then asks the backend once, as before.
func askAgain(system System, first *uci.Section) {
	kept, err := retryLine.put(system, first)
	if err != nil {
		system.Tell("warn", "dnsmasq does not ask the backend again when an answer does not come: "+err.Error())
	} else if kept != "" {
		system.Tell("info", "dnsmasq does not ask the backend again when an answer does not come ("+retryLine.option+"): "+kept)
	}
}

// forget puts awayLine in place for the next start of dnsmasq, with its settings as they are now.
func forget(system System) {
	current, err := read(system)
	kept := ""
	if err == nil {
		kept, err = awayLine.put(system, current.section)
	}
	if err != nil {
		system.Tell("warn", "devices keep the addresses they get during the update for as long as those live: "+err.Error())
	} else if kept != "" {
		system.Tell("info", "devices keep the addresses they get during the update for as long as those live: dnsmasq gets no "+awayLine.option+" from podkop: "+kept)
	}
}

// ownLines are the files of the backend in the folders of dnsmasq in RAM, those of a write cut
// short among them.
func ownLines(system System) []string {
	var found []string
	folders, _ := system.Names("/tmp")
	for _, folder := range folders {
		if match, _ := path.Match(linesFolders, folder); !match {
			continue
		}
		files, _ := system.Names(path.Join("/tmp", folder))
		for _, file := range files {
			if match, _ := path.Match(linesFiles, strings.TrimPrefix(file, ".")); match {
				found = append(found, path.Join("/tmp", folder, file))
			}
		}
	}
	return found
}

// removeLines takes the lines of the backend out again, for the next start of dnsmasq; but may be one
// that stays.
func removeLines(system System, but ...line) {
	for _, file := range ownLines(system) {
		if slices.ContainsFunc(but, func(l line) bool { return l.file == path.Base(file) }) {
			continue
		}
		if err := system.Remove(file); err != nil {
			system.Tell("warn", "take the line of podkop out of the configuration of dnsmasq: "+err.Error())
		}
	}
}

// dropRefused is for a dnsmasq that does not run: when the option of retryLine came into its
// configuration a second time since the line was put there, dnsmasq does not start with it, and the line
// is taken out. It tells whether it was; dnsmasq is to be started then. The configuration is looked
// through as before put, and no dnsmasq is asked (--test): the one that is gone may have ended for want
// of memory, and procd starts it again meanwhile. Two that read a blocker's list at once took the memory
// twice and left the LAN without DNS for longer: 72 MB and 0.5-2 s more, with 934 000 names on 0.15 of a
// processor in a container (lab/runs/2026-12-24-0830/D-review.md).
func dropRefused(system System) bool {
	there := ownLines(system)
	if len(there) == 0 {
		return false
	}
	name, err := system.Section()
	if err != nil {
		return false
	}
	current, err := read(system)
	if err != nil {
		return false
	}
	folder, err := folderOf(system, current.section, name)
	if err != nil {
		return false
	}
	l := retryLine
	// dnsmasq runs with the line and these: one of them must not hide what keeps it from running
	l.beside = nil
	own := path.Join(folder, l.file)
	if !slices.Contains(there, own) {
		return false
	}
	where, option, err := l.against(system, current.section, name, folder, own)
	if err != nil || option != l.option {
		return false
	}
	removeLines(system)
	system.Tell("warn", "dnsmasq does not run, for it has "+option+" twice, from podkop and in "+where+": podkop's is taken out")
	return true
}

// Section asks the uci program for the name of the first section of dnsmasq: one without a name of
// its own has the one uci makes (cfg01411c), by which the init script names its files, and which
// "uci export" does not print.
func (Router) Section() (string, error) {
	output, err := exec.Command("uci", "-q", "-X", "show", section).Output()
	if err != nil {
		return "", E.Cause(err, "uci show ", section)
	}
	name, _, found := strings.Cut(strings.TrimPrefix(string(output), "dhcp."), "=")
	if !found || strings.ContainsAny(name, "./\n") {
		return "", E.New("uci show ", section, ": no name of a section")
	}
	return name, nil
}

// Open opens a file of dnsmasq's configuration. What is no file (a folder in the folder, a pipe,
// which would hold the reader) is none.
func (Router) Open(name string) (io.ReadCloser, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrNotExist
	}
	return os.Open(name)
}

func (Router) Names(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, err
}

// WriteFile writes beside the file, under a name dnsmasq leaves out (hidden), and renames: dnsmasq
// may be started at any time, and half an option on a full /tmp would keep it from running.
func (Router) WriteFile(name string, content string) error {
	folder, base := filepath.Split(name)
	// before the first start of dnsmasq since boot there is no folder: the init script makes it so
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	beside := folder + "." + base
	err := os.WriteFile(beside, []byte(content), 0o644)
	if err == nil {
		err = os.Rename(beside, name)
	}
	if err != nil {
		_ = os.Remove(beside)
	}
	return err
}

func (Router) Remove(name string) error { return os.Remove(name) }

// testTimeout is how long dnsmasq has to read a line, far more than it needs: the take-over waits for
// it.
const testTimeout = time.Minute

// Test runs "dnsmasq --test", which reads the configuration and starts nothing. "-" is its standard
// input (dnsmasq 2.86, that of OpenWrt 22.03, and later).
func (Router) Test(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/sbin/dnsmasq", "--test", "-C", "-")
	command.Stdin = strings.NewReader(text)
	output, err := command.CombinedOutput()
	if err == nil {
		return nil
	}
	if said := strings.TrimSpace(string(output)); said != "" {
		return E.New(said)
	}
	return E.Cause(err, "dnsmasq --test")
}

func (r Router) Tell(level string, message string) {
	if r.Log != nil {
		r.Log(level, message)
	}
}
