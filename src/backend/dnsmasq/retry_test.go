package dnsmasq

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq/dnsmasqtest"
	"github.com/stretchr/testify/require"
)

const (
	retryPath = dnsmasqtest.Folder + "/podkop-retry.conf"
	retryText = "fast-dns-retry=100,3000\n"
	// plainFile is /etc/config/dhcp of a router nobody changed much
	plainFile = "config dnsmasq\n\toption cachesize '1000'\n\toption noresolv '0'\n"
	// plainWritten is what the init script writes from it
	plainWritten = "# auto-generated config file from /etc/config/dhcp\nconf-file=/etc/dnsmasq.conf\ndnssec-check-unsigned\nserver=8.8.8.8\n" +
		"conf-dir=" + dnsmasqtest.Folder + "\nuser=dnsmasq\n\nconf-file=/usr/share/dnsmasq/rfc6761.conf\n"
)

// ran is a router whose dnsmasq ran before with a configuration of the init script.
func ran(files map[string]string) *router {
	system := &router{File: plainFile, Files: map[string]string{dnsmasqtest.Written: plainWritten, "/etc/dnsmasq.conf": "# nothing\n"}}
	for name, content := range files {
		system.Files[name] = content
	}
	return system
}

// The line is put into the folder dnsmasq reads at its next start, once; the give-back takes it out,
// also when nothing of the settings is taken.
func TestRetryLine(t *testing.T) {
	t.Parallel()
	system := ran(nil)
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, retryText, system.Files[retryPath])
	require.Equal(t, []string{retryText}, system.Tested, "dnsmasq is asked for the line alone, not for a blocker's list")
	require.Empty(t, system.Told)
	require.NoError(t, system.Start())
	// there already: nothing is read again
	system.Tested, system.Opened = nil, nil
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, system.Tested)
	require.NotContains(t, system.Opened, "/etc/dnsmasq.conf")

	// a line of another version goes when this one's is put
	system.Files[retryPath] = "fast-dns-retry=9\n"
	_, err = TakeOver(system)
	require.NoError(t, err)
	require.Equal(t, retryText, system.Files[retryPath])

	system.Files[dnsmasqtest.Folder+"/.podkop-retry.conf"] = "fast-"
	system.Files[dnsmasqtest.Folder+"/user.conf"] = "address=/x/1.2.3.4\n"
	changed, err = Restore(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.NotContains(t, system.Files, retryPath)
	require.NotContains(t, system.Files, dnsmasqtest.Folder+"/.podkop-retry.conf")
	require.Contains(t, system.Files, dnsmasqtest.Folder+"/user.conf")

	// a line left behind with nothing else taken
	for _, giveBack := range []func(System) (bool, error){Restore, GiveBackBeforeStart} {
		system.Files["/tmp/dnsmasq.d/podkop-retry.conf"] = retryText
		changed, err = giveBack(system)
		require.NoError(t, err)
		require.False(t, changed)
		require.NotContains(t, system.Files, "/tmp/dnsmasq.d/podkop-retry.conf")
	}
}

// At boot, before dnsmasq has started: no configuration, no folder, and the line is there for the
// first start.
func TestRetryLineAtBoot(t *testing.T) {
	t.Parallel()
	system := &router{File: plainFile}
	changed, err := Prepare(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Zero(t, system.Applies)
	require.Equal(t, map[string]string{retryPath: retryText}, system.Files)
}

// Where dnsmasq would not start with the line, or it is not wanted, it stays out, the take-over goes
// on, and the log tells why.
func TestRetryLineKeptOut(t *testing.T) {
	t.Parallel()
	const has = "[info] dnsmasq does not ask the backend again when an answer does not come (fast-dns-retry): "
	extra := func(text string) string {
		return "config dnsmasq\n\toption extraconftext '" + text + "'\n"
	}
	for name, test := range map[string]struct {
		file    string
		files   map[string]string
		unknown []string
		full    error
		unread  map[string]error
		boot    bool
		told    string
	}{
		"in /etc/dnsmasq.conf":      {files: map[string]string{"/etc/dnsmasq.conf": "\tfast-dns-retry = 500 # mine\n"}, told: has + "/etc/dnsmasq.conf has fast-dns-retry"},
		"with no value":             {files: map[string]string{"/etc/dnsmasq.conf": "# x\nfast-dns-retry"}, told: has + "/etc/dnsmasq.conf has fast-dns-retry"},
		"the same, at boot":         {boot: true, files: map[string]string{"/etc/dnsmasq.conf": "fast-dns-retry=500\n"}, told: has + "/etc/dnsmasq.conf has fast-dns-retry"},
		"in the section's own file": {files: map[string]string{"/etc/dnsmasq.cfg01411c.conf": "fast-dns-retry\n"}, told: has + "/etc/dnsmasq.cfg01411c.conf has fast-dns-retry"},
		"in a file that one names": {files: map[string]string{"/etc/dnsmasq.conf": "conf-file=/etc/more.conf\n", "/etc/more.conf": "conf-dir=/etc/d.d,*.conf\nconf-file=/etc/dnsmasq.conf\n",
			"/etc/d.d/a.conf": strings.Repeat("address=/blocked.example/0.0.0.0\n", 5000) + strings.Repeat("x", 100_000) + "\nfast-dns-retry=9\n"}, told: has + "/etc/d.d/a.conf has fast-dns-retry"},
		"in the folder":            {files: map[string]string{dnsmasqtest.Folder + "/blocker.conf": "fast-dns-retry=9\n"}, told: has + dnsmasqtest.Folder + "/blocker.conf has fast-dns-retry"},
		"in the text of LuCI":      {file: extra(`max-ttl=9\nfast-dns-retry=9`), told: has + "the further text of its settings (extraconftext) has fast-dns-retry"},
		"a program writes it":      {files: map[string]string{"/etc/dnsmasq.conf": "conf-script=/etc/x.sh\n"}, told: has + "/etc/dnsmasq.conf has conf-script"},
		"DNSSEC":                   {file: "config dnsmasq\n\toption dnssec '1'\n", told: has + "DNSSEC is on in its settings"},
		"DNSSEC in a file":         {files: map[string]string{"/etc/dnsmasq.conf": "dnssec\n"}, told: has + "/etc/dnsmasq.conf has dnssec"},
		"an old dnsmasq":           {unknown: []string{"fast-dns-retry"}, told: has + "it does not take the line: dnsmasq: bad option at line 1 of stdin"},
		"a folder of the user":     {file: "config dnsmasq\n\toption confdir '/etc/dnsmasq.d,*.conf'\n", told: has + "the folder of its further configuration (/etc/dnsmasq.d) is not the one of OpenWrt in RAM"},
		"the folder of dnsmasq":    {files: map[string]string{dnsmasqtest.Written: "conf-dir=/opt/x\n"}, told: has + "the folder of its further configuration (/opt/x) is not the one of OpenWrt in RAM"},
		"a full /tmp":              {full: syscall.ENOSPC, told: "[warn] dnsmasq does not ask the backend again when an answer does not come: no space left on device"},
		"a file that is not read":  {unread: map[string]error{"/etc/dnsmasq.conf": syscall.EIO}, told: "[warn] dnsmasq does not ask the backend again when an answer does not come: input/output error"},
		"a configuration not read": {unread: map[string]error{dnsmasqtest.Written: syscall.EIO}, told: "[warn] dnsmasq does not ask the backend again when an answer does not come: input/output error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			system := ran(test.files)
			if test.boot {
				delete(system.Files, dnsmasqtest.Written)
			}
			if test.file != "" {
				system.File = test.file
			}
			system.Unknown, system.WriteError, system.OpenError = test.unknown, test.full, test.unread
			changed, err := TakeOver(system)
			require.NoError(t, err)
			require.True(t, changed)
			require.True(t, gets(t, system).ours())
			require.Equal(t, 1, system.Applies)
			require.Empty(t, ownLines(system))
			require.Equal(t, []string{test.told}, system.Told)
		})
	}

	// the folder of 23.05, one for all sections, as its configuration names it
	system := ran(map[string]string{dnsmasqtest.Written: "conf-file=/etc/dnsmasq.conf\nconf-dir=/tmp/dnsmasq.d\n"})
	_, err := TakeOver(system)
	require.NoError(t, err)
	require.Equal(t, []string{"/tmp/dnsmasq.d/podkop-retry.conf"}, ownLines(system))
	require.Empty(t, system.Told)
}

// The room the last blocks of a full /tmp give is for the take-over: one that did not hold leaves no
// line behind that the give-back of the failed start would have to take out.
func TestRetryLineAfterTheSettings(t *testing.T) {
	t.Parallel()
	system := lost{ran(nil)}
	_, err := TakeOver(system)
	require.ErrorContains(t, err, "did not hold")
	require.Empty(t, ownLines(system))
}

// The stop of an update by opkg: dnsmasq is given back and started with a short life of its answers.
// The release command after it leaves the line, the next stop of any other kind takes it out.
func TestRestoreForUpdate(t *testing.T) {
	t.Parallel()
	const away = dnsmasqtest.Folder + "/podkop-away.conf"
	system := ran(nil)
	_, err := TakeOver(system)
	require.NoError(t, err)
	changed, err := RestoreForUpdate(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.False(t, gets(t, system).taken())
	require.Equal(t, 2, system.Applies)
	require.Equal(t, "max-ttl=10\n", system.Files[away])
	require.NotContains(t, system.Files, retryPath)
	require.Empty(t, system.Told)
	require.NoError(t, system.Start())
	changed, err = RestoreForUpdate(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, []string{away}, ownLines(system))
	require.Equal(t, 2, system.Applies)
	_, err = Restore(system)
	require.NoError(t, err)
	require.Empty(t, ownLines(system))

	const kept = "[info] devices keep the addresses they get during the update for as long as those live: dnsmasq gets no max-ttl from podkop: "
	for name, test := range map[string]struct {
		file  string
		files map[string]string
		full  error
		told  string
	}{
		"of the user's, in a file":     {files: map[string]string{"/etc/dnsmasq.conf": "max-ttl=77\n"}, told: kept + "/etc/dnsmasq.conf has max-ttl"},
		"of the user's, in LuCI":       {file: "config dnsmasq\n\toption max_ttl '60'\n", told: kept + "its settings have max_ttl"},
		"of the user's, in LuCI's box": {file: "config dnsmasq\n\toption extraconftext 'max-ttl=5'\n", told: kept + "the further text of its settings (extraconftext) has max-ttl"},
		"a full /tmp":                  {full: syscall.ENOSPC, told: "[warn] devices keep the addresses they get during the update for as long as those live: no space left on device"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			system := ran(test.files)
			if test.file != "" {
				system.File = test.file
			}
			_, err := TakeOver(system)
			require.NoError(t, err)
			require.Empty(t, system.Told)
			system.WriteError = test.full
			changed, err := RestoreForUpdate(system)
			require.NoError(t, err)
			require.True(t, changed)
			require.Equal(t, 2, system.Applies)
			require.Empty(t, ownLines(system))
			require.Equal(t, []string{test.told}, system.Told)
		})
	}

	// a take-over that was committed goes out of the file as at any stop
	system = ran(nil)
	_, err = TakeOver(system)
	require.NoError(t, err)
	system.File, system.Staged = string(must(system.ReadSettings())), nil
	_, err = RestoreForUpdate(system)
	require.NoError(t, err)
	require.False(t, inFile(t, system).taken())
	require.Equal(t, []string{away}, ownLines(system))
}

// A dnsmasq that does not run loses the line of the backend when that is what keeps it from running: the
// option came in a second time. dnsmasq itself is not asked: procd starts one meanwhile, and two that
// read a blocker's list at once need the memory twice.
func TestDropRefused(t *testing.T) {
	t.Parallel()
	system := ran(nil)
	require.False(t, dropRefused(system))
	require.Empty(t, system.Opened, "nothing of the backend is there")

	const told = "[warn] dnsmasq does not run, for it has fast-dns-retry twice, from podkop and in "
	const more = "config dnsmasq\n\toption extraconftext 'cache-size=9\\nfast-dns-retry=9'\n"
	for name, test := range map[string]struct {
		file   string
		files  map[string]string
		unread map[string]error
		// runs tells that dnsmasq would start, told what the user is told when the line goes
		runs bool
		told string
	}{
		"killed":                     {runs: true},
		"in the user's file":         {files: map[string]string{"/etc/dnsmasq.conf": "fast-dns-retry=500\n"}, told: told + "/etc/dnsmasq.conf"},
		"in the folder":              {files: map[string]string{dnsmasqtest.Folder + "/user.conf": "fast-dns-retry\n"}, told: told + dnsmasqtest.Folder + "/user.conf"},
		"in the text of LuCI":        {file: more, files: map[string]string{dnsmasqtest.Folder + "/extraconftext.conf": "cache-size=9\nfast-dns-retry=9\n"}, told: told + "the further text of its settings (extraconftext)"},
		"beside DNSSEC":              {files: map[string]string{"/etc/dnsmasq.conf": "dnssec\nfast-dns-retry\n"}, told: told + "/etc/dnsmasq.conf"},
		"DNSSEC came in":             {files: map[string]string{"/etc/dnsmasq.conf": "dnssec\n"}, runs: true},
		"a program came in":          {files: map[string]string{"/etc/dnsmasq.conf": "conf-script=/etc/x.sh\n"}, runs: true},
		"an option it does not know": {files: map[string]string{"/etc/dnsmasq.conf": "nonsense\n"}},
		"the folder is another now":  {file: "config dnsmasq\n\toption confdir '/etc/d.d'\n", files: map[string]string{"/etc/d.d/a": "fast-dns-retry\n"}, runs: true},
		"a file that is not read":    {unread: map[string]error{"/etc/dnsmasq.conf": syscall.EIO}, runs: true},
		"its configuration not read": {unread: map[string]error{dnsmasqtest.Written: syscall.EIO}, runs: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			system := ran(nil)
			_, err := TakeOver(system)
			require.NoError(t, err)
			for name, content := range test.files {
				system.Files[name] = content
			}
			if test.file != "" {
				system.File = test.file
			}
			system.OpenError, system.Tested, system.Unknown = test.unread, nil, []string{"nonsense"}
			require.Equal(t, test.runs, system.Start() == nil)
			require.Equal(t, test.told != "", dropRefused(system))
			require.Empty(t, system.Tested, "no second dnsmasq")
			if test.told == "" {
				require.Equal(t, []string{retryPath}, ownLines(system))
				require.Empty(t, system.Told)
				return
			}
			require.Empty(t, ownLines(system))
			require.Equal(t, []string{test.told + ": podkop's is taken out"}, system.Told)
			require.NoError(t, system.Start())
			// and the next take-over leaves it out
			_, err = TakeOver(system)
			require.NoError(t, err)
			require.Empty(t, ownLines(system))
		})
	}
}

// What the router's own files are read and written with.
func TestRouterFiles(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	system := Router{}
	name := filepath.Join(directory, "dnsmasq.x.d", "podkop-retry.conf")
	require.NoError(t, system.WriteFile(name, retryText))
	names, err := system.Names(filepath.Dir(name))
	require.NoError(t, err)
	require.Equal(t, []string{"podkop-retry.conf"}, names)
	content, err := readAll(system, name)
	require.NoError(t, err)
	require.Equal(t, retryText, content)
	info, err := os.Stat(name)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())

	// a folder in the folder and a pipe are no files: reading a pipe would never end
	require.NoError(t, syscall.Mkfifo(filepath.Join(directory, "pipe"), 0o600))
	for _, other := range []string{directory, filepath.Join(directory, "pipe"), filepath.Join(directory, "none")} {
		_, err = system.Open(other)
		require.ErrorIs(t, err, os.ErrNotExist, other)
	}
	// a write that fails leaves nothing
	require.Error(t, system.WriteFile(filepath.Join(name, "x"), retryText))
	require.NoError(t, os.Mkdir(filepath.Join(directory, "full"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(directory, "full", "podkop-retry.conf"), 0o755))
	require.Error(t, system.WriteFile(filepath.Join(directory, "full", "podkop-retry.conf"), retryText))
	names, err = system.Names(filepath.Join(directory, "full"))
	require.NoError(t, err)
	require.Equal(t, []string{"podkop-retry.conf"}, names)
	// a file that cannot be written whole (a full /tmp; /dev/full takes nothing) leaves the one that was
	// there as it was, and nothing beside it: dnsmasq does not start with half an option
	require.NoError(t, os.Symlink("/dev/full", filepath.Join(filepath.Dir(name), ".podkop-retry.conf")))
	require.ErrorIs(t, system.WriteFile(name, "fast-dns-retry=200,4000\n"), syscall.ENOSPC)
	content, err = readAll(system, name)
	require.NoError(t, err)
	require.Equal(t, retryText, content)
	names, err = system.Names(filepath.Dir(name))
	require.NoError(t, err)
	require.Equal(t, []string{"podkop-retry.conf"}, names)
	require.NoError(t, system.Remove(name))
	system.Tell("info", "nobody listens")
}

// unread is a reader that fails after its text.
type unread struct{ io.Reader }

func (u unread) Read(into []byte) (int, error) {
	read, err := u.Reader.Read(into)
	if err == io.EOF {
		err = syscall.EIO
	}
	return read, err
}

func TestEachOption(t *testing.T) {
	t.Parallel()
	_, err := eachOption(unread{strings.NewReader("server=1.1.1.1\n")}, []string{"max-ttl"}, func(string, string) bool { return true })
	require.True(t, errors.Is(err, syscall.EIO))
	var seen []string
	_, err = eachOption(strings.NewReader("max-ttl=5\nmax-ttl-x=6\n #max-ttl=7\n max-ttl = 8 \nmax-ttl#9\nmax-ttl"), []string{"max-ttl"}, func(_ string, value string) bool {
		seen = append(seen, value)
		return false
	})
	require.NoError(t, err)
	require.Equal(t, []string{"5", "8", "", ""}, seen)
}

// The configuration with a blocker's list of 467 000 names in the folder (18 MB), the largest seen.
func BenchmarkRetryLineLargeList(b *testing.B) {
	system := ran(map[string]string{dnsmasqtest.Folder + "/blocker.conf": strings.Repeat("address=/some-blocked-name.example/0.0.0.0\n", 467_000)})
	for b.Loop() {
		delete(system.Files, retryPath)
		if _, err := TakeOver(system); err != nil {
			b.Fatal(err)
		}
	}
}
