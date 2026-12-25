package dnsmasq

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq/dnsmasqtest"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	"github.com/stretchr/testify/require"
)

// router is the dnsmasq of a router: its settings file and what is staged on it.
type router = dnsmasqtest.Router

func lines(script string) []string {
	return strings.Split(strings.TrimSpace(script), "\n")
}

// gets reads the settings as dnsmasq gets them.
func gets(t *testing.T, system System) *state {
	t.Helper()
	current, err := read(system)
	require.NoError(t, err)
	return current
}

// inFile reads the settings file alone.
func inFile(t *testing.T, system System) *state {
	t.Helper()
	current, err := readFile(system)
	require.NoError(t, err)
	return current
}

func TestTakeOver(t *testing.T) {
	t.Parallel()
	file := "config dnsmasq\n\toption cachesize '1000'\n\tlist server '8.8.8.8'\n\tlist server '/lan/192.168.1.1'\n\toption noresolv '0'\n"
	system := &router{File: file}
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, 1, system.Applies)
	require.Equal(t, []string{
		"add_list dhcp.@dnsmasq[0].server='127.0.0.42'",
		"add_list dhcp.@dnsmasq[0].podkop_server='8.8.8.8'",
		"del_list dhcp.@dnsmasq[0].server='8.8.8.8'",
		"set dhcp.@dnsmasq[0].podkop_noresolv='0'",
		"set dhcp.@dnsmasq[0].podkop_cachesize='1000'",
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"set dhcp.@dnsmasq[0].cachesize='0'",
		"set dhcp.@dnsmasq[0].dnsforwardmax='1000'",
		"set dhcp.@dnsmasq[0].podkop_taken='1'",
	}, lines(system.Scripts[0]))
	// staged, not committed: the file is as it was, dnsmasq gets the take-over
	require.Equal(t, file, system.File)
	require.True(t, gets(t, system).ours())
	require.False(t, inFile(t, system).taken())

	// a dnsmasq with nothing set: nothing to keep
	system = &router{File: "config dnsmasq\n\toption domain 'lan'\n"}
	_, err = TakeOver(system)
	require.NoError(t, err)
	require.Equal(t, []string{"add_list dhcp.@dnsmasq[0].server='127.0.0.42'", "set dhcp.@dnsmasq[0].noresolv='1'", "set dhcp.@dnsmasq[0].cachesize='0'",
		"set dhcp.@dnsmasq[0].dnsforwardmax='1000'", "set dhcp.@dnsmasq[0].podkop_taken='1'"}, lines(system.Scripts[0]))

	// it asks the backend already: nothing is done, dnsmasq is not started again
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n\tlist podkop_server '8.8.8.8'\n"}
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, system.Scripts)
	require.Zero(t, system.Applies)

	// it asks the backend with nothing kept and no marker: marked, not started again
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n"}
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, []string{"set dhcp.@dnsmasq[0].podkop_taken='1'"}, lines(system.Scripts[0]))
	require.Zero(t, system.Applies)

	// taken over by a release before this one, in the file, without the number of questions:
	// raised, and dnsmasq takes it
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\tlist podkop_server '8.8.8.8'\n\toption podkop_taken '1'\n"}
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, []string{"set dhcp.@dnsmasq[0].dnsforwardmax='1000'"}, lines(system.Scripts[0]))
	require.Equal(t, 1, system.Applies)

	// marked and kept, but given back by hand since (no 127.0.0.42): what was kept is
	// stale, what it has now is kept
	system = &router{File: "config dnsmasq\n\tlist server '1.1.1.1'\n\toption cachesize '500'\n\tlist podkop_server '8.8.8.8'\n\toption podkop_cachesize '1000'\n\toption podkop_dnsforwardmax '300'\n\toption podkop_taken '1'\n"}
	_, err = TakeOver(system)
	require.NoError(t, err)
	require.Equal(t, []string{
		"delete dhcp.@dnsmasq[0].podkop_server",
		"delete dhcp.@dnsmasq[0].podkop_noresolv",
		"delete dhcp.@dnsmasq[0].podkop_cachesize",
		"delete dhcp.@dnsmasq[0].podkop_dnsforwardmax",
		"add_list dhcp.@dnsmasq[0].server='127.0.0.42'",
		"add_list dhcp.@dnsmasq[0].podkop_server='1.1.1.1'",
		"del_list dhcp.@dnsmasq[0].server='1.1.1.1'",
		"set dhcp.@dnsmasq[0].podkop_cachesize='500'",
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"set dhcp.@dnsmasq[0].cachesize='0'",
		"set dhcp.@dnsmasq[0].dnsforwardmax='1000'",
		"set dhcp.@dnsmasq[0].podkop_taken='1'",
	}, lines(system.Scripts[0]))

	_, err = TakeOver(&router{File: "config dhcp 'lan'\n"})
	require.Error(t, err)

	// taken over before, then a forwarding for the names of a domain added while the backend
	// ran (another package, the user): it stays, and nothing is done; a server for every name
	// added is kept with the others, the forwarding stays where it is
	taken := "\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n\tlist podkop_server '8.8.8.8'\n\toption podkop_cachesize '1000'\n\toption podkop_taken '1'\n"
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\tlist server '/corp.lan/192.168.1.5'\n" + taken}
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, system.Scripts)
	require.Zero(t, system.Applies)
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\tlist server '/corp.lan/192.168.1.5'\n\tlist server '9.9.9.9'\n" + taken}
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, []string{
		"add_list dhcp.@dnsmasq[0].podkop_server='9.9.9.9'",
		"del_list dhcp.@dnsmasq[0].server='9.9.9.9'",
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"set dhcp.@dnsmasq[0].cachesize='0'",
		"set dhcp.@dnsmasq[0].podkop_taken='1'",
	}, lines(system.Scripts[0]))
}

// The number of questions dnsmasq keeps waiting: a smaller one of the user's own is kept and
// comes back, a larger one stays.
func TestTakeOverForwardMax(t *testing.T) {
	t.Parallel()
	system := &router{File: "config dnsmasq\n\toption dnsforwardmax '300'\n\toption cachesize '1000'\n"}
	_, err := TakeOver(system)
	require.NoError(t, err)
	require.Contains(t, lines(system.Scripts[0]), "set dhcp.@dnsmasq[0].podkop_dnsforwardmax='300'")
	require.Equal(t, "1000", gets(t, system).forwardMax)
	// given back from the file (another program committed the take-over): 300 again
	system = &router{File: string(must(system.ReadSettings()))}
	_, err = Restore(system)
	require.NoError(t, err)
	require.Equal(t, "300", inFile(t, system).forwardMax)
	require.Empty(t, inFile(t, system).keptForwardMax)

	system = &router{File: "config dnsmasq\n\toption dnsforwardmax '2000'\n"}
	_, err = TakeOver(system)
	require.NoError(t, err)
	require.NotContains(t, system.Scripts[0], "dnsforwardmax")
	require.Equal(t, "2000", gets(t, system).forwardMax)

	// the backend's own goes with the take-over the file holds
	system = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n\toption podkop_cachesize '1000'\n\toption podkop_taken '1'\n"}
	_, err = Restore(system)
	require.NoError(t, err)
	require.Empty(t, inFile(t, system).forwardMax)
}

// formatted is a settings text as the uci program writes it.
func formatted(t *testing.T, text string) string {
	t.Helper()
	parsed, err := uci.Parse([]byte(text))
	require.NoError(t, err)
	return string(parsed.Format())
}

func must(content []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return content
}

// lost is a router whose /tmp is too full to keep what is staged: the uci program says
// nothing.
type lost struct{ *router }

func (lost) Batch(string) error { return nil }

func TestTakeOverNotKept(t *testing.T) {
	t.Parallel()
	system := lost{&router{File: "config dnsmasq\n\tlist server '8.8.8.8'\n"}}
	changed, err := TakeOver(system)
	require.ErrorContains(t, err, "did not hold")
	require.False(t, changed)
	require.Zero(t, system.Applies)
}

// At boot dnsmasq is set before it starts: the same settings as TakeOver, no start.
func TestPrepare(t *testing.T) {
	t.Parallel()
	file := "config dnsmasq\n\toption cachesize '1000'\n\tlist server '8.8.8.8'\n"
	prepared := &router{File: file}
	changed, err := Prepare(prepared)
	require.NoError(t, err)
	require.True(t, changed)
	require.Zero(t, prepared.Applies)
	require.Equal(t, file, prepared.File)
	taken := &router{File: file}
	_, err = TakeOver(taken)
	require.NoError(t, err)
	require.Equal(t, taken.Scripts, prepared.Scripts)

	// set already (in the file: a release before this one, or another program's commit)
	prepared = &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n\toption podkop_taken '1'\n"}
	changed, err = Prepare(prepared)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, prepared.Scripts)
	require.Zero(t, prepared.Applies)
}

// A take-over that is staged is dropped: dnsmasq gets the file again, the file is never
// written, also when the user saved a change in LuCI meanwhile (LuCI commits its own staged
// changes only).
func TestRestoreStaged(t *testing.T) {
	t.Parallel()
	file := "config dnsmasq\n\toption domain 'lan'\n\toption cachesize '1000'\n\tlist server '8.8.8.8'\n\tlist server '/lan/192.168.1.1'\n"
	system := &router{File: file}
	_, err := TakeOver(system)
	require.NoError(t, err)
	changed, err := Restore(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, [][]string{staged}, system.Reverted)
	require.Empty(t, system.Staged)
	require.Zero(t, system.Edits)
	require.Equal(t, 2, system.Applies)
	require.Equal(t, file, system.File)
	require.Equal(t, formatted(t, file), string(must(system.ReadSettings())))

	// the user saved in LuCI while the backend ran: that is what dnsmasq gets back
	system = &router{File: file}
	_, err = TakeOver(system)
	require.NoError(t, err)
	saved := strings.Replace(file, "\tlist server '8.8.8.8'\n", "\tlist server '1.0.0.1'\n\toption localservice '0'\n", 1)
	system.File = saved
	require.False(t, gets(t, system).ours(), "a server the user added while the backend runs is asked too, until the next take-over")
	_, err = TakeOver(system)
	require.NoError(t, err)
	require.True(t, gets(t, system).ours())
	_, err = Restore(system)
	require.NoError(t, err)
	require.Equal(t, saved, system.File)
	require.Equal(t, formatted(t, saved), string(must(system.ReadSettings())))
}

var errFull = syscall.ENOSPC

// restoredFrom gives back a take-over the file holds, both ways: written into the file, and
// staged because the write failed (FileKept). It returns the lines staged in the second, and
// what the file holds after the first; both give dnsmasq the same settings.
func restoredFrom(t *testing.T, file string, resolvFile bool) ([]string, *state) {
	t.Helper()
	full := &router{File: file, ResolvFile: resolvFile, EditError: errFull}
	changed, err := Restore(full)
	require.True(t, changed)
	var kept *FileKept
	require.ErrorAs(t, err, &kept)
	require.ErrorIs(t, err, syscall.ENOSPC)
	require.Equal(t, file, full.File)
	require.Equal(t, 1, full.Applies)
	written := &router{File: file, ResolvFile: resolvFile}
	changed, err = Restore(written)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, 1, written.Edits)
	require.Empty(t, written.Staged)
	require.Equal(t, 1, written.Applies)
	require.Equal(t, gets(t, full), inFile(t, written))
	require.Len(t, full.Scripts, 1)
	return lines(full.Scripts[0]), inFile(t, written)
}

// A take-over the file holds (another program's "uci commit dhcp", a release before this one)
// is taken out of the file from what was kept; on a full overlay it is given back staged.
func TestRestoreFile(t *testing.T) {
	t.Parallel()
	given, _ := restoredFrom(t, "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\tlist podkop_server '8.8.8.8'\n\tlist podkop_server '9.9.9.9'\n\toption podkop_noresolv '1'\n\toption podkop_cachesize '1000'\n", false)
	require.Equal(t, []string{
		"set dhcp.@dnsmasq[0].cachesize='1000'",
		"delete dhcp.@dnsmasq[0].podkop_cachesize",
		"set dhcp.@dnsmasq[0].noresolv='1'",
		"delete dhcp.@dnsmasq[0].podkop_noresolv",
		"del_list dhcp.@dnsmasq[0].server='127.0.0.42'",
		"add_list dhcp.@dnsmasq[0].server='8.8.8.8'",
		"add_list dhcp.@dnsmasq[0].server='9.9.9.9'",
		"delete dhcp.@dnsmasq[0].podkop_server",
	}, given)

	// taken over with nothing to keep: the resolvers netifd collects, and dnsmasq told to
	// read them
	given, _ = restoredFrom(t, "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption podkop_taken '1'\n", true)
	require.Equal(t, []string{"delete dhcp.@dnsmasq[0].podkop_taken", "set dhcp.@dnsmasq[0].cachesize='150'", "set dhcp.@dnsmasq[0].noresolv='0'", "del_list dhcp.@dnsmasq[0].server='127.0.0.42'",
		"set dhcp.@dnsmasq[0].resolvfile='/tmp/resolv.conf.d/resolv.conf.auto'"}, given)

	// it was told not to read the resolvers and has no servers kept
	given, _ = restoredFrom(t, "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption podkop_noresolv '1'\n", true)
	require.Contains(t, given, "set dhcp.@dnsmasq[0].noresolv='0'")

	// a forwarding added by hand while the backend ran stays; with no server for every
	// name kept, the resolvers are read, and a resolv file set by hand stays
	given, _ = restoredFrom(t, "config dnsmasq\n\tlist server '127.0.0.42'\n\tlist server '/corp.lan/192.168.1.5'\n\toption noresolv '1'\n\toption cachesize '0'\n"+
		"\toption podkop_cachesize '1000'\n\toption podkop_taken '1'\n\toption resolvfile '/etc/resolv.mine'\n", true)
	require.Equal(t, []string{"delete dhcp.@dnsmasq[0].podkop_taken", "set dhcp.@dnsmasq[0].cachesize='1000'", "delete dhcp.@dnsmasq[0].podkop_cachesize",
		"set dhcp.@dnsmasq[0].noresolv='0'", "del_list dhcp.@dnsmasq[0].server='127.0.0.42'"}, given)

	// set by hand to ask the backend (dont_touch_dhcp), with nothing kept and no marker:
	// it is the user's setting, and it stays
	system := &router{ResolvFile: true, File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n"}
	changed, err := Restore(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, system.Reverted)
	require.Zero(t, system.Edits)

	// a dnsmasq the backend never touched is left alone
	system = &router{File: "config dnsmasq\n\tlist server '8.8.8.8'\n\toption cachesize '1000'\n"}
	changed, err = Restore(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, system.Scripts)
	require.Zero(t, system.Applies)
}

// The take-over committed by another program on a full overlay: given back staged at the
// stop; the next start stages the take-over on that, and the stop after it, with room on the
// flash, takes the take-over out of the file.
func TestRestoreFileLater(t *testing.T) {
	t.Parallel()
	user := "config dnsmasq\n\toption cachesize '1000'\n\tlist server '8.8.8.8'\n"
	system := &router{File: user}
	_, err := TakeOver(system)
	require.NoError(t, err)
	// another program's "uci commit dhcp": what is staged goes into the file
	system.File = string(must(system.ReadSettings()))
	system.Staged = nil
	require.True(t, inFile(t, system).taken())

	system.EditError = errFull
	changed, err := Restore(system)
	require.True(t, changed)
	require.True(t, errors.As(err, new(*FileKept)))
	require.False(t, gets(t, system).taken())
	require.Equal(t, []string{"8.8.8.8"}, gets(t, system).servers)
	require.True(t, inFile(t, system).taken())

	_, err = TakeOver(system)
	require.NoError(t, err)
	require.True(t, gets(t, system).ours())

	system.EditError = nil
	_, err = Restore(system)
	require.NoError(t, err)
	require.Empty(t, system.Staged)
	require.False(t, inFile(t, system).taken())
	require.Equal(t, []string{"8.8.8.8"}, inFile(t, system).servers)
	require.Equal(t, "1000", inFile(t, system).cacheSize)

	// a stop after the FileKept with no start between (the removal of the package once the
	// flash has room): what is staged is not taken, the file is, and the file is written
	system = &router{File: user}
	_, err = TakeOver(system)
	require.NoError(t, err)
	system.File = string(must(system.ReadSettings()))
	system.Staged = nil
	system.EditError = errFull
	_, err = Restore(system)
	require.True(t, errors.As(err, new(*FileKept)))
	require.False(t, gets(t, system).taken())
	system.EditError = nil
	changed, err = Restore(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Empty(t, system.Staged)
	require.False(t, inFile(t, system).taken())
	require.Equal(t, []string{"8.8.8.8"}, inFile(t, system).servers)
}

// Before a restart dnsmasq stays as it is: nothing is given back, nothing is started. Only a
// take-over another program committed (apk does after every package) goes out of the file, and is
// staged again: the give-back after it finds the file as the user made it.
func TestHandOver(t *testing.T) {
	t.Parallel()
	user := "config dnsmasq\n\toption cachesize '1000'\n\tlist server '8.8.8.8'\n\tlist server '/lan/192.168.1.1'\n"
	system := &router{File: user}
	_, err := TakeOver(system)
	require.NoError(t, err)
	staged, files := slices.Clone(system.Staged), maps.Clone(system.Files)
	givenBack, err := HandOver(system)
	require.NoError(t, err)
	require.False(t, givenBack)
	require.Equal(t, staged, system.Staged)
	require.Equal(t, files, system.Files)
	require.Equal(t, 1, system.Applies)
	require.Zero(t, system.Edits)

	commit := func(system *router) {
		system.File, system.Staged = string(must(system.ReadSettings())), nil
		require.True(t, inFile(t, system).taken())
	}
	commit(system)
	givenBack, err = HandOver(system)
	require.NoError(t, err)
	require.False(t, givenBack)
	require.Equal(t, 1, system.Edits)
	require.Equal(t, 1, system.Applies, "dnsmasq runs on")
	require.False(t, inFile(t, system).taken())
	require.Equal(t, []string{"/lan/192.168.1.1", "8.8.8.8"}, inFile(t, system).servers)
	require.True(t, gets(t, system).ours())
	require.Equal(t, files, system.Files)
	// the next backend finds nothing to do, and its stop gives back what the user had
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	_, err = Restore(system)
	require.NoError(t, err)
	require.Equal(t, 1, system.Edits)
	require.Equal(t, "1000", gets(t, system).cacheSize)

	// a full overlay: it stays in the file and dnsmasq goes on asking the backend
	system = &router{File: user}
	_, err = TakeOver(system)
	require.NoError(t, err)
	commit(system)
	system.EditError = errFull
	givenBack, err = HandOver(system)
	require.ErrorIs(t, err, errFull)
	require.False(t, givenBack)
	require.True(t, gets(t, system).ours())
	require.Equal(t, 1, system.Applies)

	// a full /tmp: out of the file, and not staged again: dnsmasq is given back for good
	system.EditError = nil
	givenBack, err = HandOver(lost{system})
	require.ErrorContains(t, err, "did not hold")
	require.True(t, givenBack)
	require.False(t, gets(t, system).ours())
	require.False(t, gets(t, system).taken())
	require.Equal(t, 2, system.Applies)
	require.Empty(t, ownLines(system))

	// one that does not run is started, whether or not the file has the take-over; one that runs is not
	for _, committed := range []bool{false, true} {
		system = &router{File: user}
		_, err = TakeOver(system)
		require.NoError(t, err)
		if committed {
			commit(system)
		}
		system.Stopped = true
		givenBack, err = HandOver(system)
		require.NoError(t, err)
		require.False(t, givenBack)
		require.Equal(t, 2, system.Applies)
		require.False(t, system.Stopped)
		require.True(t, gets(t, system).ours())
		_, err = HandOver(system)
		require.NoError(t, err)
		require.Equal(t, 2, system.Applies)
	}

	// a dnsmasq that is not taken is nobody's to hand over
	for _, file := range []string{user, "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n"} {
		system = &router{File: file, Stopped: true}
		givenBack, err = HandOver(system)
		require.NoError(t, err)
		require.False(t, givenBack)
		require.True(t, system.Stopped)
		require.Empty(t, system.Scripts)
		require.Empty(t, system.Files)
		require.Equal(t, file, system.File)
	}
}

// A file that asks the backend with nothing kept and no marker (podkop 0.7 ended without its
// stop): the take-over marks it, staged, and the stop gives it back in the file, as 0.8.24 did
// with the marker it committed. Without the staged marker (dont_touch_dhcp, a hand setting) it
// stays (TestRestoreFile).
func TestRestoreOursWithNothingKept(t *testing.T) {
	t.Parallel()
	file := "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n"
	system := &router{File: file, ResolvFile: true}
	_, err := TakeOver(system)
	require.NoError(t, err)
	require.True(t, gets(t, system).marked)
	require.False(t, inFile(t, system).marked)
	changed, err := Restore(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Empty(t, system.Staged)
	restored := inFile(t, system)
	require.False(t, restored.ours())
	require.Empty(t, restored.servers)
	require.Equal(t, "0", restored.noResolv)
	require.Equal(t, "150", restored.cacheSize)
}

// Port 53 is dnsmasq's unless its settings give it another one.
func TestHasDNSPort(t *testing.T) {
	t.Parallel()
	for file, has := range map[string]bool{
		"config dnsmasq\n\toption cachesize '1000'\n":                                true,
		"config dnsmasq\n\toption port '53'\n":                                       true,
		"config dnsmasq\n\toption port '5353'\n":                                     false,
		"config dnsmasq\n\toption port '0'\n":                                        false,
		"config dnsmasq\n\noption\n":                                                 true,
		"config dhcp 'lan'\n\toption interface 'lan'\n":                              true,
		"config dnsmasq\n\toption port '54'\n\nconfig dnsmasq\n\toption port '53'\n": false,
	} {
		require.Equal(t, has, HasDNSPort(&router{File: file}), file)
	}
}

func TestQuote(t *testing.T) {
	t.Parallel()
	require.Equal(t, `'/it'\''s/1.2.3.4'`, Quote("/it's/1.2.3.4"))
}

// Which lines of dnsmasq are asked for every name, as dnsmasq 2.93 reads them (measured with
// rs-lab/rb/guest-fwd.sh): a line without a domain, and one with the domain "#" or "*".
func TestForEveryName(t *testing.T) {
	t.Parallel()
	for _, server := range []string{"8.8.8.8", "127.0.0.1#5053", "1.1.1.1@wan", "2001:db8::1", "fe80::1%br-lan#53", "dns.example",
		"/#/1.1.1.1", "/*/1.1.1.1", "/#/", "/example.com/#/1.1.1.1", "/", "/1.1.1.1", "127.0.0.42"} {
		require.True(t, ForEveryName(server), server)
	}
	for _, server := range []string{"/example.com/1.1.1.1", "/.ts.net/100.100.100.100", "/*.example.com/1.1.1.1", "/*google.com/1.1.1.1",
		"/a.lan/b.lan/192.168.1.5", "//192.168.1.1", "/example.com/", "/lan/", "/example.com/#", "/example.com/192.168.1.5#5353@br-lan",
		"/example.com/fe80::1%br-lan#53", "/1.168.192.in-addr.arpa/192.168.1.1", "/example.com/127.0.0.42", "/example.com//1.1.1.1"} {
		require.False(t, ForEveryName(server), server)
	}
	require.True(t, AsksBackend([]string{"127.0.0.42", "/.ts.net/100.100.100.100", "/lan/"}))
	require.False(t, AsksBackend([]string{"127.0.0.42", "/#/1.1.1.1"}))
	require.False(t, AsksBackend([]string{"127.0.0.42", "8.8.8.8"}))
	require.False(t, AsksBackend([]string{"/.ts.net/100.100.100.100"}))
	require.False(t, AsksBackend(nil))
	domains, upstream := Split("/a.lan/b.lan/192.168.1.5#5353")
	require.Equal(t, []string{"a.lan", "b.lan"}, domains)
	require.Equal(t, "192.168.1.5#5353", upstream)
	domains, upstream = Split("//192.168.1.1")
	require.Equal(t, []string{""}, domains)
	require.Equal(t, "192.168.1.1", upstream)
	domains, upstream = Split("/lan/")
	require.Equal(t, []string{"lan"}, domains)
	require.Empty(t, upstream)
	domains, upstream = Split("8.8.8.8")
	require.Empty(t, domains)
	require.Equal(t, "8.8.8.8", upstream)
}

// The forms of the forwarding for the names of a domain stay where they are when dnsmasq is
// taken over and when it is given back; those for every name go and come back; a stop
// leaves the same servers as before the start.
func TestTakeOverForwardings(t *testing.T) {
	t.Parallel()
	forwardings := []string{"/.ts.net/100.100.100.100", "/*.corp.example/10.8.0.1", "/*google.example/192.168.1.5#5353@br-lan", "/a.lan/b.lan/192.168.1.5",
		"//192.168.1.1", "/local.example/", "/www.example/#", "/1.168.192.in-addr.arpa/192.168.1.1", "/v6.example/fe80::1%br-lan#53"}
	every := []string{"8.8.8.8", "/#/1.1.1.1", "/*/9.9.9.9", "127.0.0.1#5053"}
	var settings strings.Builder
	settings.WriteString("config dnsmasq\n\toption cachesize '1000'\n")
	for i := range max(len(forwardings), len(every)) {
		if i < len(every) {
			settings.WriteString("\tlist server '" + every[i] + "'\n")
		}
		if i < len(forwardings) {
			settings.WriteString("\tlist server '" + forwardings[i] + "'\n")
		}
	}
	system := &router{File: settings.String()}
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	taken := gets(t, system)
	require.Equal(t, append(forwardings, "127.0.0.42"), taken.servers)
	require.Equal(t, every, taken.keptServers)
	require.True(t, taken.ours())

	// taken: nothing more to do, also at boot
	committed := &router{File: render(taken)}
	changed, err = TakeOver(committed)
	require.NoError(t, err)
	require.False(t, changed)
	require.Empty(t, committed.Scripts)
	changed, err = Prepare(committed)
	require.NoError(t, err)
	require.False(t, changed)

	// given back, staged: exactly the file
	changed, err = Restore(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, formatted(t, settings.String()), string(must(system.ReadSettings())))

	// given back from a file that holds it: the same servers as before, those for every name
	// after the forwardings
	_, given := restoredFrom(t, render(taken), false)
	require.ElementsMatch(t, append(append([]string{}, forwardings...), every...), given.servers)
	require.Empty(t, given.keptServers)
	require.False(t, given.taken())

	// nothing but forwardings: given back with the resolvers netifd collects
	system = &router{ResolvFile: true, File: "config dnsmasq\n\tlist server '/.ts.net/100.100.100.100'\n"}
	_, err = TakeOver(system)
	require.NoError(t, err)
	taken = gets(t, system)
	require.Equal(t, []string{"/.ts.net/100.100.100.100", "127.0.0.42"}, taken.servers)
	script, _ := restoredFrom(t, render(taken), true)
	require.Contains(t, script, "set dhcp.@dnsmasq[0].resolvfile='/tmp/resolv.conf.d/resolv.conf.auto'")
}

// A dnsmasq the shell backend or a release before this one took over keeps its forwardings
// with the servers it kept: they go back to work, once, and dnsmasq takes them.
func TestTakeOverForwardingsKeptBefore(t *testing.T) {
	t.Parallel()
	before := "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n" +
		"\tlist podkop_server '8.8.8.8'\n\tlist podkop_server '/.ts.net/100.100.100.100'\n\tlist podkop_server '/#/1.1.1.1'\n\toption podkop_cachesize '150'\n\toption podkop_taken '1'\n"
	system := &router{File: before}
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, 1, system.Applies)
	require.Equal(t, []string{
		"delete dhcp.@dnsmasq[0].podkop_server",
		"add_list dhcp.@dnsmasq[0].podkop_server='8.8.8.8'",
		"add_list dhcp.@dnsmasq[0].podkop_server='/#/1.1.1.1'",
		"add_list dhcp.@dnsmasq[0].server='/.ts.net/100.100.100.100'",
	}, lines(system.Scripts[0]))
	again := &router{File: string(must(system.ReadSettings()))}
	changed, err = TakeOver(again)
	require.NoError(t, err)
	require.False(t, changed)

	// the same with a server for every name added meanwhile: both in one go
	system = &router{File: strings.Replace(before, "\toption noresolv", "\tlist server '9.9.9.9'\n\toption noresolv", 1)}
	_, err = TakeOver(system)
	require.NoError(t, err)
	taken := gets(t, system)
	require.Equal(t, []string{"127.0.0.42", "/.ts.net/100.100.100.100"}, taken.servers)
	require.Equal(t, []string{"8.8.8.8", "/#/1.1.1.1", "9.9.9.9"}, taken.keptServers)

	// given back without being taken over again: the forwarding kept comes back too
	_, given := restoredFrom(t, before, false)
	require.Equal(t, []string{"8.8.8.8", "/.ts.net/100.100.100.100", "/#/1.1.1.1"}, given.servers)
}

// render writes a state as the settings of dnsmasq.
func render(s *state) string {
	var text strings.Builder
	text.WriteString("config dnsmasq\n")
	option := func(name string, value string) {
		if value != "" {
			text.WriteString("\toption " + name + " '" + value + "'\n")
		}
	}
	option("noresolv", s.noResolv)
	option("cachesize", s.cacheSize)
	option("resolvfile", s.resolvFile)
	option("dnsforwardmax", s.forwardMax)
	option("podkop_noresolv", s.keptNoResolv)
	option("podkop_cachesize", s.keptCacheSize)
	option("podkop_dnsforwardmax", s.keptForwardMax)
	if s.marked {
		option(marker, "1")
	}
	for _, server := range s.servers {
		text.WriteString("\tlist server '" + server + "'\n")
	}
	for _, server := range s.keptServers {
		text.WriteString("\tlist podkop_server '" + server + "'\n")
	}
	return text.String()
}
