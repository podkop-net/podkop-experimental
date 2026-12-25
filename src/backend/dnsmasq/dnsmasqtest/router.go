// Package dnsmasqtest has a router for the tests of what touches dnsmasq: its settings file,
// and the commands staged on it as the uci program stages them (/tmp/.uci), kept in memory, and
// the files of dnsmasq's configuration with a dnsmasq that reads them. It is a dnsmasq.System.
package dnsmasqtest

import (
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// prefix is the path of the first dnsmasq in a command of the uci program.
const prefix = "dhcp.@dnsmasq[0]."

// Router is the dnsmasq of a router.
type Router struct {
	// File is the settings file, as it is on flash.
	File string
	// Scripts are the scripts of "uci batch" it was given, in order; Staged the commands of
	// them still staged (a revert drops those of its option).
	Scripts []string
	Staged  []string
	// Reverted are the options of each Revert.
	Reverted [][]string
	// EditError makes EditFile fail (a full overlay); Edits counts the edits written.
	EditError error
	Edits     int
	// Applies counts the starts of dnsmasq; Stopped tells that it does not run, until the next one.
	Applies int
	Stopped bool
	// ResolvFile tells that netifd's resolv file is there.
	ResolvFile bool

	// Files are the other files of the router, by their path; Opened those that were opened.
	Files  map[string]string
	Opened []string
	// WriteError makes WriteFile fail (a full /tmp), OpenError is what opening the file fails with.
	WriteError error
	OpenError  map[string]error
	// Unknown are the options this dnsmasq does not know (an old one).
	Unknown []string
	// Tested are the texts dnsmasq was asked to read (Test).
	Tested []string
	// Told is what the user was told, "[level] message".
	Told []string
}

// Name is the name of the first section of dnsmasq: it has none of its own, and uci makes this one.
const Name = "cfg01411c"

// The files the init script makes for that section: its configuration, and the folder it names.
const (
	Written = "/var/etc/dnsmasq.conf." + Name
	Folder  = "/tmp/dnsmasq." + Name + ".d"
)

// ReadSettings returns the file with what is staged on it, as "uci export" does.
func (r *Router) ReadSettings() ([]byte, error) {
	parsed, err := uci.Parse([]byte(r.File))
	if err != nil {
		return nil, err
	}
	for _, line := range r.Staged {
		err = apply(parsed, line)
		if err != nil {
			return nil, err
		}
	}
	return parsed.Format(), nil
}

func (r *Router) ReadFile() ([]byte, error) { return []byte(r.File), nil }

func (r *Router) Batch(script string) error {
	r.Scripts = append(r.Scripts, script)
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		if line == "" {
			continue
		}
		if option, found := strings.CutPrefix(line, "revert "+prefix); found {
			r.revert(option)
			continue
		}
		if strings.HasPrefix(line, "commit") {
			return E.New("a commit: ", line)
		}
		r.Staged = append(r.Staged, line)
	}
	return nil
}

func (r *Router) Revert(options []string) error {
	r.Reverted = append(r.Reverted, slices.Clone(options))
	for _, option := range options {
		r.revert(option)
	}
	return nil
}

func (r *Router) revert(option string) {
	r.Staged = slices.DeleteFunc(r.Staged, func(line string) bool {
		_, path, _ := strings.Cut(line, " ")
		path, _, _ = strings.Cut(path, "=")
		return path == prefix+option
	})
}

func (r *Router) EditFile(edit func(parsed *uci.Package) error) error {
	if r.EditError != nil {
		return r.EditError
	}
	parsed, err := uci.Parse([]byte(r.File))
	if err != nil {
		return err
	}
	err = edit(parsed)
	if err != nil {
		return err
	}
	r.File = string(parsed.Format())
	r.Edits++
	return nil
}

func (r *Router) Apply() error { r.Applies, r.Stopped = r.Applies+1, false; return nil }

func (r *Router) Gone() bool { return r.Stopped }

func (r *Router) Exists(string) bool { return r.ResolvFile }

func (r *Router) Section() (string, error) { return Name, nil }

func (r *Router) Open(name string) (io.ReadCloser, error) {
	r.Opened = append(r.Opened, name)
	if err := r.OpenError[name]; err != nil {
		return nil, err
	}
	content, found := r.Files[name]
	if !found {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(content)), nil
}

func (r *Router) Names(folder string) ([]string, error) {
	var names []string
	for name := range r.Files {
		if rest, inside := strings.CutPrefix(name, folder+"/"); inside {
			first, _, _ := strings.Cut(rest, "/")
			names = append(names, first)
		}
	}
	if len(names) == 0 {
		return nil, os.ErrNotExist
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func (r *Router) WriteFile(name string, content string) error {
	if r.WriteError != nil {
		return r.WriteError
	}
	files := maps.Clone(r.Files)
	if files == nil {
		files = map[string]string{}
	}
	files[name] = content
	r.Files = files
	return nil
}

func (r *Router) Remove(name string) error {
	if _, found := r.Files[name]; !found {
		return os.ErrNotExist
	}
	r.Files = maps.Clone(r.Files)
	delete(r.Files, name)
	return nil
}

func (r *Router) Tell(level string, message string) {
	r.Told = append(r.Told, "["+level+"] "+message)
}

// once are the options dnsmasq takes once only, of those the backend has to do with.
var once = []string{"fast-dns-retry", "max-ttl"}

func (r *Router) Test(text string) error {
	r.Tested = append(r.Tested, text)
	return r.read("stdin", text)
}

// Start is what dnsmasq says of the configuration the init script wrote, as at its start.
func (r *Router) Start() error { return r.read(Written, r.Files[Written]) }

// read reads a configuration as dnsmasq does as far as the backend has to do with it: the files and
// folders it names, an option it does not know, one given twice.
func (r *Router) read(name string, content string) error {
	given := map[string]bool{}
	var read func(name string, content string) error
	read = func(name string, content string) error {
		for index, line := range strings.Split(content, "\n") {
			option, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			at := " at line " + strconv.Itoa(index+1) + " of " + name
			switch {
			case slices.Contains(r.Unknown, option):
				return E.New("dnsmasq: bad option", at)
			case slices.Contains(once, option):
				if given[option] {
					return E.New("dnsmasq: illegal repeated keyword", at)
				}
				given[option] = true
			case option == "conf-file":
				if err := read(value, r.Files[value]); err != nil {
					return err
				}
			case option == "conf-dir":
				folder, _, _ := strings.Cut(value, ",")
				names, _ := r.Names(folder)
				for _, name := range names {
					if strings.HasPrefix(name, ".") {
						continue
					}
					if err := read(path.Join(folder, name), r.Files[path.Join(folder, name)]); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return read(name, content)
}

// apply runs one command of "uci batch" (set, delete, add_list, del_list) on the first dnsmasq.
func apply(parsed *uci.Package, line string) error {
	command, rest, _ := strings.Cut(line, " ")
	path, value, hasValue := strings.Cut(rest, "=")
	option, found := strings.CutPrefix(path, prefix)
	if !found {
		return E.New("not the first dnsmasq: ", line)
	}
	sections := parsed.SectionsOfType("dnsmasq")
	if len(sections) == 0 {
		return E.New("no dnsmasq: ", line)
	}
	first := sections[0]
	if hasValue {
		if !strings.HasPrefix(value, "'") || !strings.HasSuffix(value, "'") || len(value) < 2 {
			return E.New("a value not quoted: ", line)
		}
		value = strings.ReplaceAll(value[1:len(value)-1], `'\''`, "'")
	}
	switch command {
	case "set":
		first.Set(option, value)
	case "delete":
		first.Delete(option)
	case "add_list":
		first.SetList(option, append(slices.Clone(first.List(option)), value))
	case "del_list":
		first.SetList(option, slices.DeleteFunc(slices.Clone(first.List(option)), func(item string) bool { return item == value }))
	default:
		return E.New("a command this router does not know: ", line)
	}
	return nil
}
