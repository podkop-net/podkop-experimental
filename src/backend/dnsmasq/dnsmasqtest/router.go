// Package dnsmasqtest has a router for the tests of what touches dnsmasq: its settings file,
// and the commands staged on it as the uci program stages them (/tmp/.uci), kept in memory.
// It is a dnsmasq.System.
package dnsmasqtest

import (
	"slices"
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
	// Applies counts the starts of dnsmasq.
	Applies int
	// ResolvFile tells that netifd's resolv file is there.
	ResolvFile bool
}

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

func (r *Router) Apply() error { r.Applies++; return nil }

func (r *Router) Exists(string) bool { return r.ResolvFile }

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
