// Package zone is the time zone of the router, for the times podkop writes for a person: its log,
// when a try is due, until when a subscription is paid.
//
// OpenWrt keeps the zone as the POSIX rule of it in /etc/TZ ("MSK-3", "CET-1CEST,M3.5.0,M10.5.0/3"),
// which its C library reads and date and logread with it. Go reads a file of the zone database
// alone, /etc/localtime, which only the packages zoneinfo-* bring: without them time.Local is UTC,
// whatever zone is set. Go can use the rule all the same: a file of the zone database ends with one,
// for the times after its last change, and a file that has nothing else says it for all times.
package zone

import (
	"encoding/binary"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
)

// Files are where a router keeps its zone.
type Files struct {
	// Rule is the POSIX rule, which the init script of the system writes when no package brought the
	// file of the zone, and which the C library goes by when it is there; Localtime the file of the
	// zone database; Settings the settings the script makes both of.
	Rule, Localtime, Settings string
}

var router = &reader{files: Files{Rule: "/etc/TZ", Localtime: "/etc/localtime", Settings: "/etc/config/system"}}

// Local is the zone of the router as it is set now: a change needs no restart of podkop.
func Local() *time.Location { return router.local() }

// Of is the zone the files name; time.Local when they name none.
func Of(files Files) *time.Location { return (&reader{files: files}).local() }

// reader keeps the zone it read last, by what it was made of: the files are read again each time
// (a few hundred bytes of RAM and flash), a zone is not parsed again.
type reader struct {
	files  Files
	access sync.Mutex
	from   string
	zone   *time.Location
}

func (r *reader) local() *time.Location {
	r.access.Lock()
	defer r.access.Unlock()
	ofRule := func(rule string) *time.Location {
		if rule = strings.TrimSpace(rule); rule == "" {
			return nil
		}
		return r.made("rule\x00"+rule, func() (*time.Location, error) { return FromRule(rule) })
	}
	if content, err := os.ReadFile(r.files.Rule); err == nil {
		if zone := ofRule(string(content)); zone != nil {
			return zone
		}
	}
	if content, err := os.ReadFile(r.files.Localtime); err == nil {
		if zone := r.made("file\x00"+string(content), func() (*time.Location, error) { return time.LoadLocationFromTZData("Local", content) }); zone != nil {
			return zone
		}
	}
	if settings, err := uci.ReadFile(r.files.Settings); err == nil {
		for _, system := range settings.SectionsOfType("system") {
			if zone := ofRule(system.Get("timezone")); zone != nil {
				return zone
			}
		}
	}
	return time.Local
}

// made is the zone made of a text: the one made last when the text is the same, nil when none is.
func (r *reader) made(from string, make func() (*time.Location, error)) *time.Location {
	if r.from == from {
		return r.zone
	}
	zone, err := make()
	if err != nil {
		zone = nil
	}
	r.from, r.zone = from, zone
	return zone
}

// FromRule is the zone of a POSIX rule: a file of the zone database (RFC 8536, version 2) with one
// zone, UTC, no change of it, and the rule at its end, which goes for every time.
func FromRule(rule string) (*time.Location, error) {
	const names = "UTC\x00"
	block := func(file []byte) []byte {
		file = append(file, "TZif2"...)
		file = append(file, make([]byte, 15)...)
		// the numbers of: UT indicators, standard indicators, leap seconds, changes, zones, bytes of names
		for _, count := range []uint32{0, 0, 0, 0, 1, uint32(len(names))} {
			file = binary.BigEndian.AppendUint32(file, count)
		}
		// the zone: its offset, whether it is summer time, its name
		file = append(file, 0, 0, 0, 0, 0, 0)
		return append(file, names...)
	}
	// the block of version 1, which a reader of version 2 passes by, and that of version 2
	file := block(block(nil))
	file = append(append(append(file, '\n'), rule...), '\n')
	return time.LoadLocationFromTZData("Local", file)
}
