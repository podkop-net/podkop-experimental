package model

import (
	"net/netip"
	"slices"
	"strings"
)

// A cure is a per-server treatment of a DPI block, chosen on the dashboard and stored as a UCI
// "cure" section. It is keyed by the stable identity of the server (serverid.Canonical) and the
// source it connects through (Via, "" = direct), so the same server carries a cure on its direct
// use and not on a detoured use. Exactly one kind per server: a row holds one kind, and a new
// one replaces it.
//
//	config cure
//	    option hash 'f1e2d3c4b5a6...'   # serverid.Canonical of the server outbound, 24 hex
//	    option via  'relay'             # the through-source name; absent/'' = direct
//	    option kind 'spoof'             # spoof | record_fragment | hello_cut | detour
//	    option sni  'packagist.org'     # only for kind=spoof
//	    option through 'relay'          # only for kind=detour: the source of the relay server
//	    option relay '0a1b2c...'        # only for kind=detour: serverid.Canonical of the relay server
//
// A detour connects the server through the one server its check answered through (relay, of the
// source through, reached directly). A row written by 0.8.13 has no relay: it goes through the
// best server of the source through, which must be another source than the server's own.
type Cure struct {
	Hash    string
	Via     string
	Kind    string
	SNI     string
	Through string
	Relay   string
}

// The kinds of a cure. spoof masks the limit with a whitelisted SNI; record_fragment beats the
// freeze while keeping the fingerprint; hello_cut gets a ClientHello past a box that drops it
// whole (a hellodrop): the hello in small TLS records, written in two TCP pieces (HelloCutMask);
// detour connects a server whose path from here is blocked through the server it answered through
// (a pathblock: through another server it answers).
const (
	CureSpoof          = "spoof"
	CureRecordFragment = "record_fragment"
	CureHelloCut       = "hello_cut"
	CureDetour         = "detour"
)

// ValidCureKind tells a kind the store may hold.
func ValidCureKind(kind string) bool {
	return kind == CureSpoof || kind == CureRecordFragment || kind == CureHelloCut || kind == CureDetour
}

// HelloCutMask is the finalmask of the hello cut (engine 0701, the order of Xray since r30: the
// first mask takes the writes first, the last is next to the socket): the ClientHello in TLS
// records of 11 to 23 bytes, sent in one write, which goes out in two TCP pieces, the first of
// 100 to 199 bytes. Where two ISPs dropped the ClientHello of some servers whole, this form
// passed 165 of 168 times over edge, ios, qq, chrome, firefox and safari; the records in one
// piece were dropped whenever the hello fits one packet (the 508 bytes of edge and ios), a piece
// a record never passed, and record_fragment 0 of 48 (lab/runs/2026-11-21-fmcheck3,
// 2026-11-28-fmorder for the order on the wire). The option finalmask of an outbound, as JSON.
const HelloCutMask = `{"tcp": [{"type": "fragment", "packets": "tlshello", "length": "11-24", "delay": "0"}, ` +
	`{"type": "fragment", "packets": "1-1", "length": "100-200", "max_split": "2"}]}`

// Cure returns the cure stored for a server reached a given way, or nil. Via "" is the direct
// path; before is the identity an earlier podkop stored it by, when that was another one
// (serverid.Before0829). When the file holds more than one row for a {hash, via} the last wins, as a
// UCI reader takes the last of repeated options.
func (c *Config) Cure(hash, via string, before ...string) *Cure {
	var found *Cure
	for index := range c.Cures {
		if stored := c.Cures[index].Hash; c.Cures[index].Via == via && (stored == hash || stored != "" && slices.Contains(before, stored)) {
			found = &c.Cures[index]
		}
	}
	return found
}

// RenameCures gives the cures stored by an identity of before, their own or that of their relay, the
// identity of now (now by before).
func (c *Config) RenameCures(now map[string]string) {
	for index := range c.Cures {
		cure := &c.Cures[index]
		if identity, renamed := now[cure.Hash]; renamed {
			cure.Hash = identity
		}
		if identity, renamed := now[cure.Relay]; renamed {
			cure.Relay = identity
		}
	}
}

// SpoofRefused tells why the engine refuses a spoof mask on a TLS server, "" when it takes it. The
// engine sends a forged ClientHello first and then the server's own, whose SNI must be a host name:
// the server_name of its TLS, or without one the address of the server; not when SNI is off
// (disable_sni), and not an IP address. The mask must differ from that name (common/tls of the
// engine, parseTLSSpoofOptions). A server addressed by IP with no server_name has no such name
// (F10: the engine refused the whole configuration for a spoof cure on one).
func SpoofRefused(mask, serverName, server string, disableSNI bool) string {
	name := serverName
	if name == "" {
		name = server
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return "the server's TLS has no host name to replace: its SNI would be the IP address " + name
	}
	switch {
	case disableSNI:
		return "the server's TLS sends no SNI (disable_sni)"
	case name == "":
		return "the server's TLS has no host name to replace"
	case strings.EqualFold(mask, name):
		return "the mask is the server's own name"
	}
	return ""
}

// ValidMaskName tells a name a spoof cure may put on the wire: a lower-case DNS host name of at
// least two labels, each of letters, digits and inner hyphens, not an IP address.
func ValidMaskName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return false
			}
		}
	}
	return true
}
