package supervisor

import (
	"crypto/sha256"
	"errors"

	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/render"
)

// A server sing-box refuses (a protocol the build does not include, a key that is none) is left out
// of the configuration, and the rest runs. sing-box is not asked about each server at each apply:
// the whole configuration is checked, and only when it is refused are its servers looked at one by
// one (render.Check). Those refused are remembered here, the plan leaves them out
// (plan.Options.Refused), and the configuration is made and checked again: so many times as there
// are new ones, which ends, as each time adds one of the servers there are.

// verdict is what sing-box said of a server it refused.
type verdict struct {
	refusal plan.Refusal
	// outbound is the outbound of an outbound JSON as it was checked, nil for a link; alone tells
	// that sing-box refuses it in any configuration.
	outbound []byte
	alone    bool
	// settings are those it was refused with, torUnrestricted the setting tor_unrestricted in them
	settings        [sha256.Size]byte
	torUnrestricted bool
	// keepsHellos is whether they kept the fingerprint of the link (engine.CheckLink)
	keepsHellos bool
}

// refusals are the servers sing-box refused, by the text of their link or outbound JSON.
//
// A link refused by itself stays so while this sing-box runs: nothing but its text decides, and
// whether the settings keep the fingerprints of the links (model.Settings.KeepsHellos). An
// outbound JSON may name what is outside of it (a file of a certificate, an interface), so it is
// built again at each apply, alone; and one refused for the configuration around it is tried again
// once the settings change.
type refusals struct {
	known map[[sha256.Size]byte]verdict
	// of the apply that goes on: the settings and whether they keep the fingerprints, the servers
	// asked about, the outbound JSONs built again
	settings    [sha256.Size]byte
	keepsHellos bool
	asked       map[[sha256.Size]byte]bool
	rebuilt     map[[sha256.Size]byte]bool
}

// begin starts an apply of the settings.
func (r *refusals) begin(settings []byte, keepsHellos bool) {
	r.settings, r.keepsHellos = sha256.Sum256(settings), keepsHellos
	r.asked = make(map[[sha256.Size]byte]bool)
	r.rebuilt = make(map[[sha256.Size]byte]bool)
}

// of is plan.Options.Refused.
func (r *refusals) of(text string) *plan.Refusal {
	if len(r.known) == 0 {
		return nil
	}
	key := sha256.Sum256([]byte(text))
	found, known := r.known[key]
	if !known {
		return nil
	}
	if (found.outbound != nil || !found.alone) && found.settings != r.settings || found.keepsHellos != r.keepsHellos {
		delete(r.known, key)
		return nil
	}
	if found.outbound != nil && found.alone && !r.rebuilt[key] {
		r.rebuilt[key] = true
		if engine.CheckJSON(found.outbound, found.torUnrestricted) == nil {
			delete(r.known, key)
			return nil
		}
	}
	r.asked[key] = true
	refusal := found.refusal
	return &refusal
}

// learn remembers the servers of a refused configuration, and tells whether one of them is new: the
// configuration can be made without it.
func (r *refusals) learn(refused *render.Refused, settings *model.Config) bool {
	learned := false
	for _, server := range refused.Servers {
		text := server.Use.Text
		if text == "" {
			source := settings.Source(server.Use.Source)
			if source == nil {
				continue
			}
			text = source.OutboundJSON
		}
		key := sha256.Sum256([]byte(text))
		if _, known := r.known[key]; known {
			continue
		}
		one := verdict{refusal: plan.Refusal{Reason: server.Err.Error()}, outbound: server.Outbound, alone: server.Alone, settings: r.settings, torUnrestricted: settings.Settings.TorUnrestricted, keepsHellos: r.keepsHellos}
		var notIncluded *engine.NotIncluded
		if errors.As(server.Err, &notIncluded) {
			one.refusal.Protocol, one.refusal.Full = notIncluded.Protocol, notIncluded.Full
		}
		if r.known == nil {
			r.known = make(map[[sha256.Size]byte]verdict)
		}
		r.known[key] = one
		r.rebuilt[key] = true
		learned = true
	}
	return learned
}

// forget drops what this apply did not ask about: the servers are not in the settings any more.
func (r *refusals) forget() {
	for key := range r.known {
		if !r.asked[key] {
			delete(r.known, key)
		}
	}
}

// tellWarnings logs what a plan warns of, each line once an apply: a configuration may be made more
// than once for one (anew), and a server found out by the check of the first is told by the next.
func (s *Supervisor) tellWarnings(warnings []string, anew bool) {
	if !anew || s.warned == nil {
		s.warned = make(map[string]bool)
	}
	for _, warning := range warnings {
		if !s.warned[warning] {
			s.warned[warning] = true
			s.log("warn", warning)
		}
	}
}

// leftOut are the notices of the last settings read, with what was found out after their plan was
// made.
func (s *Supervisor) leftOut() []notice.Notice {
	notices := s.notices
	if s.current != nil && s.current.noIPv6 {
		notices = append(notices[:len(notices):len(notices)], notice.Notice{Code: notice.IPv6Failed, Section: notice.SectionSettings, Field: "ipv6_routing"})
	}
	return notices
}
