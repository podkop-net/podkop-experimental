package plan

import (
	"slices"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	E "github.com/sagernet/sing/common/exceptions"
)

// What the settings ask for and the configuration cannot have is left out, and the rest runs: one
// server the build does not include, one broken link, one domain with a typo must not take every
// rule down with it, at the next boot at the latest. What was left out is told twice: a line of the
// log (Result.Warnings) and a notice for the page (Result.Notices). Each place of the planner that
// warns says which of the two it is of, by the method it calls: tell, or logOnly for what a user has
// nothing to do about, or is told somewhere else.

// tell warns of what is not as the settings ask, in the log and on the page. A line that is there
// already (every rule of a source would repeat it) adds nothing.
func (b *builder) tell(about notice.Notice, message ...any) {
	if b.warnedOf(message...) {
		b.notices = append(b.notices, about)
	}
}

// logOnly warns in the log alone: of what passes by itself (a subscription not downloaded yet),
// what the page has from somewhere else, or what is as the user asked and only worth a line.
func (b *builder) logOnly(message ...any) {
	b.warnedOf(message...)
}

// warnedOf puts a line among the warnings, once; false when it was there.
func (b *builder) warnedOf(message ...any) bool {
	text := E.New(message...).Error()
	if b.warned[text] {
		return false
	}
	b.warned[text] = true
	b.warnings = append(b.warnings, text)
	return true
}

// Refusal is why a server cannot be used.
type Refusal struct {
	// Reason is why, in the words of sing-box, without what the link or the outbound keeps secret.
	Reason string
	// Protocol is the protocol this build of sing-box does not include, "" when that is not why;
	// Full tells that podkop-exp-full has it.
	Protocol string
	Full     bool
	// code is the notice of a text that is no link at all; "" for the usual ones
	code notice.Code
}

// Args are the arguments of the notice ServerNotInBuild of it, or of ServerRefused.
func (r Refusal) Args() []string {
	switch {
	case r.Protocol == "":
		return []string{r.Reason}
	case r.Full:
		return []string{r.Protocol, notice.FullHas}
	}
	return []string{r.Protocol, notice.NobodyHas}
}

// refusal is what sing-box is known to say of a link or of an outbound JSON (Options.Refused).
func (b *builder) refusal(text string) *Refusal {
	if b.options.Refused == nil {
		return nil
	}
	return b.options.Refused(text)
}

// IsAmneziaKey tells the key of AmneziaVPN ("vpn://"), which holds the whole connection packed: no
// proxy link, though it looks like one.
func IsAmneziaKey(link string) bool {
	return len(link) > 6 && strings.EqualFold(link[:6], "vpn://")
}

// linesOfSource is how many of the servers left out of a source have a line of their own in the log
// at an apply; the rest are counted in one (tellSource). The log is a ring in RAM, and a source may
// hold hundreds.
const linesOfSource = 10

// leaveOut leaves a server of a source out: one that is not decoded, or that sing-box refuses. name
// is its own name ("" for a link without one), row its place from 1 (0: of no use to the reader),
// field the option it is in.
func (b *builder) leaveOut(source *model.Source, field string, name string, row int, refusal *Refusal) {
	b.leftServers[source.Name] = true
	about := notice.Notice{Code: notice.ServerRefused, Section: source.Name, Field: field, Row: row, Args: refusal.Args()}
	if name != "" {
		// at its source the server needs no name of the source
		about.Names = []string{strings.TrimPrefix(name, b.names.Source(source.Name)+": ")}
	}
	switch {
	case refusal.code != "":
		about.Code, about.Args = refusal.code, nil
	case refusal.Protocol != "":
		about.Code = notice.ServerNotInBuild
	}
	b.leftOfSource[source.Name]++
	if b.leftOfSource[source.Name] > linesOfSource {
		b.notices = append(b.notices, about)
		return
	}
	what := "the server"
	if row > 0 {
		what = "the proxy link " + E.New(row).Error()
	}
	if name != "" && name != b.names.Source(source.Name) {
		// as on the page: with a "#" in its password, what stands after it in a link is no name
		what += " " + notice.Name(name)
	}
	b.tell(about, "the source ", b.names.SourceText(source.Name), ": ", what, " is left out: ", refusal.Reason)
}

// leaveSource leaves the whole of a source out.
func (b *builder) leaveSource(source *model.Source, about notice.Notice, message ...any) {
	b.leftServers[source.Name] = true
	b.tell(about, append([]any{"the source ", b.names.SourceText(source.Name), " is left out: "}, message...)...)
}

// unverified are the servers of a source whose certificate is not checked.
type unverified struct {
	count int
	names []string
}

// noteVerification counts a server whose link has its certificate not checked (allowInsecure), for
// tellSource. With REALITY, or with a pin, something else proves the server. An outbound JSON is not
// looked at: who writes "insecure" by hand has seen the word.
func (b *builder) noteVerification(source *model.Source, name string, outbound *object) {
	value, _ := outbound.get("tls")
	tls, isObject := value.(*object)
	if !isObject {
		return
	}
	if insecure, _ := tls.get("insecure"); insecure != true {
		return
	}
	for _, proof := range []string{"reality", "certificate_sha256", "certificate_public_key_sha256"} {
		if value, _ := tls.get(proof); value != nil {
			return
		}
	}
	of := b.unverified[source.Name]
	of.count++
	if len(of.names) < 3 && name != "" {
		of.names = append(of.names, name)
	}
	b.unverified[source.Name] = of
}

// tellSource tells what the servers of a source have in common, once they were all looked at.
func (b *builder) tellSource(source *model.Source) {
	text := b.names.SourceText(source.Name)
	if more := b.leftOfSource[source.Name] - linesOfSource; more > 0 {
		b.logOnly("the source ", text, ": ", more, " more of its servers are left out")
	}
	if of := b.unverified[source.Name]; of.count > 0 {
		about := notice.Notice{Code: notice.TLSNotVerified, Section: source.Name, Names: of.names, Count: of.count}
		if source.Type == "links" {
			about.Field = "link"
		}
		b.tell(about, "the source ", text, ": the certificate of ", of.count, " of its servers is not checked, as their links ask (allowInsecure): anyone on the path can pose as such a server")
	}
}

// tellRuleLeft tells of a rule that has no server of its own to go through: where its traffic goes
// instead, for as long as it has none. A rule whose subscription is not downloaded yet waits for it,
// which the page shows of the rule and of the subscription.
func (b *builder) tellRuleLeft(section *model.Section, members []string, tiers []string) {
	if len(members) > 0 || len(section.Servers) == 0 && len(tiers) > 0 {
		// it has servers, or was given fallbacks alone
		return
	}
	rule := b.names.RuleText(section.Name)
	about := notice.Notice{Code: notice.RuleLeftRefused, Section: section.Name, Field: notice.FieldServers}
	refused := []any{"rule ", rule, ": its sources name no server now: its connections are refused"}
	if b.awaited[section.Name+"\x00"+notice.FieldServers] {
		if len(tiers) == 0 {
			b.logOnly(refused...)
		}
		return
	}
	switch {
	case len(tiers) == 0:
		b.tell(about, refused...)
	case tiers[0] == tagBlockOutbound:
		b.tell(about, "rule ", rule, ": its sources name no server now: its connections are refused, by its fallback Block")
	case tiers[0] == tagDirectOutbound:
		about.Code = notice.RuleLeftDirect
		b.tell(about, "rule ", rule, ": its sources name no server now: its traffic goes out directly, past any server, by its fallback Directly")
	default:
		about.Code = notice.RuleLeftFallback
		b.tell(about, "rule ", rule, ": its sources name no server now: it goes through its fallbacks")
	}
	b.leftRules[section.Name] = about.Code
}

// jsonOutbound is an outbound made of the outbound JSON of a source.
type jsonOutbound struct {
	source   string
	outbound *object
}

// lostWay is what the outbound JSON of a source names and the configuration does not have.
type lostWay struct {
	// detour is the outbound it connects through: without it the server is left out. For a group
	// that is left without a server, the first of those it lost.
	detour string
	// members are the outbounds a group chooses from that are not there: it goes on with the others
	members []string
}

// lostWays finds the outbound JSONs that name an outbound the configuration does not have: one that
// was left out, one of a rule that is off, one misspelled. sing-box refuses the whole configuration
// for it ("dependency[gone] not found for outbound[own]"), and an outbound built alone does not show
// it (engine.CheckJSON). build makes the configuration again without them (dropLostWays), as often
// as that leaves another one without its way.
//
// A group that lost a server and has none left but the direct outbound is left out as well: it
// would send the connections of its rule out directly, which only the fallback Directly may.
func (b *builder) lostWays() map[string]lostWay {
	if len(b.jsonOutbounds) == 0 {
		return nil
	}
	present := make(map[string]bool, len(b.outbounds))
	for _, item := range b.outbounds {
		if outbound, isObject := item.(*object); isObject {
			if tag, _ := outbound.get("tag"); tag != nil {
				present[textOf(tag)] = true
			}
		}
	}
	lost := make(map[string]lostWay)
	for _, entry := range b.jsonOutbounds {
		detour, _ := entry.outbound.get("detour")
		if name := textOf(detour); name != "" && !present[name] {
			lost[entry.source] = lostWay{detour: name}
			continue
		}
		var missing []string
		serves := false
		for _, key := range []string{"outbounds", "fallbacks"} {
			for _, name := range membersOf(entry.outbound, key) {
				switch {
				case present[name]:
					serves = serves || key == "outbounds" && !isResort(name)
				case !slices.Contains(missing, name):
					missing = append(missing, name)
				}
			}
		}
		switch {
		case len(missing) == 0:
		case serves:
			lost[entry.source] = lostWay{members: missing}
		default:
			lost[entry.source] = lostWay{detour: missing[0]}
		}
	}
	return lost
}

// isResort tells the outbounds of podkop that are no server: direct and block.
func isResort(tag string) bool { return tag == tagDirectOutbound || tag == tagBlockOutbound }

// dropLostWays leaves out of the outbound JSON of a source what lostWays found of it; false when
// that leaves the source without its server.
func (b *builder) dropLostWays(source *model.Source, outbound *object) bool {
	way, lost := b.options.lostWays[source.Name]
	if !lost {
		return true
	}
	if way.detour != "" {
		b.leaveSource(source, notice.Notice{Code: notice.ServerThroughLeftOut, Section: source.Name, Field: "outbound_json", Names: []string{b.names.Source(source.Name)}, Args: []string{way.detour}},
			"it connects through ", way.detour, ", an outbound that is not there")
		return false
	}
	for _, key := range []string{"outbounds", "fallbacks"} {
		if list, _ := outbound.get(key); list != nil {
			kept := []any{}
			for _, name := range membersOf(outbound, key) {
				if !slices.Contains(way.members, name) {
					kept = append(kept, name)
				}
			}
			outbound.set(key, kept)
		}
	}
	if first, _ := outbound.get("default"); slices.Contains(way.members, textOf(first)) {
		// a selector without a default takes the first of its list, which may be the direct outbound
		outbound.remove("default")
		kept := membersOf(outbound, "outbounds")
		if server := slices.IndexFunc(kept, func(name string) bool { return !isResort(name) }); server >= 0 {
			outbound.set("default", kept[server])
		}
	}
	b.tell(notice.Notice{Code: notice.GroupMembersLeftOut, Section: source.Name, Field: "outbound_json", Names: way.members, Count: len(way.members)},
		"the source ", b.names.SourceText(source.Name), ": the group of its outbound JSON goes without ", strings.Join(way.members, ", "), ": there are no such outbounds")
	return true
}

func textOf(value any) string {
	text, _ := value.(string)
	return text
}

// membersOf are the names in a list of an outbound (or the one name, as sing-box takes it too).
func membersOf(outbound *object, key string) []string {
	value, _ := outbound.get(key)
	switch value := value.(type) {
	case string:
		return []string{value}
	case []any:
		var names []string
		for _, item := range value {
			if name := textOf(item); name != "" {
				names = append(names, name)
			}
		}
		return names
	}
	return nil
}
