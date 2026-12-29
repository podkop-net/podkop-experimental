package plan

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/serverid"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

// SubscriptionServer is a server of a subscription as the builder takes it: its name in the
// list of the provider and its proxy link.
type SubscriptionServer struct {
	Name string
	Link string
}

// sourceServer is a server a source names: its outbound without a detour, decoded once.
type sourceServer struct {
	// name is the name of the server in the list of a subscription or the link (filters
	// go by it), tag the tag of its outbound
	name     string
	tag      string
	outbound *object
	// link is the proxy link it came from; "" for an outbound JSON or an interface
	link string
	// source is the section of its source and index its place there; shown is its name in
	// the tag after the name of the source, "" for a source of one server
	source string
	index  int
	shown  string
}

// buildExits makes the outbounds of the rules (ledger item 17). A server is there once for
// itself and once for each source its rows connect through ("<tag> via <source>"). A rule
// that goes through servers gets a URL test of the servers of its rows, with its fallback
// rows in their order (a fallback row of several servers is a URL test of its own; with a fallback
// choice the servers of all of them are one, fallbackTiers), and the selector "<rule>-out" of the
// test and all the servers, those of its fallbacks too, which its route rule goes to and the
// dashboard pins a server on. A rule of one server and no fallback has nothing to choose from
// and its selector takes the server alone, unless a subscription can bring more at any time or
// the rule has check URLs of its own, which its URL test checks the server with. A
// rule whose one server row is Directly and which has fallbacks has a direct outbound of its own
// as the member of its URL test (directWithFallbacks).
// A rule whose rows name no server now refuses its connections
// through a selector of the block outbound: when servers come, sing-box replaces it while it
// runs (Result.Swappable), as it replaces every outbound made here. So does a rule whose servers
// were all left out (leftout.go), unless it has a fallback: then it goes through that, and out
// directly only when Directly is the fallback the user gave it.
func (b *builder) buildExits() error {
	b.outbounds = append(b.outbounds, newObject("type", "direct", "tag", tagDirectOutbound), newObject("type", "block", "tag", tagBlockOutbound))
	if _, isNumber := numberOf(b.config.Settings.Check.Tolerance); !isNumber {
		return E.New("the tolerance of the server check is not a number")
	}
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		if !section.Enabled {
			continue
		}
		switch b.config.Exit(section) {
		case model.ExitServers:
			if err := b.buildExit(section); err != nil {
				return E.Cause(err, "rule ", b.names.RuleText(section.Name))
			}
		case model.ExitNone:
			if len(section.Servers)+len(section.Fallbacks) > 0 {
				b.tell(notice.Notice{Code: notice.RuleNotFilled, Section: section.Name, Field: notice.FieldServers},
					"rule ", b.names.RuleText(section.Name), ": its sources are not filled yet: the rule does nothing")
			} else {
				b.tell(notice.Notice{Code: notice.RuleNoServers, Section: section.Name, Field: notice.FieldServers},
					"rule ", b.names.RuleText(section.Name), " has no servers: the rule does nothing")
			}
		}
	}
	return nil
}

func (b *builder) buildExit(section *model.Section) error {
	var members []string
	changing := false
	ownDirect := directWithFallbacks(section)
	for _, row := range section.Servers {
		switch {
		case row.Source == model.SourceDirect && ownDirect:
			continue
		case row.Source == model.SourceDirect:
			b.tell(notice.Notice{Code: notice.RowDirectLeftOut, Section: section.Name, Field: notice.FieldServers},
				"rule ", b.names.RuleText(section.Name), ": the server row Directly is left out: next to servers it would win every check against them. ",
				"Directly works as the only server row, or as a fallback")
			continue
		case row.Source == model.SourceBlock:
			b.tell(notice.Notice{Code: notice.RowBlockLeftOut, Section: section.Name, Field: notice.FieldServers},
				"rule ", b.names.RuleText(section.Name), ": the server row Block is left out: it works only as the only server row of a rule without fallbacks, ",
				"or as a fallback")
			continue
		}
		if source := b.config.Source(row.Source); source != nil && source.Type == "subscription" {
			changing = true
		}
		tags, err := b.rowServers(section, notice.FieldServers, row)
		if err != nil {
			return err
		}
		for _, tag := range tags {
			if !slices.Contains(members, tag) {
				members = append(members, tag)
			}
		}
	}
	tags := RuleTags{Name: b.names.Rule(section.Name), Selector: b.ruleOutbound(section.Name)}
	if ownDirect {
		members = append(members, b.addOwnDirect(section, tags.Name))
	}
	tiers, groups, err := b.fallbackTiers(section, members, &tags)
	if err != nil {
		return err
	}
	exit := RuleExit{Servers: members}
	for _, tier := range tiers {
		servers, isGroup := groups[tier]
		if !isGroup && b.tags.KindOf(tier) == KindServer {
			servers = []string{tier}
		}
		exit.Tiers = append(exit.Tiers, RuleTier{Tag: tier, Servers: servers})
	}
	b.exits[section.Name] = exit
	b.tellRuleLeft(section, members, tiers)
	var choices []string
	switch {
	case len(members) == 0 && len(tiers) == 0:
		choices = []string{tagBlockOutbound}
		b.refused[section.Name] = true
	case len(members) == 1 && len(tiers) == 0 && !changing && len(b.ownCheck(section)) == 0:
		// one server for good: nothing to choose, no URL test. A rule with check URLs of its own
		// keeps one: its URL test is what checks the server with them
		choices = members
	default:
		test := b.claim(ruleTag(tags.Name, "urltest"), "rule\x00"+section.Name+"\x00urltest")
		group := b.addURLTest(test, members, tiers, b.ownCheck(section))
		// the test of one server and no fallback has nothing to choose from: it goes by the
		// fastest, as loss and balance would probe the loss of the one server for nothing (256 KB
		// every 30 minutes); a subscription that brings more servers makes another configuration
		if len(members) > 1 || len(tiers) > 0 {
			b.setChoice(group, section, section.Choice)
		}
		if len(members) == 1 && len(tiers) == 0 && !changing {
			// one server for good, with a test to check it with the rule's own check URLs: a
			// choice of the dashboard that names the server chooses nothing (Unpinned)
			tags.Only = members[0]
		}
		tags.Test = test
		b.tags.Outbounds[test] = TagOf{Rule: section.Name}
		choices = append([]string{test}, members...)
		for _, tier := range exit.Tiers {
			// a fallback of several servers is offered by its servers, so that the dashboard
			// pins any server it shows; direct and block are only fallbacks
			for _, server := range tier.Servers {
				if !slices.Contains(choices, server) {
					choices = append(choices, server)
				}
			}
		}
	}
	// interrupt_exist_connections: a server chosen by hand on the dashboard takes the open
	// connections of the rule too (they are closed, the applications open them again through
	// the choice); the URL test under the selector does not have it, so a change of its own
	// choice closes only what a dead server left silent (ledger 20)
	b.outbounds = append(b.outbounds, newObject("type", "selector", "tag", tags.Selector, "outbounds", stringsToAny(choices), "default", choices[0],
		"interrupt_exist_connections", true))
	b.swappable[tags.Selector] = true
	b.tags.Rules[section.Name] = tags
	b.tags.Outbounds[tags.Selector] = TagOf{Rule: section.Name}
	return nil
}

// directWithFallbacks tells a rule whose server rows are Directly (a Block among them is left out)
// and which has fallbacks: "directly while that works, else through the fallbacks" (chat 1812844,
// 0.8.25 item 8). Next to servers Directly would win every check, so it is left out there; alone it
// competes with nothing, and only its own check decides.
func directWithFallbacks(section *model.Section) bool {
	if len(section.Fallbacks) == 0 {
		return false
	}
	direct := false
	for _, row := range section.Servers {
		switch row.Source {
		case model.SourceDirect:
			direct = true
		case model.SourceBlock:
		default:
			return false
		}
	}
	return direct
}

// addOwnDirect adds the direct outbound of a rule's own, "<rule>-direct-out", the member of its URL
// test for its row Directly (directWithFallbacks). Of its own, as an interface source on the main
// route is: the engine keeps the checks of a member by its tag, and the shared direct-out may be a
// fallback of another rule, checked with other URLs.
func (b *builder) addOwnDirect(section *model.Section, rule string) string {
	tag := b.claim(ruleTag(rule, "direct"), "rule\x00"+section.Name+"\x00direct")
	b.outbounds = append(b.outbounds, newObject("type", "direct", "tag", tag))
	b.swappable[tag] = true
	// the source "direct" is the row's: the page names the tile Directly by it; with check URLs of
	// the rule's own, the rule too, as of a server: a test of it by hand takes those URLs
	check := ""
	if len(b.ownCheck(section)) > 0 {
		check = section.Name
	}
	b.tags.Outbounds[tag] = TagOf{Source: model.SourceDirect, Check: check}
	return tag
}

// fallbackTiers makes the fallbacks of a rule whose servers are members: the tiers of its URL test,
// and the servers of each tier that is a URL test of its own, by its tag.
//
// By default each row is a tier, in the order of the rows. With another fallback choice the servers
// of all the rows are one tier, a URL test of that choice, and direct and block come after it,
// whatever their place among the rows: direct answers the server check before any server does, and
// block refuses, so that a choice among them and servers would be no choice. The loss of the servers
// of a tier is probed only while the rule goes through it (the engine: a group not in use probes
// nothing).
func (b *builder) fallbackTiers(section *model.Section, members []string, rule *RuleTags) (tiers []string, groups map[string][]string, err error) {
	groups = make(map[string][]string)
	// a fallback that is a server of the rule or a fallback before it is there once: sing-box
	// refuses a URL test that lists an outbound twice
	addTier := func(tag string) {
		if !slices.Contains(members, tag) && !slices.Contains(tiers, tag) {
			tiers = append(tiers, tag)
		}
	}
	addGroup := func(kind string, owner TagOf, servers []string) string {
		tag := b.claim(ruleTag(rule.Name, kind), "rule\x00"+section.Name+"\x00"+kind)
		group := b.addURLTest(tag, servers, nil, b.ownCheck(section))
		if kind == poolKind {
			b.setChoice(group, section, section.FallbackChoice)
			if section.FallbackChoice != model.ChoiceFastest {
				// the probes stop this long after the last connection through the group: the
				// least the engine takes, so that they end with the use of the fallbacks
				group.set("idle_timeout", b.config.Settings.Check.Interval)
			}
		}
		b.tags.Outbounds[tag] = owner
		addTier(tag)
		groups[tag] = servers
		return tag
	}
	pooled := poolsFallbacks(section)
	if !pooled && section.FallbackChoice != "" && section.FallbackChoice != model.ChoiceOrder {
		b.tell(notice.Notice{Code: notice.SettingReplaced, Section: section.Name, Field: "fallback_choice", Names: []string{section.FallbackChoice}, Args: []string{model.ChoiceOrder}},
			"rule ", b.names.RuleText(section.Name), ": the fallback choice ", strconv.Quote(section.FallbackChoice), " is not known: the fallbacks are used in their order")
	}
	var pool, last []string
	for index, row := range section.Fallbacks {
		resort := map[string]string{model.SourceDirect: tagDirectOutbound, model.SourceBlock: tagBlockOutbound}[row.Source]
		switch {
		case resort != "" && pooled:
			last = append(last, resort)
			continue
		case resort != "":
			addTier(resort)
			continue
		}
		servers, err := b.rowServers(section, notice.FieldFallbacks, row)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case pooled:
			for _, tag := range servers {
				if !slices.Contains(members, tag) && !slices.Contains(pool, tag) {
					pool = append(pool, tag)
				}
			}
		case len(servers) == 1:
			addTier(servers[0])
		case len(servers) > 1:
			addGroup("fallback-"+strconv.Itoa(index+1), TagOf{Rule: section.Name, Fallback: index + 1}, servers)
		}
	}
	switch {
	case len(pool) == 1:
		addTier(pool[0])
	case len(pool) > 1:
		rule.Pool = addGroup(poolKind, TagOf{Rule: section.Name}, pool)
	}
	for _, tag := range last {
		addTier(tag)
	}
	return tiers, groups, nil
}

// poolKind is the kind of the tag of the URL test of the servers of all the fallbacks of a rule.
const poolKind = "fallback"

// poolsFallbacks tells whether the servers of the fallbacks of a rule are chosen among as one.
func poolsFallbacks(section *model.Section) bool {
	switch section.FallbackChoice {
	case model.ChoiceFastest, model.ChoiceLoss, model.ChoiceBalance:
		return true
	}
	return false
}

// engineIdleTimeout is how long a URL test of the engine is tested on without traffic when its options do
// not say it (sing-box, constant.DefaultURLTestIdleTimeout; engine/interval_test.go starts groups on
// both sides of it).
const engineIdleTimeout = 30 * time.Minute

// addURLTest adds a URL test of the members. urls are the check URLs of the rule it is of,
// when the rule has its own (ownCheck); none: those of the settings.
func (b *builder) addURLTest(tag string, members []string, fallbacks []string, urls []string) *object {
	check := &b.config.Settings.Check
	tolerance, _ := numberOf(check.Tolerance)
	if len(urls) == 0 {
		urls = check.TestingURLs
	}
	group := newObject("type", "urltest", "tag", tag, "outbounds", listOrEmpty(stringsToAny(members)),
		"urls", stringsToAny(urls), "interval", check.Interval, "tolerance", tolerance)
	// the engine refuses a group whose interval is longer than its idle timeout, and the whole
	// configuration with it: an interval set by hand above the timeout of the engine has its own
	// length for it, the least that fits
	var interval badoption.Duration
	if text, err := json.Marshal(check.Interval); err == nil && interval.UnmarshalJSON(text) == nil && time.Duration(interval) > engineIdleTimeout {
		group.set("idle_timeout", check.Interval)
	}
	if len(fallbacks) > 0 {
		group.set("fallbacks", stringsToAny(fallbacks))
	}
	switch {
	case check.DownloadCheck == "off":
		group.set("download_url", "")
	case check.DownloadCheck == "custom" && check.DownloadURL != "":
		group.set("download_url", check.DownloadURL)
	case b.options.DownloadURL != "":
		group.set("download_url", b.options.DownloadURL)
	}
	// the engine judges the UDP of each server by a DNS question through it, and UDP passes
	// over a server whose UDP does not get through (ledger 22)
	group.set("udp_test", stringsToAny(udpTestServers))
	b.outbounds = append(b.outbounds, group)
	b.swappable[tag] = true
	return group
}

// udpTestServers are the DNS servers the engine asks over UDP through a server to tell whether its
// UDP gets through (podkop-engine r31, urltest udp_test): any answer does, and all are asked in
// each round. The first is of Yandex, the bootstrap DNS server of the settings by default: a server
// whose exit is inside Russia may not reach the other two over UDP, and its UDP is not down for
// that. The first is also the one a server is asked that carries packets to one address alone.
var udpTestServers = []string{model.DefaultBootstrapDNSServer + ":53", "1.1.1.1:53", "8.8.8.8:53"}

// setChoice gives a URL test of a rule its choice: of the test of its servers the server choice, of
// the one of the servers of all its fallbacks the fallback choice. Fastest goes as before; loss and
// balance probe the servers for loss through the loss URL. The URL test of one fallback row (in
// order) goes by the fastest.
func (b *builder) setChoice(group *object, section *model.Section, choice string) {
	rule := b.names.RuleText(section.Name)
	replaced := func(field string, value string, used string) notice.Notice {
		return notice.Notice{Code: notice.SettingReplaced, Section: section.Name, Field: field, Names: []string{value}, Args: []string{used}}
	}
	switch choice {
	case "", model.ChoiceFastest:
		return
	case model.ChoiceLoss, model.ChoiceBalance:
	default:
		b.tell(replaced("server_choice", choice, model.ChoiceFastest), "rule ", rule, ": the server choice ", strconv.Quote(choice), " is not known: the fastest server is used")
		return
	}
	group.set("mode", choice)
	group.set("loss_url", b.lossURL())
	if section.LossInterval != "" {
		minutes, err := strconv.Atoi(section.LossInterval)
		if err != nil || minutes < model.MinLossInterval || minutes > 1440 {
			b.tell(replaced("loss_check_interval", section.LossInterval, "30"), "rule ", rule, ": the loss check interval ", strconv.Quote(section.LossInterval), " is not a number of minutes from ", model.MinLossInterval, " to 1440: 30 minutes are used")
		} else {
			group.set("loss_interval", strconv.Itoa(minutes)+"m")
		}
	}
	if choice == model.ChoiceBalance && section.LossThreshold != "" {
		percent, err := strconv.ParseFloat(section.LossThreshold, 64)
		// written as it is, so that NaN, which no comparison holds, is refused too
		if err != nil || !(percent > 0 && percent <= 50) {
			b.tell(replaced("loss_threshold", section.LossThreshold, "1"), "rule ", rule, ": the loss threshold ", strconv.Quote(section.LossThreshold), " is not a percentage above 0 and up to 50: 1 % is used")
		} else {
			group.set("loss_threshold", json.Number(strconv.FormatFloat(percent, 'f', -1, 64)))
		}
	}
}

// lossURL is the loss URL of the settings, the default one when it is not an http or https
// URL with a host (the engine would refuse the whole configuration).
func (b *builder) lossURL() string {
	link := b.config.Settings.Check.LossURL
	if parsed, err := url.Parse(link); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		b.tell(notice.Notice{Code: notice.SettingReplaced, Section: notice.SectionSettings, Field: "urltest_loss_url", Args: []string{notice.UsedDefault}},
			"the loss URL ", strconv.Quote(link), " is not an http or https URL with a host: ", model.DefaultLossURL, " is used")
		return model.DefaultLossURL
	}
	return link
}

// rowServers puts in the servers a row takes and returns their tags, in the order of the
// source. field is where the row is: among the servers of the rule or among its fallbacks.
func (b *builder) rowServers(section *model.Section, field string, row model.Member) ([]string, error) {
	source := b.config.Source(row.Source)
	rule := b.names.RuleText(section.Name)
	ofRow := func(code notice.Code, name string, args ...string) notice.Notice {
		return notice.Notice{Code: code, Section: section.Name, Field: field, Names: []string{name}, Args: args}
	}
	if source == nil {
		b.tell(ofRow(notice.RowSourceGone, row.Source), "rule ", rule, ": there is no source ", row.Source)
		return nil, nil
	}
	if !source.Filled() {
		if source.Type != "" && !slices.Contains(model.SourceTypes, source.Type) {
			b.tell(notice.Notice{Code: notice.SourceTypeUnknown, Section: source.Name, Field: "type", Names: []string{source.Type}}, "rule ", rule, ": the source ", b.names.SourceText(source.Name), " is of a type podkop does not know (", source.Type, "): its row takes no server")
		}
		return nil, nil
	}
	servers, err := b.sourceServers(source)
	if err != nil {
		return nil, err
	}
	// The outbound JSON of a source may name its own way (detour). With the "Through" of the
	// row set, the row's way is taken and replaces it: the tag tells it ("… via <source>"), and
	// the log and the dashboard show the way the connections go. Without, a detour that names
	// another source is taken as a "Through" is (its server, or the best of its servers), with
	// the tag telling it; a detour that names no source (an outbound the JSON brings along, one
	// of podkop) stays as it is.
	throughName := row.Via
	if detour := jsonDetour(source, servers); detour != "" {
		switch {
		case row.Via != "" && detour != row.Via:
			b.logOnly("rule ", rule, ": the outbound JSON of the source ", b.names.SourceText(source.Name), " connects through ", detour,
				"; the row connects it through ", b.names.SourceText(row.Via), " instead, as its tag tells")
		case row.Via == "" && b.config.Source(detour) != nil:
			throughName = detour
		}
	}
	var via string
	if throughName != "" {
		// a row that cannot go the way it names takes no server: the rule goes by its other
		// rows and its fallbacks, and the rest of the settings run
		if source.Type == "interface" {
			b.tell(ofRow(notice.RowInterfaceThrough, b.names.Source(source.Name)), "rule ", rule, ": the interface of the source ", b.names.SourceText(source.Name), " does not connect through another source: the row takes no server")
			return nil, nil
		}
		var blocked *noWay
		via, blocked, err = b.viaTag(section.Name, throughName, source.Name)
		if err != nil {
			return nil, err
		}
		if blocked != nil {
			switch blocked.why {
			case "":
				// the source it goes through has no servers yet: the row has none now
				b.logOnly(blocked.message...)
				b.awaited[section.Name+"\x00"+field] = true
			case notice.WhyItself:
				b.tell(ofRow(notice.RowThroughItself, b.names.Source(source.Name)), blocked.message...)
			default:
				b.tell(ofRow(notice.RowThroughUnusable, b.names.Source(throughName), blocked.why), blocked.message...)
			}
			return nil, nil
		}
	}
	if source.Type == "subscription" && len(b.options.Servers[source.Name]) == 0 {
		b.awaited[section.Name+"\x00"+field] = true
	}
	filtered := source.Type == "subscription" || len(servers) > 1
	// an interface has no server and no protocol: the row of one takes it whatever its protocols
	ofProtocols := source.Type != "interface" && len(row.Protocols) > 0
	if ofProtocols {
		b.checkProtocols(section, field, source, row, servers)
	}
	var tags []string
	take := func(server sourceServer, tag string) {
		if server.protocol() != protocolShadowTLS {
			tags = append(tags, tag)
			return
		}
		// A ShadowTLS outbound connects to its server whatever it is asked for (its DialContext has no
		// use for the destination): it is the way of another protocol, and by itself carries the
		// connections of a rule to the one service behind that server. Beside other servers or
		// fallbacks it only fails its checks, so the row takes nothing; a rule of nothing else keeps it,
		// as whoever has a rule for that one service behind ShadowTLS gets there. The outbound stays in
		// the configuration, where the outbound JSON of another source may name it as its detour.
		alone := len(section.Servers) == 1 && len(section.Fallbacks) == 0
		about := ofRow(notice.ShadowTLSAlone, b.names.Source(source.Name))
		if alone {
			tags = append(tags, tag)
			b.tell(about, "rule ", rule, ": the source ", b.names.SourceText(source.Name), " is a ShadowTLS server, which carries no traffic by itself, only that of another protocol connected through it: ",
				"the rule reaches nothing but the service behind that server")
			return
		}
		b.tell(about, "rule ", rule, ": the row of the source ", b.names.SourceText(source.Name), " takes no server: a ShadowTLS server carries no traffic by itself, only that of another protocol connected through it")
	}
	for _, server := range servers {
		if filtered && !row.Takes(server.name) {
			continue
		}
		if ofProtocols && !row.TakesProtocol(server.protocol()) {
			continue
		}
		if via == "" {
			tag, err := b.addServer(section, server, "", "")
			if err != nil {
				return nil, err
			}
			take(server, tag)
			continue
		}
		if kind, _ := server.outbound.get("type"); kind == "selector" || kind == "urltest" {
			b.tell(ofRow(notice.RowGroupThrough, b.names.Source(source.Name)), "rule ", rule, ": the outbound JSON of the source ", b.names.SourceText(source.Name), " is a ", kind,
				", which connects through nothing: the row takes no server; set detour in the outbounds it chooses from")
			return nil, nil
		}
		tag, err := b.addServer(section, server, via, throughName)
		if err != nil {
			return nil, err
		}
		take(server, tag)
	}
	return tags, nil
}

// protocol is the protocol of the server a row chooses it by: the type of its outbound.
func (s *sourceServer) protocol() string {
	kind, _ := s.outbound.get("type")
	name, _ := kind.(string)
	return name
}

// checkProtocols warns of the protocols of a row that are none: no link makes a server of it, and
// no server of the source is of it (an outbound JSON may be of any type of sing-box). The row takes
// no server by it; its other protocols work.
func (b *builder) checkProtocols(section *model.Section, field string, source *model.Source, row model.Member, servers []sourceServer) {
	for _, protocol := range row.Protocols {
		if slices.Contains(model.Protocols, protocol) || slices.ContainsFunc(servers, func(server sourceServer) bool { return server.protocol() == protocol }) {
			continue
		}
		b.tell(notice.Notice{Code: notice.RowProtocolUnknown, Section: section.Name, Field: field, Names: []string{protocol}},
			"rule ", b.names.RuleText(section.Name), ": ", strconv.Quote(protocol), " among the protocols of the row of the source ", b.names.SourceText(source.Name),
			" is not known (", strings.Join(model.Protocols, ", "), "): no server is of it")
	}
}

// addServer puts the outbound of a server in once and returns its tag: "<tag of the server>",
// or "<tag of the server> via <name of the source>" connecting through the outbound via of the
// source through.
func (b *builder) addServer(section *model.Section, server sourceServer, via string, through string) (string, error) {
	owner := "server\x00" + server.source + "\x00" + strconv.Itoa(server.index)
	tag := server.tag
	if via != "" {
		owner += "\x00" + through
		tag += " via " + b.names.Source(through)
	}
	// a rule with check URLs of its own has its servers as outbounds of its own: the engine
	// keeps what the checks find of a server by its tag, and one that answers the URLs of
	// another rule and not those of this one would be found up and down in turn (ledger 23)
	check, plain := "", tag
	if len(b.ownCheck(section)) > 0 {
		check = section.Name
		owner += "\x00check\x00" + section.Name
		tag += " for " + b.names.Rule(section.Name)
	}
	tag = b.claim(tag, owner)
	if check != "" {
		if b.checkCopies == nil {
			b.checkCopies = make(map[string]string)
		}
		if b.checkCopies[plain] == "" {
			b.checkCopies[plain] = tag
		}
	}
	if b.servers[tag] {
		return tag, nil
	}
	b.servers[tag] = true
	b.swappable[tag] = true
	// the stable identity of the server: its key in the cure store and the id the page joins the
	// tag to. Taken from the outbound before the tag and the detour are set on it, so it is the
	// same across a rebuild and whatever way the server is reached.
	raw, _ := json.Marshal(server.outbound)
	stableHash, beforeHash := serverid.Canonical(raw), serverid.Before0829(raw)
	b.tags.Outbounds[tag] = TagOf{Source: server.source, Server: server.shown, Via: through, Check: check, StableHash: stableHash, BeforeHash: beforeHash}
	cure := b.config.Cure(stableHash, through, beforeHash)
	// the hello cut of the whole source reaches the servers without a treatment of their own
	source := b.config.Source(server.source)
	sourceCut := cure == nil && source != nil && source.HelloCut
	outbound := server.outbound
	aesFirst := b.aesFirst()
	standsIn := b.facts.NoAES && !aesFirst
	byOne := b.hysteria2ByOne(outbound)
	if via != "" || tag != server.tag || cure != nil || sourceCut || aesFirst || standsIn || byOne || check != "" {
		outbound = cloneObject(server.outbound)
	}
	outbound.set("tag", tag)
	if byOne {
		outbound.set("io_mode", model.Hysteria2IOMode)
	}
	if aesFirst {
		orderCiphers(outbound)
	}
	if standsIn {
		standsIn = b.standIn(server.source, outbound)
	}
	if via != "" {
		// the way of the tag, also over a detour of an outbound JSON (rowServers)
		outbound.set("detour", via)
	}
	if cure != nil && cure.Kind == model.CureDetour {
		if err := b.applyDetour(section, tag, server, outbound, cure); err != nil {
			return "", err
		}
	} else if cure != nil {
		untreated := cloneObject(outbound)
		b.applyCure(server.source, tag, outbound, cure, through)
		if why := b.treatmentRefused(outbound, untreated); why != "" {
			b.tell(treatmentOff(server.source, tag, notice.WhyRefused), "server ", tag, ": sing-box refuses its treatment (", why, "); it is left off")
			outbound = untreated
		}
	} else if sourceCut {
		// the server's own finalmask (a provider's fm) is the provider's cure: it is kept, as a
		// server the cut does not act on is left alone, without a word for each. ShadowTLS has a word:
		// its source has the one server, and whoever turned the cut on for it waits for an effect
		if wantsWholeHello(outbound) {
			about := treatmentOff(server.source, tag, notice.WhyWholeHello)
			about.Field = "hello_cut"
			b.tell(about, "server ", tag, ": the cut of the hello of its source ", breaksShadowTLS, "; it is left off")
		} else if _, own := outbound.get("finalmask"); !own && b.helloCutActs(outbound, through) == "" {
			b.setHelloCut(outbound)
		}
	}
	// a server whose link or JSON already carries spoof, or a cure that slipped through, reaches a
	// proxy detour without it: the engine would fail every connection of it (it needs its own socket)
	b.dropSpoofThrough(server.source, tag, outbound, through)
	b.outbounds = append(b.outbounds, outbound)
	use := Link{Section: section.Name, Source: server.source, Name: tag, Tag: tag, Text: server.link, StandIn: standsIn}
	switch {
	case source == nil:
	case source.Type == "subscription", source.Type == "links":
		use.Subscription = source.Type == "subscription"
		b.links = append(b.links, use)
	case source.Type == "json":
		b.jsonOutbounds = append(b.jsonOutbounds, jsonOutbound{source: source.Name, outbound: outbound})
		// an outbound JSON may be of any type of sing-box, one the build leaves out among them
		// (SSH, ShadowTLS, Snell and Tor have no link): named by its source as a link is
		b.links = append(b.links, use)
	}
	return tag, nil
}

// ownCheck are the check URLs of a rule's own that the engine can use: http and https URLs
// with a host. The others are left out with a warning: the engine would refuse the whole
// configuration for one of them.
func (b *builder) ownCheck(section *model.Section) []string {
	if section == nil || len(section.CheckURLs) == 0 {
		return nil
	}
	if urls, made := b.ownChecks[section.Name]; made {
		return urls
	}
	var urls []string
	for _, text := range section.CheckURLs {
		parsed, err := url.Parse(text)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			b.tell(notice.Notice{Code: notice.CheckURLLeftOut, Section: section.Name, Field: "check_url"}, "rule ", b.names.RuleText(section.Name), ": the check URL ", strconv.Quote(text), " is no http or https URL with a host: it is left out")
			continue
		}
		urls = append(urls, text)
	}
	if b.ownChecks == nil {
		b.ownChecks = make(map[string][]string)
	}
	b.ownChecks[section.Name] = urls
	return urls
}

// utlsOf returns the uTLS options of an outbound that connects with a uTLS fingerprint, nil
// of another one.
func utlsOf(outbound *object) *object {
	value, _ := outbound.get("tls")
	tls, isObject := value.(*object)
	if !isObject {
		return nil
	}
	value, _ = tls.get("utls")
	utls, isObject := value.(*object)
	if !isObject {
		return nil
	}
	if enabled, _ := utls.get("enabled"); enabled != true {
		return nil
	}
	return utls
}

// aesFirst tells whether the settings ask for AES in the encryption of the connections to the
// servers. The default is the engine's own order, by the CPU of the router, and so is the
// chacha20_first of an earlier version.
func (b *builder) aesFirst() bool {
	switch order := b.config.Settings.TLSCipherOrder; order {
	case model.TLSCipherOrderAES:
		return true
	case "", model.TLSCipherOrderAuto, model.TLSCipherOrderChaCha:
	default:
		b.tell(notice.Notice{Code: notice.SettingReplaced, Section: notice.SectionSettings, Field: "tls_cipher_order", Names: []string{order}, Args: []string{notice.UsedDefault}},
			"the cipher order ", strconv.Quote(order), " is not known (", model.TLSCipherOrderAES, "): the default is used")
	}
	return false
}

// sshCiphersAESFirst are the ciphers of an SSH outbound in the order of a CPU with the AES
// instructions, that of golang.org/x/crypto/ssh; without a list the engine goes by the CPU
// (podkop-engine r35, protocol/ssh).
var sshCiphersAESFirst = []any{
	"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
}

// utlsLegs are the uTLS options of the connections of an outbound: those of its own TLS and, of XHTTP
// that downloads over a connection of its own, those of that one, which carries most of the traffic.
// None of a connection over QUIC, whose TLS has no fingerprint (engine serverHead.overQUIC).
func utlsLegs(outbound *object) []*object {
	kind, _ := outbound.get("type")
	switch kind {
	case "hysteria", "hysteria2", "tuic":
		return nil
	}
	value, _ := outbound.get("transport")
	transport, isObject := value.(*object)
	if !isObject {
		transport = newObject()
	}
	carrier, _ := transport.get("type")
	if carrier == "quic" {
		return nil
	}
	ends := []*object{outbound}
	value, _ = transport.get("download")
	if download, isObject := value.(*object); isObject {
		ends = append(ends, download)
	}
	var legs []*object
	for _, end := range ends {
		if utls := utlsOf(end); utls != nil && !(carrier == "xhttp" && overHTTP3(end)) {
			legs = append(legs, utls)
		}
	}
	return legs
}

// overHTTP3 tells a leg of XHTTP that goes over QUIC: its only ALPN is h3, and it is not REALITY
// (podkop-engine, v2rayxhttp decideHTTPVersion).
func overHTTP3(end *object) bool {
	value, _ := end.get("tls")
	tls := value.(*object)
	value, _ = tls.get("reality")
	if reality, isObject := value.(*object); isObject {
		if enabled, _ := reality.get("enabled"); enabled == true {
			return false
		}
	}
	alpn, _ := tls.get("alpn")
	if list, isList := alpn.([]any); isList && len(list) == 1 {
		alpn = list[0]
	}
	return alpn == "h3"
}

// standIn has a server connect with the fingerprint of Chrome where its own asks for AES first on a CPU
// without the AES instructions too (model.StandInFingerprint), and tells whether it did. android and 360,
// which REALITY does not take, work with it there. Left as they are: a fingerprint of an outbound JSON
// that says the order of its ciphers itself, and ShadowTLS, whose traffic is that of the protocol inside,
// not of its own TLS.
func (b *builder) standIn(source string, outbound *object) bool {
	if kind, _ := outbound.get("type"); kind == protocolShadowTLS {
		return false
	}
	stands := false
	for _, utls := range utlsLegs(outbound) {
		value, _ := utls.get("fingerprint")
		own, _ := value.(string)
		_, ordered := utls.get("cipher_order")
		instead := model.StandInFingerprint(own)
		if instead == "" || ordered {
			continue
		}
		utls.set("fingerprint", instead)
		stands = true
		if b.stoodIn == nil {
			b.stoodIn = make(map[string][]string)
		}
		if !slices.Contains(b.stoodIn[source], own) {
			b.stoodIn[source] = append(b.stoodIn[source], own)
		}
	}
	return stands
}

// tellStandIns says once for a source which fingerprints its servers do not connect with (standIn).
func (b *builder) tellStandIns() {
	for index := range b.config.Sources {
		name := b.config.Sources[index].Name
		if replaced := b.stoodIn[name]; len(replaced) > 0 {
			b.logOnly("the source ", b.names.SourceText(name), ": its servers with the TLS fingerprint ", strings.Join(replaced, ", "),
				" connect with that of chrome: theirs encrypts with AES first, which is slow on this router, whose CPU has no AES instructions. ",
				"The setting tls_cipher_order '", model.TLSCipherOrderAES, "' keeps theirs")
		}
	}
}

// orderCiphers puts AES first in an outbound: in the hello of a uTLS fingerprint and in the list
// of an SSH server, unless its outbound JSON says the order itself. TLS without a fingerprint has
// no order to set: Go goes by the CPU.
func orderCiphers(outbound *object) {
	for _, utls := range utlsLegs(outbound) {
		if _, own := utls.get("cipher_order"); !own {
			utls.set("cipher_order", model.TLSCipherOrderAES)
		}
	}
	if kind, _ := outbound.get("type"); kind == "ssh" {
		if _, own := outbound.get("cipher"); !own {
			outbound.set("cipher", slices.Clone(sshCiphersAESFirst))
		}
	}
}

// hysteria2ByOne tells a server whose data one goroutine of sing-box moves (model.Hysteria2IOMode): every
// Hysteria2 server, unless the settings ask for the way of before or its outbound JSON says io_mode
// itself. sing-box does it where it has the UDP socket to the server, and moves the data as before where
// it has none: for a server reached through another one (podkop-engine r36, sing-quic dialSwitch).
func (b *builder) hysteria2ByOne(outbound *object) bool {
	if kind, _ := outbound.get("type"); kind != "hysteria2" {
		return false
	}
	_, own := outbound.get("io_mode")
	return !own && !b.config.Settings.Hysteria2OldMode
}

// oldServerOwner is the owner of a server by the tag it had while tags were made of sections:
// "src2" (a source of one server) or "src3: NL 1" (a server of a source of several, its name
// numbered as then).
func (b *builder) oldServerOwner(name string) (string, bool) {
	if b.config.Source(name) != nil {
		return "server\x00" + name + "\x000", true
	}
	section, shown, found := strings.Cut(name, ": ")
	source := b.config.Source(section)
	if !found || source == nil || !source.Filled() {
		return "", false
	}
	servers, err := b.sourceServers(source)
	if err != nil {
		return "", false
	}
	for _, server := range servers {
		if server.shown == shown {
			return "server\x00" + section + "\x00" + strconv.Itoa(server.index), true
		}
	}
	return "", false
}

// renameOldTags puts the tags of now in an outbound JSON that names outbounds of podkop by the
// tags they had while tags were made of sections: "src2" (a source of one server), "src3: NL 1"
// (a server of a source of several), "src3: NL 1 via src2", "src2-best", "main-out",
// "main-urltest-out", "main-fallback-1-out". A selector or a URL test of the JSON chooses from
// them, a detour names one. A name that is a tag of now stays.
func (b *builder) renameOldTags() {
	rename := func(name string) string {
		if b.owners[name] != "" {
			return name
		}
		var owners []string
		if owner, found := b.oldServerOwner(name); found {
			owners = append(owners, owner)
		}
		if at := strings.LastIndex(name, " via "); at > 0 {
			through := name[at+len(" via "):]
			if owner, found := b.oldServerOwner(name[:at]); found && b.config.Source(through) != nil {
				owners = append(owners, owner+"\x00"+through)
			}
		}
		if source, found := strings.CutSuffix(name, "-best"); found {
			owners = append(owners, "best\x00"+source)
		}
		if base, found := strings.CutSuffix(name, "-out"); found {
			if rule, found := strings.CutSuffix(base, "-urltest"); found {
				owners = append(owners, "rule\x00"+rule+"\x00urltest")
			}
			if at := strings.LastIndex(base, "-fallback-"); at > 0 {
				owners = append(owners, "rule\x00"+base[:at]+"\x00"+base[at+1:])
			}
			owners = append(owners, "rule\x00"+base)
		}
		for _, owner := range owners {
			if tag, found := b.tagOf[owner]; found {
				return tag
			}
		}
		return name
	}
	for _, entry := range b.jsonOutbounds {
		outbound := entry.outbound
		if detour, _ := outbound.get("detour"); detour != nil {
			if name, isText := detour.(string); isText {
				outbound.set("detour", rename(name))
			}
		}
		if list, _ := outbound.get("outbounds"); list != nil {
			if items, isItems := list.([]any); isItems {
				for index, item := range items {
					if name, isText := item.(string); isText {
						items[index] = rename(name)
					}
				}
			}
		}
	}
}

// jsonDetour is the detour the outbound JSON of a source names; "" for a source of another
// type, or one without.
func jsonDetour(source *model.Source, servers []sourceServer) string {
	if source.Type != "json" || len(servers) != 1 {
		return ""
	}
	detour, _ := servers[0].outbound.get("detour")
	name, _ := detour.(string)
	return strings.TrimSpace(name)
}

// detoursItself tells a server of a source whose own treatment (of its direct use) connects it
// through another server.
func (b *builder) detoursItself(server sourceServer) bool {
	raw, _ := json.Marshal(server.outbound)
	cure := b.config.Cure(serverid.Canonical(raw), "", serverid.Before0829(raw))
	return cure != nil && cure.Kind == model.CureDetour
}

// noWay is why the servers of a row, or a server under treatment, cannot go through the source they
// name: they take no server, or go untreated, and the rest of the settings run.
type noWay struct {
	// why is the word of it for the page (notice.WhyItself, WhyGone, ...), "" while the source has no
	// servers yet, which passes by itself; message is the line of the log
	why     string
	message []any
}

// viaTag is the outbound the servers of a row connect through: the one server of the
// source, or a URL test of its servers ("<source>-best"); or why there is none. Inside a
// treatment of 0.8.13 (detouring), the servers of the source that are treated to go through another
// server themselves are left out ("<source>-relays" when some are).
func (b *builder) viaTag(rule string, name string, rowSource string) (string, *noWay, error) {
	rule = b.names.RuleText(rule)
	if name == rowSource {
		return "", &noWay{notice.WhyItself, []any{"rule ", rule, ": a row of the source ", b.names.SourceText(name), " connects through the same source: the row takes no server"}}, nil
	}
	source := b.config.Source(name)
	if source == nil {
		return "", &noWay{notice.WhyGone, []any{"rule ", rule, ": there is no source ", name, " to connect through: the row takes no server"}}, nil
	}
	if !source.Filled() {
		return "", &noWay{notice.WhyNotFilled, []any{"rule ", rule, ": the source ", b.names.SourceText(name), " to connect through is not filled: the row takes no server"}}, nil
	}
	servers, err := b.sourceServers(source)
	if err != nil {
		return "", nil, err
	}
	if len(servers) == 0 && b.leftServers[name] {
		return "", &noWay{notice.WhyLeftOut, []any{"rule ", rule, ": the source ", b.names.SourceText(name), " to connect through has no server that can be used: the row takes no server"}}, nil
	}
	if len(servers) == 0 {
		// a subscription not downloaded yet: the rows through it take no server for now, and
		// the rule goes by its fallbacks, as when a filter takes none
		return "", &noWay{"", []any{"the source ", b.names.SourceText(name), " to connect through has no servers yet: the rows through it take none for now"}}, nil
	}
	var tags []string
	left := 0
	for _, server := range servers {
		if b.detouring && b.detoursItself(server) {
			// the way of a treatment written by 0.8.13 (it names no relay, only this source) is
			// never a server its own treatment connects through another one: that would be a
			// chain or a loop, and building it here without its treatment would take the
			// treatment from its other uses too (they share its tag)
			left++
			continue
		}
		tag, err := b.addServer(&model.Section{Name: name}, server, "", "")
		if err != nil {
			return "", nil, err
		}
		tags = append(tags, tag)
	}
	if len(tags) == 0 {
		return "", &noWay{notice.WhyRelaysChained, []any{"rule ", rule, ": every server of the source ", b.names.SourceText(name), " is connected through another one by a treatment of its own: a treatment through it is left off"}}, nil
	}
	if len(tags) == 1 {
		return tags[0], nil, nil
	}
	label, owner := b.names.Source(name)+"-best", "best\x00"+name
	if left > 0 {
		// not all the servers of the source: a group of its own, the rows through the source keep theirs
		label, owner = b.names.Source(name)+"-relays", "relays\x00"+name
	}
	tag := b.claim(label, owner)
	if !b.groups[tag] {
		b.groups[tag] = true
		b.addURLTest(tag, tags, nil, nil)
		b.tags.Outbounds[tag] = TagOf{Source: name}
	}
	return tag, nil, nil
}

// treatmentOff is the notice of a treatment left off a server of a source.
func treatmentOff(source string, server string, why string) notice.Notice {
	return notice.Notice{Code: notice.TreatmentLeftOff, Section: source, Field: notice.FieldTreatment, Names: []string{server}, Args: []string{why}}
}

// applyCure sets the treatment of a cure on the server's TLS; dropSpoofThrough (called next)
// leaves a spoof off a proxy detour. A server with no TLS gets a warning and no change — a cure
// needs a TLS handshake to act on.
func (b *builder) applyCure(source string, tag string, outbound *object, cure *model.Cure, through string) {
	value, _ := outbound.get("tls")
	tls, isObject := value.(*object)
	if !isObject {
		b.tell(treatmentOff(source, tag, notice.WhyNoTLS), "server ", tag, ": a treatment needs TLS, which this server has none of; it is left off")
		return
	}
	if (cure.Kind == model.CureHelloCut || cure.Kind == model.CureRecordFragment) && wantsWholeHello(outbound) {
		b.tell(treatmentOff(source, tag, notice.WhyWholeHello), "server ", tag, ": its treatment cuts the hello, which ", breaksShadowTLS, "; it is left off")
		return
	}
	switch cure.Kind {
	case model.CureSpoof:
		// a row written by hand may hold a name the engine refuses (not a host name, or the
		// server's own name), and a server may have no host name in its hello (addressed by IP,
		// SNI off): the build must not fail for it
		if !model.ValidMaskName(cure.SNI) {
			b.tell(treatmentOff(source, tag, notice.WhyMaskName), "server ", tag, ": the mask ", strconv.Quote(cure.SNI), " is not a host name; the treatment is left off")
			return
		}
		serverName, _ := tls.get("server_name")
		server, _ := outbound.get("server")
		disableSNI, _ := tls.get("disable_sni")
		name, _ := serverName.(string)
		address, _ := server.(string)
		off, _ := disableSNI.(bool)
		if why := model.SpoofRefused(cure.SNI, name, address, off); why != "" {
			b.tell(treatmentOff(source, tag, notice.WhyMaskUnusable), "server ", tag, ": the mask ", strconv.Quote(cure.SNI), " cannot be used: ", why, "; the treatment is left off")
			return
		}
		tls.set("spoof", cure.SNI)
	case model.CureRecordFragment:
		tls.set("record_fragment", true)
	case model.CureHelloCut:
		if why := b.helloCutActs(outbound, through); why != "" {
			b.tell(treatmentOff(source, tag, notice.WhyCutUseless), "server ", tag, ": the cut of the hello ", why, "; it is left off")
			return
		}
		// in place of a finalmask of the server's own: the treatment is what was chosen for it
		b.setHelloCut(outbound)
	}
}

// treatmentRefused tells why sing-box refuses a server with its treatment and takes it without,
// "" when it takes it (or refuses it either way: the check of the configuration tells why). Each
// is built alone (Options.CheckOutbound), without what names other parts of the configuration (its
// detour, its resolver). A treatment the rules of the plan let through and the engine does not
// take must not refuse the whole configuration (F10: a spoof on a server addressed by IP).
func (b *builder) treatmentRefused(treated *object, untreated *object) string {
	if b.options.CheckOutbound == nil {
		return ""
	}
	err := b.options.CheckOutbound(alone(treated))
	if err == nil || b.options.CheckOutbound(alone(untreated)) != nil {
		return ""
	}
	return err.Error()
}

// wantsWholeHello tells a server that takes only a ClientHello in one TLS record: a ShadowTLS server
// reads the first record, checks the signature of the client in it (version 3) and hands a
// connection without it to the site it imitates. The hello cut and record_fragment send several
// records: such an outbound carried nothing (0 of 3 requests with the cut, 3 of 3 without it).
func wantsWholeHello(outbound *object) bool {
	kind, _ := outbound.get("type")
	return kind == protocolShadowTLS
}

// protocolShadowTLS is the type of an outbound of ShadowTLS, breaksShadowTLS what cutting its hello
// does.
const (
	protocolShadowTLS = "shadowtls"
	breaksShadowTLS   = "breaks ShadowTLS, whose server checks the first message in one piece"
)

// helloCutActs tells why the hello cut would not act on an outbound reached this way, or "" when
// it does. The masks are put on by the default dialer of the outbound (engine 0701), which an
// outbound with a detour does not have: a server reached through another source (a proxy, and an
// interface too, which is a detour to its direct outbound) or with a detour of its own gets no cut;
// neither does QUIC (hysteria, hysteria2, tuic) or NaiveProxy, which dials with its own network
// stack. On ShadowTLS it acts and breaks it (wantsWholeHello).
func (b *builder) helloCutActs(outbound *object, through string) string {
	if value, _ := outbound.get("tls"); value == nil {
		return "needs TLS, which this server has none of"
	}
	kind, _ := outbound.get("type")
	switch kind {
	case "hysteria", "hysteria2", "tuic":
		return "acts on TCP, and this server connects over QUIC"
	case "naive":
		return "does not act on NaiveProxy, which opens its connections with a network stack of its own"
	}
	if through != "" {
		return "acts only on a server reached directly, not through another source"
	}
	if detour, _ := outbound.get("detour"); detour != nil && detour != "" {
		return "acts only on a server reached directly, not through its detour"
	}
	return ""
}

// setHelloCut puts the finalmask of the hello cut (model.HelloCutMask) on an outbound.
func (b *builder) setHelloCut(outbound *object) {
	mask, err := parseValue([]byte(model.HelloCutMask))
	if err != nil {
		panic(err)
	}
	outbound.set("finalmask", mask)
}

// applyDetour connects a server whose path from here is cut and which answers through another one
// (a detour cure) through that other server: the outbound of the relay the cure names, reached
// directly, becomes the detour of the server's outbound (applyRelay), the server's tag and identity
// unchanged. A cure written by 0.8.13 names no relay, only its source: the server goes through the
// best server of that source, as a row with "via" would, of those of its servers that are not
// treated to go through another server themselves (viaTag: a chain or a loop otherwise, whatever
// the order of the build); a detour of 0.8.13 through the server's own source is left off. The
// cure is keyed by the direct use, so a detoured use never takes it.
func (b *builder) applyDetour(section *model.Section, tag string, server sourceServer, outbound *object, cure *model.Cure) error {
	if b.detouring {
		b.tell(treatmentOff(server.source, tag, notice.WhyLoop), "server ", tag, ": its treatment connects it through another source, but it is itself the way of a treated server: left off here, so no loop is made")
		return nil
	}
	if cure.Relay != "" {
		return b.applyRelay(server.source, tag, outbound, cure)
	}
	b.detouring = true
	through, blocked, err := b.viaTag(section.Name, cure.Through, server.source)
	b.detouring = false
	if err != nil {
		return err
	}
	if blocked != nil {
		switch blocked.why {
		case "":
			b.logOnly(blocked.message...)
		case notice.WhyItself, notice.WhyRelaysChained:
			b.tell(treatmentOff(server.source, tag, blocked.why), blocked.message...)
		default:
			b.tell(treatmentOff(server.source, tag, notice.WhyRelayGone), blocked.message...)
		}
		return nil
	}
	outbound.set("detour", through)
	return nil
}

// applyRelay sets the detour of a server to the one server its cure names: the server of the
// source cure.Through whose stable identity is cure.Relay, reached directly, the same outbound a
// rule has of it (or put in once for the treatment). The relay may be of the server's own source:
// it is another server, which connects directly, so no loop is made. A relay that is the server
// itself, is gone from its source (the subscription dropped or changed it), or is connected
// through another server by a treatment of its own (a chain) leaves the treatment off, with a
// warning; the dashboard counts such a treatment as stale.
func (b *builder) applyRelay(source string, tag string, outbound *object, cure *model.Cure) error {
	relay, identities, err := b.relayServer(cure)
	if err != nil {
		return err
	}
	if slices.Contains(identities, cure.Hash) {
		b.tell(treatmentOff(source, tag, notice.WhyItself), "server ", tag, ": its treatment connects it through itself: left off")
		return nil
	}
	if relayCure := b.config.Cure(identities[0], "", identities[1:]...); relayCure != nil && relayCure.Kind == model.CureDetour {
		b.tell(treatmentOff(source, tag, notice.WhyChain), "server ", tag, ": the server its treatment connects it through is connected through another one itself: left off, so no chain is made")
		return nil
	}
	if relay == nil {
		b.tell(treatmentOff(source, tag, notice.WhyRelayGone), "server ", tag, ": the server its treatment connects it through is not in the source ", b.names.SourceText(cure.Through), " now: the treatment is left off")
		return nil
	}
	relayTag, err := b.addServer(&model.Section{Name: cure.Through}, *relay, "", "")
	if err != nil {
		return err
	}
	outbound.set("detour", relayTag)
	return nil
}

// relayServer is the server a treatment connects another one through, in the source it names now
// (nil: it is not there), and its identities: that of now, and that of before (serverid.Before0829)
// when it had another one.
func (b *builder) relayServer(cure *model.Cure) (*sourceServer, []string, error) {
	source := b.config.Source(cure.Through)
	if source == nil || !source.Filled() {
		return nil, []string{cure.Relay}, nil
	}
	servers, err := b.sourceServers(source)
	if err != nil {
		return nil, nil, err
	}
	for index := range servers {
		raw, _ := json.Marshal(servers[index].outbound)
		identities := []string{serverid.Canonical(raw)}
		if before := serverid.Before0829(raw); before != "" {
			identities = append(identities, before)
		}
		if slices.Contains(identities, cure.Relay) {
			return &servers[index], identities, nil
		}
	}
	return nil, []string{cure.Relay}, nil
}

// dropSpoofThrough leaves tls.spoof off a server reached through a proxy, with a warning: it
// forges the first ClientHello on the server's own socket (common/tls of the engine), which a
// proxy detour does not give, so every connection of the outbound would fail. An interface gives
// a real socket and keeps it; a direct server (through == "") keeps it; record_fragment is
// carried through a detour and is not touched. Only that use goes without it (the outbound
// reached through a proxy is a copy), so spoof is never on a proxy detour and one server does not
// stop the whole configuration: set_cure refuses such a cure, so this meets a link or an outbound
// JSON that carries spoof by hand, or a cure stored for a way that has become a proxy since.
func (b *builder) dropSpoofThrough(ofSource string, tag string, outbound *object, through string) {
	if through == "" {
		return
	}
	if source := b.config.Source(through); source != nil && source.Type == "interface" {
		return
	}
	value, _ := outbound.get("tls")
	tls, isObject := value.(*object)
	if !isObject {
		return
	}
	if spoof, _ := tls.get("spoof"); spoof != nil && spoof != "" {
		tls.remove("spoof")
		b.tell(treatmentOff(ofSource, tag, notice.WhyThroughProxy), "server ", tag, ": tls.spoof does not work through a proxy, only directly or through an interface (it needs the server's own connection): it is left off here")
	}
}

// sourceServers are the servers of a source in its order, decoded once.
func (b *builder) sourceServers(source *model.Source) ([]sourceServer, error) {
	if servers, done := b.sourceCache[source.Name]; done {
		return servers, nil
	}
	var servers []sourceServer
	switch source.Type {
	case "subscription":
		servers = b.subscriptionServers(source)
	case "links":
		servers = b.linkServers(source)
	case "json":
		servers = b.jsonServers(source)
	case "interface":
		servers = b.interfaceServers(source)
	default:
		return nil, E.New("the source ", b.names.SourceText(source.Name), " is of an unknown type \"", source.Type, "\"")
	}
	b.tellSource(source)
	b.sourceCache[source.Name] = servers
	return servers, nil
}

// subscriptionServers are the servers of the list of a subscription taken last. Their tags
// are the name of the source and the name of the server, numbered when the list has the
// name more than once; a server whose link is not decoded any more is left out.
func (b *builder) subscriptionServers(source *model.Source) []sourceServer {
	list := b.options.Servers[source.Name]
	if len(list) == 0 {
		b.logOnly("source ", b.names.SourceText(source.Name), " has no servers yet")
		return nil
	}
	prefix := b.names.Source(source.Name) + ": "
	var servers []sourceServer
	for index, server := range list {
		tag := b.serverTags(source.Name)[index]
		if outbound := b.serverOutbound(source, index); outbound != nil {
			b.noteVerification(source, server.Name, outbound)
			servers = append(servers, sourceServer{name: server.Name, tag: tag, outbound: outbound, link: server.Link,
				source: source.Name, index: index, shown: strings.TrimPrefix(tag, prefix)})
		}
	}
	return servers
}

// serverTags are the tags of the servers of a subscription, in the order of its list. The
// dashboard and YACD show them.
func (b *builder) serverTags(subscription string) []string {
	if tags, done := b.subscriptionTags[subscription]; done {
		return tags
	}
	servers := b.options.Servers[subscription]
	names := make([]string, len(servers))
	for index, server := range servers {
		names[index] = server.Name
	}
	tags := numberedTags(b.names.Source(subscription)+": ", names)
	b.subscriptionTags[subscription] = tags
	return tags
}

// numberedTags are the tags of servers of the names after the prefix: a name the list has
// more than once numbered, a server without a name "server N".
func numberedTags(prefix string, names []string) []string {
	tags := make([]string, len(names))
	seen := make(map[string]int)
	for index, name := range names {
		if name == "" {
			name = "server " + strconv.Itoa(index+1)
		}
		seen[name]++
		if seen[name] > 1 {
			name += " #" + strconv.Itoa(seen[name])
		}
		tags[index] = prefix + name
	}
	return tags
}

// serverOutbound is the outbound of a server of a subscription, decoded once; nil when its
// link cannot be decoded, or sing-box refused it (Options.Refused). The servers were decoded and
// built by sing-box when their list was taken (subscription.Check): a link this one decodes no
// longer, or refuses, is of a list taken by another version.
func (b *builder) serverOutbound(source *model.Source, index int) *object {
	key := source.Name + "\x00" + strconv.Itoa(index)
	if outbound, done := b.decoded[key]; done {
		return outbound
	}
	server := b.options.Servers[source.Name][index]
	outbound, refusal := b.linkOutbound(server.Link, nil)
	if refusal != nil {
		b.leaveOut(source, "", b.serverTags(source.Name)[index], 0, refusal)
	} else {
		outbound.set("tag", b.serverTags(source.Name)[index])
	}
	b.decoded[key] = outbound
	return outbound
}

// linkOutbound is the outbound of a link, or why it cannot be used: it is not decoded, or
// sing-box is known to refuse it (Options.Refused). ignored is told what the link asks for and the
// outbound cannot do.
func (b *builder) linkOutbound(link string, ignored func(warning string)) (*object, *Refusal) {
	content, warnings, err := b.options.DecodeLink(link)
	if err != nil {
		if IsAmneziaKey(link) {
			return nil, &Refusal{Reason: "it is a key of AmneziaVPN, not a link: make an AmneziaWG interface of it in the network settings, and take the type Interface for the source", code: notice.AmneziaKey}
		}
		return nil, &Refusal{Reason: err.Error()}
	}
	if refusal := b.refusal(link); refusal != nil {
		return nil, refusal
	}
	parsed, err := parseValue(content)
	if err != nil {
		return nil, &Refusal{Reason: err.Error()}
	}
	outbound, isObject := parsed.(*object)
	if !isObject {
		return nil, &Refusal{Reason: "its outbound is not an object"}
	}
	if ignored != nil {
		for _, warning := range warnings {
			ignored(warning)
		}
	}
	return outbound, nil
}

// linkServers decodes the links of a source. One link is the source: its tag is the name of
// the source; of several, each is named by its name after #, as a server of a subscription. A link
// that cannot be used is left out (leaveOut), and the others keep the tags they would have with
// it: the choices of the dashboard, the treatments and the memory of the engine go by the tags, and
// the link may be mended.
func (b *builder) linkServers(source *model.Source) []sourceServer {
	text := b.names.SourceText(source.Name)
	outbounds := make([]*object, len(source.Links))
	names := make([]string, len(source.Links))
	refusals := make([]*Refusal, len(source.Links))
	for index, link := range source.Links {
		outbounds[index], refusals[index] = b.linkOutbound(link, func(warning string) {
			b.tell(notice.Notice{Code: notice.LinkPartIgnored, Section: source.Name, Field: "link", Names: []string{model.LinkName(link)}, Row: index + 1, Args: []string{warning}},
				"proxy link ", index+1, " of the source ", text, ": ", warning)
		})
		if refusals[index] != nil {
			names[index] = model.LinkName(link)
			continue
		}
		outbound := outbounds[index]
		if kind, _ := outbound.get("type"); source.UDPOverTCP && (kind == "socks" || kind == "shadowsocks") {
			outbound.set("udp_over_tcp", newObject("enabled", true, "version", versionUDPOverTCP))
		}
		name, _ := outbound.get("tag")
		names[index], _ = name.(string)
	}
	name := b.names.Source(source.Name)
	tags := []string{name}
	if len(outbounds) > 1 {
		tags = numberedTags(name+": ", names)
	}
	if model.IsWireGuardFile(strings.Join(source.Links, " ")) {
		// one file split into its words, none of which is a link
		b.leaveSource(source, notice.Notice{Code: notice.WireGuardFile, Section: source.Name, Field: "link"},
			"it holds the file of a WireGuard or AmneziaWG connection, not links: an interface of the network is made of it, and the source is then of the type Interface")
		refusals = nil
	}
	var servers []sourceServer
	for index, outbound := range outbounds {
		if outbound == nil {
			if refusals != nil {
				b.leaveOut(source, "link", names[index], index+1, refusals[index])
			}
			continue
		}
		outbound.set("tag", tags[index])
		b.noteVerification(source, names[index], outbound)
		server := sourceServer{name: names[index], tag: tags[index], outbound: outbound, link: source.Links[index], source: source.Name, index: index}
		if len(outbounds) > 1 {
			server.shown = strings.TrimPrefix(tags[index], name+": ")
		}
		servers = append(servers, server)
	}
	return servers
}

// jsonServers is the server of an outbound JSON; none when it is no outbound sing-box can use.
func (b *builder) jsonServers(source *model.Source) []sourceServer {
	name := b.names.Source(source.Name)
	about := notice.Notice{Code: notice.OutboundUnreadable, Section: source.Name, Field: "outbound_json"}
	// a byte order mark comes with text copied out of a file
	parsed, err := parseValue([]byte(strings.TrimPrefix(source.OutboundJSON, "\ufeff")))
	if err != nil {
		b.leaveSource(source, about, "its outbound is not JSON: ", err)
		return nil
	}
	outbound, isObject := parsed.(*object)
	if !isObject {
		b.leaveSource(source, about, "its outbound is not a JSON object")
		return nil
	}
	outbound.set("tag", name)
	if why := b.torRefused(outbound); why != "" {
		b.leftServers[source.Name] = true
		b.tell(notice.Notice{Code: notice.TorRestricted, Section: source.Name, Field: "outbound_json", Args: []string{why}},
			"the source ", b.names.SourceText(source.Name), ": its Tor outbound may start another program than tor or open tor to others (", why,
			"): the source has no server. The setting tor_unrestricted '1' permits it: only for an outbound you trust, podkop runs as root")
		return nil
	}
	if refusal := b.refusal(source.OutboundJSON); refusal != nil {
		b.leaveOut(source, "outbound_json", name, 0, refusal)
		return nil
	}
	if program, why := b.torMissing(outbound); why != "" {
		b.leftServers[source.Name] = true
		b.tell(notice.Notice{Code: notice.TorProgramMissing, Section: source.Name, Field: "outbound_json", Args: []string{program}},
			"the source ", b.names.SourceText(source.Name), ": ", why, ": the source has no server until the settings are applied with it")
		return nil
	}
	if !b.dropLostWays(source, outbound) {
		return nil
	}
	if hostKeyMissing(outbound) {
		b.anyHostKey = append(b.anyHostKey, source.Name)
		b.tell(notice.Notice{Code: notice.SSHNoHostKey, Section: source.Name, Field: "outbound_json"},
			"the source ", b.names.SourceText(source.Name), ": the key of its SSH server is not checked (its outbound JSON has no host_key): anyone on the path can pose as this server")
	}
	return []sourceServer{{name: source.Name, tag: name, outbound: outbound, source: source.Name}}
}

// hostKeyMissing tells an SSH outbound that names no key of its server: sing-box takes any then. Only
// an outbound JSON makes one: no link and no subscription brings an SSH server.
func hostKeyMissing(outbound *object) bool {
	if kind, _ := outbound.get("type"); kind != "ssh" {
		return false
	}
	switch key, _ := outbound.get("host_key"); value := key.(type) {
	case nil:
		return true
	case []any:
		return len(value) == 0
	default:
		return false
	}
}

// torRefused tells what of the Tor outbound of an outbound JSON sing-box does not permit
// (Options.TorRestricted), "" for another outbound, for one it takes and with the setting
// tor_unrestricted. sing-box would keep the outbound closed and say so in its log alone: the source
// has no server instead, which the page tells, the rules that have another one go by that, and one
// that has none has its connections refused.
func (b *builder) torRefused(outbound *object) string {
	if b.options.TorRestricted == nil || b.config.Settings.TorUnrestricted {
		return ""
	}
	if kind, _ := outbound.get("type"); kind != "tor" {
		return ""
	}
	return b.options.TorRestricted(alone(outbound))
}

// torMissing tells why the Tor outbound of an outbound JSON cannot start on this router, and the
// program it starts (executable_path, or tor on the PATH, as sing-box finds it), which is not there;
// "" for another outbound, or one whose program is there. sing-box starts the program within
// its own start, not when it builds the configuration: the check of the configuration takes the
// outbound, and the start then fails, the router's every rule with it (lab/r34/n/c3tor.sh). The
// source has no server instead, and the other servers and rules run, as a row that cannot go the
// way it names takes none. Only an outbound sing-box builds (Options.CheckOutbound) is left out:
// a build without Tor (podkop-exp) refuses it alone, and the check of the configuration names
// the package that has it, where installing the program would not help.
func (b *builder) torMissing(outbound *object) (program string, why string) {
	if b.options.LookPath == nil {
		return "", ""
	}
	if kind, _ := outbound.get("type"); kind != "tor" {
		return "", ""
	}
	value, _ := outbound.get("executable_path")
	program, _ = value.(string)
	why = "its Tor outbound starts the program " + program + " (executable_path), which this router does not have"
	if program == "" {
		program = "tor"
		why = "its Tor outbound starts the program tor, which this router does not have (the package tor: opkg install tor, or apk add tor)"
	}
	if _, err := b.options.LookPath(program); err == nil || b.refusedAlone(outbound) {
		return "", ""
	}
	return program, why
}

// refusedAlone tells whether sing-box refuses an outbound built alone (Options.CheckOutbound);
// without the check, it is taken.
func (b *builder) refusedAlone(outbound *object) bool {
	return b.options.CheckOutbound != nil && b.options.CheckOutbound(alone(outbound)) != nil
}

// alone is an outbound as it is built alone, without what names other parts of the
// configuration (its detour, its resolver), as JSON.
func alone(outbound *object) []byte {
	copied := cloneObject(outbound)
	copied.remove("detour")
	copied.remove("domain_resolver")
	content, err := json.Marshal(copied)
	if err != nil {
		panic(err)
	}
	return content
}

// interfaceServers is the outbound of a network interface: a direct one bound to its device
// (none: the main route) and given its routing mark. With a domain resolver, the names of
// the connections through it are resolved by a DNS server reached through it.
func (b *builder) interfaceServers(source *model.Source) []sourceServer {
	unusable := func(field string, why string, message ...any) []sourceServer {
		b.leaveSource(source, notice.Notice{Code: notice.InterfaceUnusable, Section: source.Name, Field: field, Args: []string{why}}, message...)
		return nil
	}
	// the tag the outbound gets (addServer claims it for the same owner, numbered when
	// another has the name): the DNS server of the domain resolver goes through it by it
	name := b.claim(b.names.Source(source.Name), "server\x00"+source.Name+"\x000")
	outbound := newObject("type", "direct", "tag", name)
	if source.Interface != "" {
		outbound.set("bind_interface", b.device(source.Interface))
	}
	if source.RoutingMark != "" {
		mark, err := strconv.ParseUint(source.RoutingMark, 0, 32)
		if err != nil {
			return unusable("routing_mark", notice.WhyMark, "its routing mark is not a number")
		}
		// the marks of podkop: what has ProxyMark or RouterMark goes to the transparent proxy by
		// the rules of the routing table, its own connections included
		if mark&(dataplane.ProxyMark|dataplane.RouterMark) != 0 {
			return unusable("routing_mark", notice.WhyMarkOfPodkop, "its routing mark has the bits of podkop's marks (0x100000, 0x400000): its connections would come back into sing-box")
		}
		outbound.set("routing_mark", mark)
	}
	if source.DomainResolverEnabled {
		if source.DomainResolverDNSServer == "" {
			return unusable("domain_resolver_dns_server", notice.WhyResolverEmpty, "its domain resolver has no DNS server")
		}
		resolverTag := name + "-domain-resolver"
		// a resolver given by name has its name resolved as those of the DNS server list
		// (bootstrapServers); one given by address needs nobody
		var bootstrap string
		if host, _, _ := splitServer(source.DomainResolverDNSServer); !model.IsIP(host) {
			bootstrap = tagBootstrapDNSServer
		}
		server, err := dnsServer(source.DomainResolverDNSType, resolverTag, source.DomainResolverDNSServer, bootstrap, name)
		if err != nil {
			return unusable("domain_resolver_dns_server", notice.WhyResolver, "its domain resolver: ", err)
		}
		b.dnsServers = append(b.dnsServers, server)
		outbound.set("domain_resolver", resolverTag)
	}
	return []sourceServer{{name: source.Name, tag: name, outbound: outbound, source: source.Name}}
}

// detoursToCheckCopies sends a detour that names a server no rule takes without check URLs of its
// own through the first of its outbounds for such a rule: the same outbound but the tag. The DNS
// server of an interface's domain resolver goes through the interface by its tag, and the outbound
// JSON of a source may name a server of podkop as its way; when every rule that takes that server
// has check URLs of its own, the tag is no outbound. sing-box's check of the configuration lets
// that through, and its start fails ("outbound detour not found"): at every boot.
func (b *builder) detoursToCheckCopies() {
	if len(b.checkCopies) == 0 {
		return
	}
	present := make(map[string]bool)
	for _, item := range b.outbounds {
		if outbound, isObject := item.(*object); isObject {
			tag, _ := outbound.get("tag")
			if name, isText := tag.(string); isText {
				present[name] = true
			}
		}
	}
	redirect := func(items []any) {
		for _, item := range items {
			entry, isObject := item.(*object)
			if !isObject {
				continue
			}
			detour, _ := entry.get("detour")
			name, _ := detour.(string)
			if name == "" || present[name] {
				continue
			}
			if copied := b.checkCopies[name]; copied != "" {
				entry.set("detour", copied)
			}
		}
	}
	redirect(b.outbounds)
	redirect(b.dnsServers)
}

// isRefused tells whether the connections of a rule are refused because its sources name no
// server now: its outbound is a selector of the block outbound, and the lists are not
// downloaded through it.
func (b *builder) isRefused(section *model.Section) bool {
	return b.refused[section.Name]
}

// sectionRoute is the route rule of a rule from the inbound: to its outbound, or the route
// of a rule whose one row is direct or block.
func (b *builder) sectionRoute(section *model.Section, inbound any) *object {
	switch b.config.Exit(section) {
	case model.ExitBlock:
		return newObject("action", "reject", "inbound", inbound)
	case model.ExitDirect:
		return newObject("action", "route", "inbound", inbound, "outbound", tagDirectOutbound)
	}
	return newObject("action", "route", "inbound", inbound, "outbound", b.ruleOutbound(section.Name))
}

// cloneObject is a deep copy of an object: a server reached directly and through a source is
// two outbounds.
func cloneObject(original *object) *object {
	content, err := indented(original)
	if err != nil {
		panic(err)
	}
	parsed, err := parseValue(content)
	if err != nil {
		panic(err)
	}
	return parsed.(*object)
}
