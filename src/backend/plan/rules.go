package plan

import "github.com/podkop-net/podkop-experimental/src/backend/model"

// What the configuration makes of each rule, for the state of the rules (supervisor/rules.go): the
// servers its URL test chooses among, its fallbacks in their order, and whether it takes any
// traffic at all. All of it is known here and nowhere else: a rule may name a source that is not
// filled, a list no release has, a device that is none.

// RuleExit is what a rule that is on goes through.
type RuleExit struct {
	// Section is the section of the rule, Name its name, Exit what model.Config.Exit says of it.
	Section string
	Name    string
	Exit    string
	// Takes tells that the rule takes no traffic, and why (TakesNoList, TakesNoDevice); "" when it
	// takes some, or goes nowhere yet (model.ExitNone).
	Takes string
	// Servers are the tags of the servers of its own, Tiers its fallbacks in their order; none for
	// a rule that does not go through servers.
	Servers []string
	Tiers   []RuleTier
}

// Why a rule takes nothing.
const (
	// TakesNoList: it has no list, no device routed whole, no mixed proxy, and BitTorrent does not
	// go through it: there is no route rule for it.
	TakesNoList = "no_list"
	// TakesNoDevice: it is only for devices, and none of those named is one.
	TakesNoDevice = "no_device"
)

// RuleTier is a fallback of a rule: its outbound in the URL test, and the servers of that, one or
// more; none for direct and block (KindOf).
type RuleTier struct {
	Tag     string
	Servers []string
}

// What an outbound is for the state of a rule (KindOf).
const (
	KindServer = "server"
	KindDirect = "direct"
	KindBlock  = "block"
)

// KindOf tells what the outbound of a tag is, by what the tags say of it: the direct outbound (the
// shared one, or a rule's own for its row Directly), block, or a server. An interface is a server:
// its source is one of the settings.
func (t Tags) KindOf(tag string) string {
	switch {
	case tag == tagDirectOutbound || t.Outbounds[tag].Source == model.SourceDirect:
		return KindDirect
	case tag == tagBlockOutbound:
		return KindBlock
	}
	return KindServer
}

// ruleExits is Result.Rules: the rules that are on, in the order of the settings.
func (b *builder) ruleExits() []RuleExit {
	var exits []RuleExit
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		if !section.Enabled {
			continue
		}
		exit := b.exits[section.Name]
		exit.Section, exit.Name = section.Name, b.names.Rule(section.Name)
		exit.Exit, exit.Takes = b.config.Exit(section), b.takesNothing[section.Name]
		exits = append(exits, exit)
	}
	return exits
}

// onlyByLists tells a rule that no other way brings traffic to than its lists: no device routed
// whole goes through it, no mixed proxy is its, and BitTorrent does not go through it.
func (b *builder) onlyByLists(section *model.Section) bool {
	return len(section.FullyRoutedIPs) == 0 && !section.MixedProxyEnabled && b.bitTorrentSection != section
}

// udpThrough is Result.UDPThrough. Shadowsocks and SOCKS send UDP as packets of their own: through
// an outbound that carries only TCP (ShadowTLS, an HTTP proxy) they do not get, though the TCP of
// the server does. UDP over TCP and multiplex put it into a TCP connection.
func (b *builder) udpThrough() map[string]string {
	through := make(map[string]string)
	enabled := func(outbound *object, key string) bool {
		switch value, _ := outbound.get(key); value := value.(type) {
		case bool:
			return value
		case *object:
			on, _ := value.get("enabled")
			return on == true
		}
		return false
	}
	for _, entry := range b.outbounds {
		outbound, isObject := entry.(*object)
		if !isObject {
			continue
		}
		kind, _ := outbound.get("type")
		if kind != "shadowsocks" && kind != "socks" || enabled(outbound, "udp_over_tcp") || enabled(outbound, "multiplex") {
			continue
		}
		detour, _ := outbound.get("detour")
		tag, _ := outbound.get("tag")
		if detour, isText := detour.(string); isText && detour != "" {
			if tag, isText := tag.(string); isText {
				through[tag] = detour
			}
		}
	}
	return through
}
