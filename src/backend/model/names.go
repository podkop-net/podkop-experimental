package model

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// Names are what the rules and the sources are called outside the settings: in the tags of
// their outbounds, and so in the log of sing-box, in YACD, in the Clash API and in global
// check. They are what the page shows, so a label changed on the page reaches all of them
// with the next configuration; the section names stay the keys the rows and the settings
// refer by. A rule is called by its label, otherwise by its section. A source is called by
// its label, otherwise by its kind and contents, never by an address: "Subscription", the
// name after "#" of its one link (or "<scheme> link"), the tag or type of its outbound JSON,
// its interface. A name an earlier rule (or source) has is told apart by the
// section in parentheses: "Germany (src4)".
type Names struct {
	// Rules are the names of the rules, by section.
	Rules map[string]string
	// Sources are the names of the sources, by section.
	Sources map[string]string
}

// Names returns the names of the rules and the sources.
func (c *Config) Names() Names {
	names := Names{Rules: make(map[string]string, len(c.Sections)), Sources: make(map[string]string, len(c.Sources))}
	taken := make(map[string]bool)
	for index := range c.Sections {
		section := &c.Sections[index]
		names.Rules[section.Name] = uniqueName(OneLine(section.Label), section.Name, taken)
	}
	taken = make(map[string]bool)
	for index := range c.Sources {
		source := &c.Sources[index]
		names.Sources[source.Name] = uniqueName(source.autoName(), source.Name, taken)
	}
	return names
}

// Rule is the name of a rule; the section itself for one the settings do not have.
func (n Names) Rule(section string) string {
	if name := n.Rules[section]; name != "" {
		return name
	}
	return section
}

// Source is the name of a source; the section itself for one the settings do not have.
func (n Names) Source(section string) string {
	if name := n.Sources[section]; name != "" {
		return name
	}
	return section
}

// RuleText names a rule in a message: its name, with its section when that differs, so that
// the settings are found by it too.
func (n Names) RuleText(section string) string {
	return withSection(n.Rule(section), section)
}

// SourceText names a source in a message as RuleText names a rule.
func (n Names) SourceText(section string) string {
	return withSection(n.Source(section), section)
}

func withSection(name string, section string) string {
	if name == section || strings.Contains(name, "("+section+")") {
		return name
	}
	return name + " (" + section + ")"
}

// uniqueName is the name, or the section without one; with the section in parentheses when
// taken already, and numbered when even that is.
func uniqueName(name string, section string, taken map[string]bool) string {
	if name == "" {
		name = section
	}
	candidate := name
	if taken[candidate] {
		candidate = name + " (" + section + ")"
	}
	for number := 2; taken[candidate]; number++ {
		candidate = name + " (" + section + ") #" + strconv.Itoa(number)
	}
	taken[candidate] = true
	return candidate
}

// OneLine is a text on one line, its spaces single: a label of the settings as the names are
// made of it, a message for the log or the page.
func OneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// autoName is the label of the source, or a name of its kind and its contents without an
// address (the page shows the host of a source without a label; the tags do not).
func (s *Source) autoName() string {
	if label := OneLine(s.Label); label != "" {
		return label
	}
	// no address: the names are in the tags of the outbounds, which the log, the dashboard and
	// the global check show, and users paste those where anyone reads them
	switch s.Type {
	case "subscription":
		return "Subscription"
	case "links":
		links := s.linkList()
		if len(links) == 1 {
			if name := OneLine(linkName(links[0])); name != "" {
				return name
			}
			if scheme := linkScheme(links[0]); scheme != "" {
				return scheme + " link"
			}
			return "Link"
		}
		if len(links) > 1 {
			return "My servers"
		}
	case "json":
		var outbound map[string]any
		if json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(s.OutboundJSON), "\ufeff")), &outbound) == nil {
			for _, key := range []string{"tag", "type"} {
				if text, isText := outbound[key].(string); isText && OneLine(text) != "" {
					return OneLine(text)
				}
			}
		}
	case "interface":
		if s.Interface != "" {
			return s.Interface
		}
		return "Main route"
	}
	return ""
}

// linkList are the links of the source, a value of several links split as the page splits
// them.
func (s *Source) linkList() []string {
	var links []string
	for _, item := range s.Links {
		links = append(links, strings.Fields(item)...)
	}
	return links
}

// linkName is the name of a link after "#".
func linkName(link string) string {
	at := strings.IndexByte(link, '#')
	if at < 0 {
		return ""
	}
	fragment := link[at+1:]
	if unescaped, err := url.PathUnescape(fragment); err == nil {
		return unescaped
	}
	return fragment
}

// LinkName is the name a link gives its server, for a message or a notice: what stands after "#",
// or the field ps of a VMess link that is a JSON in base64. "" when it has none: the link itself is
// never shown for one.
func LinkName(link string) string {
	if name := OneLine(linkName(link)); name != "" {
		return name
	}
	if linkScheme(link) != "vmess" {
		return ""
	}
	_, text, _ := strings.Cut(link, "://")
	text, _, _ = strings.Cut(text, "#")
	text = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(text, "="))
	content, err := base64.RawStdEncoding.DecodeString(text)
	if err != nil {
		return ""
	}
	var fields struct {
		Name string `json:"ps"`
	}
	if json.Unmarshal(content, &fields) != nil {
		return ""
	}
	return OneLine(fields.Name)
}

// IsWireGuardFile tells the file of a WireGuard or AmneziaWG connection, which people paste where a
// link is asked for. Its line breaks may be gone.
func IsWireGuardFile(text string) bool {
	text = strings.ToLower(text)
	return strings.Contains(text, "[interface]") && (strings.Contains(text, "privatekey") || strings.Contains(text, "[peer]"))
}

func linkScheme(link string) string {
	scheme, _, found := strings.Cut(link, "://")
	if !found {
		return ""
	}
	return strings.ToLower(scheme)
}
