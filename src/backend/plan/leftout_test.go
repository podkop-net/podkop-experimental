package plan

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

// buildLeft builds settings whose servers sing-box refuses by refused (the text of a link or an
// outbound JSON, and why).
func buildLeft(t *testing.T, settings string, servers map[string][]SubscriptionServer, refused map[string]Refusal) *Result {
	t.Helper()
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	result, err := Build(config, Facts{}, Options{DecodeLink: decodeInsecureLink, Servers: servers, Refused: func(text string) *Refusal {
		if why, found := refused[text]; found {
			return &why
		}
		return nil
	}})
	require.NoError(t, err)
	return result
}

// decodeInsecureLink is decodeTestLink for links that ask for a certificate not checked
// (insecure=1), and pin one (pin=1).
func decodeInsecureLink(link string) ([]byte, []string, error) {
	content, warnings, err := decodeTestLink(link)
	if err != nil || !strings.Contains(link, "insecure=1") {
		return content, warnings, err
	}
	var outbound map[string]any
	if err = json.Unmarshal(content, &outbound); err != nil {
		return nil, nil, err
	}
	outbound["tls"].(map[string]any)["insecure"] = true
	if strings.Contains(link, "pin=1") {
		outbound["tls"].(map[string]any)["certificate_sha256"] = []string{"00"}
	}
	content, err = json.Marshal(outbound)
	return content, warnings, err
}

func linksSource(name string, links ...string) string {
	text := "\nconfig source '" + name + "'\n\toption label '" + name + "'\n\toption type 'links'\n"
	for _, link := range links {
		text += "\tlist link '" + link + "'\n"
	}
	return text
}

func jsonSource(name string, outbound string) string {
	return "\nconfig source '" + name + "'\n\toption label '" + name + "'\n\toption type 'json'\n\toption outbound_json '" + outbound + "'\n"
}

var notInSlim = Refusal{Reason: "vmess outbound is not included in this build: podkop-exp-full has it", Protocol: "vmess", Full: true}

// One server the engine refuses, or one link that cannot be read, takes nothing with it: the other
// servers of its source keep their tags, the other rules run, and the page is told at the source.
func TestLeftOutServers(t *testing.T) {
	t.Parallel()
	const vmess, good = "vless://u@vmess.example:443#VM", "vless://u@good.example:443#Good"
	settings := linksSource("own", good, "vless://u@bad.example:443#Bad", vmess, "vless://u@last.example:443") +
		"\nconfig source 'prov'\n\toption label 'prov'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n" +
		linksSource("other", "socks5://o.example:1080") +
		ruleText("main", row("server", "own")) + ruleText("sub", row("server", "prov")) + ruleText("calm", row("server", "other"))
	servers := map[string][]SubscriptionServer{"prov": subscriptionList("NL", "DE", "FI")}
	result := buildLeft(t, settings, servers, map[string]Refusal{vmess: notInSlim, servers["prov"][1].Link: notInSlim})
	config, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"own: Good", "own: server 4"}, outbounds["main-urltest-out"].Outbounds, "the places of the links left out stay theirs")
	require.Equal(t, []string{"prov: NL", "prov: FI"}, outbounds["sub-urltest-out"].Outbounds)
	require.Equal(t, []string{"main-out", "sub-out", "calm-out"}, ruleRoutes(config))
	require.Equal(t, []notice.Notice{
		{Code: notice.ServerRefused, Section: "own", Field: "link", Names: []string{"Bad"}, Row: 2, Args: []string{"not a link"}},
		{Code: notice.ServerNotInBuild, Section: "own", Field: "link", Names: []string{"VM"}, Row: 3, Args: []string{"vmess", "full"}},
		{Code: notice.ServerNotInBuild, Section: "prov", Names: []string{"DE"}, Args: []string{"vmess", "full"}},
	}, result.Notices)
	require.Equal(t, []string{
		"the source own: the proxy link 2 Bad is left out: not a link",
		"the source own: the proxy link 3 VM is left out: vmess outbound is not included in this build: podkop-exp-full has it",
		"the source prov: the server prov: DE is left out: vmess outbound is not included in this build: podkop-exp-full has it",
	}, result.Warnings)
}

// A rule left without a server refuses its connections: out directly only by the fallback Directly,
// which the user gave it, and the page says so at the rule.
func TestLeftOutRules(t *testing.T) {
	t.Parallel()
	const vmess = "vless://u@vmess.example:443#VM"
	settings := linksSource("own", vmess) + linksSource("spare", "socks5://s.example:1080") +
		ruleText("alone", row("server", "own")) +
		ruleText("block", row("server", "own"), row("fallback", "block")) +
		ruleText("direct", row("server", "own"), row("fallback", "direct")) +
		ruleText("spared", row("server", "own"), row("fallback", "spare")) +
		ruleText("both", row("server", "own"), row("server", "spare"))
	result := buildLeft(t, settings, nil, map[string]Refusal{vmess: notInSlim})
	config, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"alone-out", "block-out", "direct-out #2", "spared-out", "both-out"}, ruleRoutes(config), "every rule takes its names")
	require.Equal(t, []string{"block"}, outbounds["alone-out"].Outbounds)
	require.Equal(t, []string{"block"}, outbounds["block-urltest-out"].Fallbacks)
	require.Equal(t, []string{"direct-out"}, outbounds["direct-urltest-out"].Fallbacks)
	require.Equal(t, []string{"spare"}, outbounds["spared-urltest-out"].Fallbacks)
	require.Equal(t, []string{"spare"}, outbounds["both-out"].Outbounds)
	require.Equal(t, []notice.Notice{
		{Code: notice.ServerNotInBuild, Section: "own", Field: "link", Names: []string{"VM"}, Row: 1, Args: []string{"vmess", "full"}},
		{Code: notice.RuleLeftRefused, Section: "alone", Field: "servers"},
		{Code: notice.RuleLeftRefused, Section: "block", Field: "servers"},
		{Code: notice.RuleLeftDirect, Section: "direct", Field: "servers"},
		{Code: notice.RuleLeftFallback, Section: "spared", Field: "servers"},
	}, result.Notices, "the source is told once, whatever the rules that have it")
	// "podkop device" tells the same
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	read, err := model.Load(parsed)
	require.NoError(t, err)
	routes, err := BuildDeviceRoutes(read, Facts{}, Options{DecodeLink: decodeTestLink, Refused: func(text string) *Refusal {
		if text == vmess {
			return &notInSlim
		}
		return nil
	}})
	require.NoError(t, err)
	left := make(map[string]notice.Code)
	for _, route := range routes.Routes {
		left[route.Section] = route.Left
	}
	require.Equal(t, map[string]notice.Code{"alone": notice.RuleLeftRefused, "block": notice.RuleLeftRefused, "direct": notice.RuleLeftDirect, "spared": notice.RuleLeftFallback, "both": ""}, left)

	// a rule that waits for its subscription is no news for the apply: the page shows it of the rule
	result = buildLeft(t, "\nconfig source 'prov'\n\toption type 'subscription'\n\toption url 'https://sub.example/x'\n"+ruleText("main", row("server", "prov")), nil, nil)
	require.Empty(t, result.Notices)
	require.Contains(t, strings.Join(result.Warnings, "\n"), "its connections are refused")
}

// An outbound JSON that is none, that the engine refuses, or that has lost its way.
func TestLeftOutJSON(t *testing.T) {
	t.Parallel()
	const vmess = `{"type":"vmess","server":"v.example","server_port":443}`
	hop := jsonSource("hop", `{"type":"socks","server":"h.example","server_port":1080,"detour":"vm"}`)
	settings := jsonSource("vm", vmess) + jsonSource("text", "not json") + jsonSource("list", "[]") + hop +
		// a chain: what leads through what leads through the server left out
		jsonSource("next", `{"type":"socks","server":"n.example","server_port":1080,"detour":"hop"}`) +
		jsonSource("group", `{"type":"selector","outbounds":["vm","fine"],"default":"vm"}`) + linksSource("fine", "socks5://f.example:1080")
	for _, name := range []string{"vm", "text", "list", "hop", "next", "group", "fine"} {
		settings += ruleText("r"+name, row("server", name))
	}
	result := buildLeft(t, settings, nil, map[string]Refusal{vmess: notInSlim})
	_, outbounds := outboundsOf(t, result)
	for _, name := range []string{"vm", "text", "list", "hop", "next"} {
		require.NotContains(t, outbounds, name)
		require.Equal(t, []string{"block"}, outbounds["r"+name+"-out"].Outbounds, name)
		require.Contains(t, result.Notices, notice.Notice{Code: notice.RuleLeftRefused, Section: "r" + name, Field: "servers"})
	}
	require.Equal(t, []string{"fine"}, outbounds["group"].Outbounds, "the group goes on with the others")
	require.Equal(t, "fine", outbounds["group"].Default, "and has another default")
	for _, expected := range []notice.Notice{
		{Code: notice.ServerNotInBuild, Section: "vm", Field: "outbound_json", Names: []string{"vm"}, Args: []string{"vmess", "full"}},
		{Code: notice.OutboundUnreadable, Section: "text", Field: "outbound_json"},
		{Code: notice.OutboundUnreadable, Section: "list", Field: "outbound_json"},
		{Code: notice.ServerThroughLeftOut, Section: "hop", Field: "outbound_json", Names: []string{"hop"}, Args: []string{"vm"}},
		{Code: notice.GroupMembersLeftOut, Section: "group", Field: "outbound_json", Names: []string{"vm"}, Count: 1},
		// a detour that names a source is a "Through": the row of the rule tells it
		{Code: notice.RowThroughUnusable, Section: "rnext", Field: "servers", Names: []string{"hop"}, Args: []string{"left_out"}},
	} {
		require.Contains(t, result.Notices, expected)
	}
	detoursThere(t, result)
}

// A group that lost its server does not send a rule out directly by naming the direct outbound too:
// only the fallback Directly does.
func TestLeftOutGroupWithDirect(t *testing.T) {
	t.Parallel()
	const vmess = `{"type":"vmess","server":"v.example","server_port":443}`
	settings := jsonSource("vm", vmess) + linksSource("fine", "socks5://f.example:1080") + ruleText("calm", row("server", "fine"))
	groups := []struct {
		name, group string
		// what is left of it: nothing when it is left out
		outbounds, fallbacks []string
		byDefault            string
	}{
		{name: "only", group: `{"type":"selector","outbounds":["vm","direct-out"],"default":"vm"}`},
		{name: "last", group: `{"type":"urltest","outbounds":["vm"],"fallbacks":["direct-out"]}`},
		{name: "first", group: `{"type":"selector","outbounds":["direct-out","vm","fine"],"default":"vm"}`, outbounds: []string{"direct-out", "fine"}, byDefault: "fine"},
		{name: "test", group: `{"type":"urltest","outbounds":["vm","fine"],"fallbacks":["direct-out"]}`, outbounds: []string{"fine"}, fallbacks: []string{"direct-out"}},
		// as the user made it: nothing was lost
		{name: "whole", group: `{"type":"selector","outbounds":["direct-out","fine"]}`, outbounds: []string{"direct-out", "fine"}},
	}
	for _, test := range groups {
		settings += jsonSource(test.name, test.group) + ruleText("r"+test.name, row("server", test.name))
	}
	result := buildLeft(t, settings, nil, map[string]Refusal{vmess: notInSlim})
	_, outbounds := outboundsOf(t, result)
	for _, test := range groups {
		if test.outbounds == nil {
			require.NotContains(t, outbounds, test.name)
			require.Equal(t, []string{"block"}, outbounds["r"+test.name+"-out"].Outbounds, test.name)
			require.Contains(t, result.Notices, notice.Notice{Code: notice.ServerThroughLeftOut, Section: test.name, Field: "outbound_json", Names: []string{test.name}, Args: []string{"vm"}})
			continue
		}
		require.Equal(t, test.outbounds, outbounds[test.name].Outbounds, test.name)
		require.Equal(t, test.fallbacks, outbounds[test.name].Fallbacks, test.name)
		require.Equal(t, test.byDefault, outbounds[test.name].Default, test.name)
	}
	detoursThere(t, result)
}

// detoursThere fails when an outbound names one the configuration does not have: sing-box takes
// that and fails as it starts.
func detoursThere(t *testing.T, result *Result) {
	t.Helper()
	_, outbounds := outboundsOf(t, result)
	for tag, outbound := range outbounds {
		for _, name := range append(append([]string{outbound.Detour}, outbound.Outbounds...), outbound.Fallbacks...) {
			if name != "" {
				require.Contains(t, outbounds, name, "%s names it", tag)
			}
		}
	}
}

// A password with a "#" in it: what stands after it is no name to write into the log.
func TestLeftOutLogName(t *testing.T) {
	t.Parallel()
	const link = "trojan://pa#ssword@host.example:443#NL"
	result := buildLeft(t, linksSource("own", link, "socks5://f.example:1080")+ruleText("main", row("server", "own")), nil, map[string]Refusal{link: {Reason: "missing server port"}})
	require.Len(t, result.Notices, 1)
	require.Len(t, result.Warnings, 1)
	require.Contains(t, result.Warnings[0], "the source own: the proxy link 1 … is left out")
	require.NotContains(t, result.Warnings[0], "ssword")
}

// What people paste where a link belongs, and what is not told as a broken link then: a WireGuard
// file (each word of it a row, or the whole one), a key of AmneziaVPN.
func TestLeftOutPasted(t *testing.T) {
	t.Parallel()
	file := "[Interface] PrivateKey = SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB+ed4eEE7YnRc= Address = 10.0.0.2/32 [Peer] PublicKey = SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB+ed4eEE7YnRc= Endpoint = a.example:51820"
	decode := func(link string) ([]byte, []string, error) {
		if !strings.Contains(link, "://") || strings.HasPrefix(link, "vpn://") {
			return nil, nil, fmt.Errorf("unsupported link type: %s", link)
		}
		return decodeTestLink(link)
	}
	build := func(settings string) *Result {
		parsed, err := uci.Parse([]byte(exitHead + settings + ruleText("main", row("server", "own"))))
		require.NoError(t, err)
		config, err := model.Load(parsed)
		require.NoError(t, err)
		result, err := Build(config, Facts{}, Options{DecodeLink: decode})
		require.NoError(t, err)
		return result
	}
	for _, links := range [][]string{{file}, strings.Fields(file)} {
		result := build(linksSource("own", links...))
		require.Equal(t, []notice.Notice{{Code: notice.WireGuardFile, Section: "own", Field: "link"}, {Code: notice.RuleLeftRefused, Section: "main", Field: "servers"}}, result.Notices)
		require.NotContains(t, strings.Join(result.Warnings, "\n"), "SbVKOEMj", "the key is not in the log")
	}
	result := build(linksSource("own", "vpn://AAAAAAAAAAAAA", "socks5://f.example:1080#F"))
	require.Equal(t, []notice.Notice{{Code: notice.AmneziaKey, Section: "own", Field: "link", Row: 1}}, result.Notices)
	require.NotContains(t, strings.Join(result.Warnings, "\n"), "AAAA")
}

// A link that asks for a certificate not checked says so, once a source, whether or not it is used
// twice; one whose server is proved another way does not.
func TestLeftOutVerification(t *testing.T) {
	t.Parallel()
	settings := linksSource("own", "trojan://u@a.example:443?security=tls&insecure=1#A", "trojan://u@b.example:443?security=tls#B",
		"trojan://u@c.example:443?security=tls&insecure=1#C", "trojan://u@d.example:443?security=tls&insecure=1&pin=1#D", "vless://u@e.example:443?security=reality&insecure=1#E") +
		ruleText("main", row("server", "own")) + ruleText("too", row("server", "own"))
	result := buildLeft(t, settings, nil, nil)
	require.Equal(t, []notice.Notice{{Code: notice.TLSNotVerified, Section: "own", Field: "link", Names: []string{"A", "C"}, Count: 2}}, result.Notices)
	require.Len(t, result.Warnings, 1)
}

// Five hundred bad links: the log has a line of the first ten and the number of the rest, the
// result a bounded report.
func TestLeftOutMany(t *testing.T) {
	t.Parallel()
	links := []string{"socks5://f.example:1080#Fine"}
	for number := range 500 {
		links = append(links, fmt.Sprintf("vless://u@bad.example:443#Server%%20number%%20%d", number))
	}
	result := buildLeft(t, linksSource("own", links...)+ruleText("main", row("server", "own")), nil, nil)
	require.Len(t, result.Warnings, linesOfSource+1)
	require.Equal(t, "the source own: 490 more of its servers are left out", result.Warnings[linesOfSource])
	require.Len(t, result.Notices, 500)
	items, more := notice.Report(result.Notices)
	require.Zero(t, more)
	require.Equal(t, []notice.Item{{Code: notice.ServerRefused, Section: "own", Field: "link", Names: []string{"Server number 0", "Server number 1", "Server number 2"},
		Rows: []int{2, 3, 4}, Count: 500, Args: []string{"not a link"}}}, items)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"own: Fine"}, outbounds["main-out"].Outbounds)
}

// The domains of a user's own list as people write and paste them.
func TestUserDomainsCleaned(t *testing.T) {
	t.Parallel()
	const dynamic = "\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'main.example'\n"
	built := func(list string) (*Result, []string) {
		t.Helper()
		result := buildLeft(t, linksSource("own", "socks5://f.example:1080")+strings.Replace(ruleText("main", row("server", "own")), dynamic, list, 1), nil, nil)
		var file struct {
			Rules []struct {
				Suffixes []string `json:"domain_suffix"`
			} `json:"rules"`
		}
		for path, content := range result.Files {
			if strings.HasSuffix(path, "main-user-domains-ruleset.json") {
				require.NoError(t, json.Unmarshal(content, &file))
			}
		}
		require.NotEmpty(t, file.Rules)
		return result, file.Rules[0].Suffixes
	}
	result, suffixes := built("\toption user_domain_list_type 'text'\n\toption user_domains_text 'Example.COM, https://Video.Example/watch?v=1 // a comment\n*.wild.example shop.example:8443/x\n// https://off.example\nhttps://last.example // too\nvless://u@a.example:443 bad!name'\n")
	require.Equal(t, []string{"example.com", "video.example", "wild.example", "shop.example", "last.example"}, suffixes)
	require.Equal(t, []notice.Notice{{Code: notice.DomainsLeftOut, Section: "main", Field: "user_domains_text", Names: []string{"vless://u@a.example:443", "bad!name"}, Count: 2}}, result.Notices)
	items, _ := notice.Report(result.Notices)
	require.Equal(t, []string{"vless://…", "bad!name"}, items[0].Names, "a link pasted among the domains is not shown")

	// a heading of a list written by hand with the wrong sign of a comment: its words are left out, as before
	// 0.8.29, and do not send every name of .net through the rule
	result, suffixes = built("\toption user_domain_list_type 'text'\n\toption user_domains_text '# Google NET\nmain.example ru'\n")
	require.Equal(t, []string{"main.example", "ru"}, suffixes)
	require.Equal(t, []notice.Notice{{Code: notice.DomainsLeftOut, Section: "main", Field: "user_domains_text", Names: []string{"#", "Google", "NET"}, Count: 3}}, result.Notices)

	// in a list of entries the two slashes of an address, or a comment, took every entry after them
	// with them, and the log told of "https:" alone
	result, suffixes = built("\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'https://one.example/x'\n\tlist user_domains '// off.example'\n\tlist user_domains 'two.example // why'\n\tlist user_domains 'three.example'\n")
	require.Equal(t, []string{"one.example", "two.example", "three.example"}, suffixes)
	require.Empty(t, result.Notices)
}

// Every place of the planner that warns decides whether the page is told (tell) or the log alone
// (logOnly): nothing adds to the warnings past them.
func TestWarningsDecide(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	tells, logs := 0, 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		require.NoError(t, err)
		for _, declaration := range parsed.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.CallExpr:
					if selector, isSelector := node.Fun.(*ast.SelectorExpr); isSelector {
						switch selector.Sel.Name {
						case "tell", "tellLeftOut", "leaveOut", "leaveSource":
							tells++
						case "logOnly":
							logs++
						case "warnedOf":
							require.Contains(t, []string{"tell", "logOnly"}, function.Name.Name, entry.Name())
						}
					}
				case *ast.AssignStmt:
					for _, target := range node.Lhs {
						if selector, isSelector := target.(*ast.SelectorExpr); isSelector && slices.Contains([]string{"warnings", "Warnings"}, selector.Sel.Name) {
							require.Equal(t, "warnedOf", function.Name.Name, entry.Name())
						}
					}
				}
				return true
			})
		}
	}
	t.Logf("%d places tell the page, %d the log alone", tells, logs)
	require.Greater(t, tells, 40)
}
