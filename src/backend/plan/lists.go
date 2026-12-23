package plan

import (
	neturl "net/url"
	pathpkg "path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
)

func ruleSetTag(section string, name string, kind string) string {
	return section + "-" + name + "-" + kind + "-ruleset"
}

// buildSectionLists makes the rule sets of a section and the route rule they belong to.
func (b *builder) buildSectionLists(section *model.Section) error {
	if !b.routes(section) {
		return nil
	}
	community := b.communityListURLs(section)
	others := *section
	others.CommunityLists = nil
	if len(community) == 0 && !others.HasEnabledLists() {
		// no list, or only community lists that are all left out (a route rule without a list
		// would take every connection). A rule may carry no more than BitTorrent (servers
		// without a data cap): it has route rules of its own (addBitTorrentRoutes)
		if b.onlyByLists(section) {
			b.takesNothing[section.Name] = TakesNoList
			b.tell(notice.Notice{Code: notice.RuleNoList, Section: section.Name}, "rule ", b.names.RuleText(section.Name), " has no list: no route rule for it")
		}
		return nil
	}
	devices := b.devicesOf[section.Name]
	device := &DeviceRoute{Kind: RouteLists, Section: section.Name, Exit: b.config.Exit(section), Left: b.leftRules[section.Name], Limited: devices.Limited, Devices: devices.Devices}
	if devices.Limited && len(devices.Devices) == 0 {
		// only for devices, and none is named (readDevices told it): the rule takes nothing, for
		// any device, and its names are not answered from FakeIP. Its place is kept for
		// DeviceRoutes, with no route rule.
		b.routeRules = append(b.routeRules, &rule{device: device})
		if b.onlyByLists(section) {
			b.takesNothing[section.Name] = TakesNoDevice
		}
		return nil
	}
	target := b.addRouteRule("section "+section.Name, b.sectionRoute(section, b.proxyInbounds()))
	target.device = device
	if devices.Limited {
		// the source group of the rule: sing-box matches it with the rule sets of the lists, a set
		// of one rule merged with it, one of several rules once it matched (devices.go)
		target.fields.set("source_ip_cidr", stringsToAny(model.Texts(devices.Devices)))
	}

	for _, list := range community {
		tag := ruleSetTag(section.Name, list.name, "community")
		b.addRemoteRuleSet(tag, "binary", list.url)
		patch(target.fields, "rule_set", argument(tag))
		b.listNames(section, tag)
	}
	if section.UserDomainListType != "disabled" {
		file := b.addSourceRuleSet(section, "user", "domains", target)
		var items string
		field := "user_domains"
		switch section.UserDomainListType {
		case "dynamic":
			items = section.UserDomains
		case "text":
			items, field = section.UserDomainsText, "user_domains_text"
		}
		var dropped leftOut
		patchRuleSetFile(file, "domain_suffix", parseItems(items, model.CleanDomain, model.IsDomainSuffix, &dropped))
		b.tellLeftOut(notice.Notice{Code: notice.DomainsLeftOut, Section: section.Name, Field: field}, dropped, "no domain", "rule ", b.names.RuleText(section.Name), ", the user domain list")
	}
	if section.UserSubnetListType != "disabled" {
		file := b.addSourceRuleSet(section, "user", "subnets", target)
		var items string
		field := "user_subnets"
		switch section.UserSubnetListType {
		case "dynamic":
			items = section.UserSubnets
		case "text":
			items, field = section.UserSubnetsText, "user_subnets_text"
		}
		var dropped leftOut
		patchRuleSetFile(file, "ip_cidr", parseItems(items, nil, isSubnet, &dropped))
		b.tellLeftOut(notice.Notice{Code: notice.SubnetsLeftOut, Section: section.Name, Field: field}, dropped, "no subnet", "rule ", b.names.RuleText(section.Name), ", the user subnet list")
	}
	b.addLocalLists(section, "domains", target)
	b.addLocalLists(section, "subnets", target)
	b.addRemoteLists(section, "domains", target)
	b.addRemoteLists(section, "subnets", target)

	if section.ResolveRealIPForRouting {
		// before the rule of the section, with the rule sets it has by now: names of the
		// lists are resolved, and the rule is then matched by the address as well
		ruleSet, found := target.fields.get("rule_set")
		if !found {
			ruleSet = []any{}
		}
		resolve := &rule{fields: newObject("action", "resolve", "rule_set", ruleSet, "server", tagDNSServer)}
		if devices.Limited {
			// the names of the other devices are not resolved for a rule that does not take them
			resolve.fields.set("source_ip_cidr", stringsToAny(model.Texts(devices.Devices)))
		}
		for index, entry := range b.routeRules {
			if entry == target {
				b.routeRules = append(b.routeRules[:index], append([]*rule{resolve}, b.routeRules[index:]...)...)
				break
			}
		}
	}
	return nil
}

// CommunityRelease tells whether url is that of the rule set of the community list name, and the
// release it is taken from: "" for the latest.
func CommunityRelease(url string, name string) (string, bool) {
	if url == urlCommunityLists+"/"+name+".srs" {
		return "", true
	}
	release, found := strings.CutPrefix(url, urlCommunityRelease+"/")
	if !found {
		return "", false
	}
	release, found = strings.CutSuffix(release, "/"+name+".srs")
	if !found || release == "" || strings.Contains(release, "/") {
		return "", false
	}
	return release, true
}

// communityList is a community list a rule takes and the URL of its rule set.
type communityList struct {
	name string
	url  string
}

// communityListURLs are the community lists of a rule and where each comes from: the latest
// release of allow-domains when it has the list (the names the backend keeps of it; before it
// was asked, those built in); else the last release the backend saw with it, with a warning
// (lists.Gone); else none, and the list is left off the rule with a warning while the rest of
// the settings run, until a release brings it (Result.MissingCommunityLists). The shell backend
// and 0.8.24 refused the whole settings for a name of no list: a release that dropped a list
// stopped podkop on every router whose rule had it, at its next apply or boot.
func (b *builder) communityListURLs(section *model.Section) []communityList {
	var taken []communityList
	released := b.options.CommunityLists
	for _, name := range section.CommunityLists {
		if slices.Contains(released, name) || (len(released) == 0 && slices.Contains(communityLists, name)) {
			taken = append(taken, communityList{name: name, url: urlCommunityLists + "/" + name + ".srs"})
			continue
		}
		rule := b.names.RuleText(section.Name)
		about := notice.Notice{Section: section.Name, Field: "community_lists", Names: []string{name}}
		index := slices.IndexFunc(b.options.GoneCommunityLists, func(gone GoneCommunityList) bool { return gone.Name == name })
		if index < 0 {
			about.Code = notice.CommunityListGone
			b.tell(about, "rule ", rule, ": no release of allow-domains the backend knows has a community list named \"", name, "\": it is left out of the rule")
			if !slices.Contains(b.missingCommunity, name) {
				b.missingCommunity = append(b.missingCommunity, name)
			}
			continue
		}
		gone := b.options.GoneCommunityLists[index]
		about.Code, about.Args = notice.CommunityListOld, []string{gone.Release}
		b.tell(about, "rule ", rule, ": the community list ", name, " is not in the releases of allow-domains since ", gone.Dropped,
			": the rule takes it as release ", gone.Release, " had it; choose another list")
		taken = append(taken, communityList{name: name, url: urlCommunityRelease + "/" + gone.Release + "/" + name + ".srs"})
	}
	return taken
}

// isSubnet tells whether an item of a user subnet list is an address or a subnet: IPv4 or
// IPv6. sing-box matches both; the firewall sends the IPv6 ones to sing-box while IPv6 goes
// through podkop (model.IPv6Podkop), and past it otherwise.
func isSubnet(text string) bool {
	return model.IsIP(text) || model.IsCIDR(text)
}

// addRemoteRuleSet names a rule set sing-box downloads. It downloads with the HTTP
// client of the lists (see listsClients), not with download_detour, which sing-box
// 1.14 deprecates and 1.16 removes, and not with the implicit default client either.
func (b *builder) addRemoteRuleSet(tag string, format string, url string) {
	ruleSet := newObject("type", "remote", "tag", tag, "format", format, "url", url)
	ruleSet.set("update_interval", b.config.Settings.UpdateInterval)
	b.ruleSets = append(b.ruleSets, ruleSet)
}

// listsHTTPClients are the HTTP clients the remote rule sets download with (listsClients): the
// rules with servers in the settings, those refused now too (their outbound blocks, and the
// downloader passes it at once), so that the ways do not change with the lists of the
// subscriptions and a new list is taken while sing-box runs.
func (b *builder) listsHTTPClients() []any {
	return listsClients(b.config, b.config.HasOutbound)
}

// listsClients are the HTTP clients of the remote rule sets: "lists", whose outbounds are the ways
// the downloader of the engine takes (http_client.outbounds, engine r26): directly first, then
// every rule with servers, in the order of the settings, each as the outbound of the rule (its
// selector: the server it uses now). The downloader orders them for each host by what it found,
// and passes by those that go through a server the user keeps off the downloads (NoDownloads,
// given to the engine while it runs, not written here); the backend downloads the subscriptions
// and the mask lists through the same ways. The tags of the rules do not change with their
// servers: a new list of a subscription is taken while sing-box runs (hot.go). usable tells a
// rule whose servers may carry them.
func listsClients(config *model.Config, usable func(*model.Section) bool) []any {
	ways := []string{tagDirectOutbound}
	for index := range config.Sections {
		section := &config.Sections[index]
		if !usable(section) {
			continue
		}
		if tag := RuleOutbound(config, section.Name); !slices.Contains(ways, tag) {
			ways = append(ways, tag)
		}
	}
	return []any{newObject("tag", tagListsHTTPClient, "outbounds", stringsToAny(ways))}
}

// NoDownloads are the tags of the outbounds the lists and the subscriptions must not go through:
// the servers of the sources the settings keep off the downloads (skip_downloads), the servers
// reached through one of them (the way of a row), and those a treatment connects through one of
// them (a detour cure, by the key the build takes it by: the stable identity and the way). They
// change with the lists of the subscriptions, so the supervisor gives them to the engine as it
// starts or swaps a configuration (engine.ExcludeDownloads) instead of writing them into it.
func NoDownloads(config *model.Config, tags Tags) []string {
	skipped := func(name string) bool {
		source := config.Source(name)
		return source != nil && source.SkipDownloads
	}
	detourSkipped := func(of TagOf) bool {
		if of.StableHash == "" {
			return false
		}
		cure := config.Cure(of.StableHash, of.Via, of.BeforeHash)
		return cure != nil && cure.Kind == model.CureDetour && skipped(cure.Through)
	}
	var result []string
	for tag, of := range tags.Outbounds {
		if (of.Source != "" && skipped(of.Source)) || (of.Via != "" && skipped(of.Via)) || detourSkipped(of) {
			result = append(result, tag)
		}
	}
	sort.Strings(result)
	return result
}

// addSourceRuleSet makes a rule-set file the backend fills itself, names it in the
// configuration and in the rule of the section, and, for names, in the FakeIP rule. A
// section has one such file of a kind; asked again, it returns the file there is.
func (b *builder) addSourceRuleSet(section *model.Section, name string, kind string, target *rule) *object {
	tag := ruleSetTag(section.Name, name, kind)
	path := b.options.RuleSetDir + "/" + tag + ".json"
	if file, exists := b.files[path]; exists {
		return file
	}
	file := newObject("version", versionSourceRuleSet, "rules", []any{})
	b.files[path] = file
	b.fileOrder = append(b.fileOrder, path)
	b.ruleSets = append(b.ruleSets, newObject("type", "local", "tag", tag, "format", "source", "path", path))
	patch(target.fields, "rule_set", argument(tag))
	if kind == "domains" {
		b.listNames(section, tag)
	}
	return file
}

// A list the user gave, by URL or by the path of a file, is a rule set of sing-box: a rule
// set file (.json, .srs) of its format, any other a list written as plain text (format
// text, common/ruletext). The extension is the one of the path, whatever its case; the
// query of a URL does not count.
func listFormat(location string) string {
	if parsed, err := neturl.Parse(location); err == nil && parsed.Scheme != "" {
		location = parsed.Path
	}
	switch strings.ToLower(pathpkg.Ext(location)) {
	case ".json":
		return "source"
	case ".srs":
		return "binary"
	}
	return "text"
}

// listName is the part of the file name of a list before its first dot; "list" when the
// location names no file.
func listName(location string) string {
	if parsed, err := neturl.Parse(location); err == nil && parsed.Scheme != "" {
		location = parsed.Path
	}
	fileName := location[strings.LastIndexByte(location, '/')+1:]
	name, _, _ := strings.Cut(fileName, ".")
	if name == "" {
		return "list"
	}
	return name
}

// listEntry is the rule set of one list the user gave.
type listEntry struct {
	location string
	format   string
	tag      string
}

// listEntries names the rule sets of lists of a section and kind, in their order: by the
// name of the file, with "text" for lists written as text (their rule sets come together,
// see addRemoteLists) and "local" for files of the router, and by a number when two lists
// of one sort have one name.
func listEntries(section string, kind string, locations []string, local bool) []listEntry {
	entries := make([]listEntry, len(locations))
	taken := make(map[string]bool)
	for index, location := range locations {
		format := listFormat(location)
		group := "remote-" + kind
		switch {
		case local:
			group = "local-" + kind
		case format == "text":
			group = "text-" + kind
		}
		base := listName(location)
		name := base
		for number := 2; taken[group+" "+name]; number++ {
			name = base + "-" + strconv.Itoa(number)
		}
		taken[group+" "+name] = true
		entries[index] = listEntry{location: location, format: format, tag: ruleSetTag(section, name, group)}
	}
	return entries
}

// remoteLocations and localLocations are the lists of a kind of a section.
func remoteLocations(section *model.Section, kind string) []string {
	if kind == "subnets" {
		return section.RemoteSubnetLists
	}
	return section.RemoteDomainLists
}

func localLocations(section *model.Section, kind string) []string {
	if kind == "subnets" {
		return section.LocalSubnetLists
	}
	return section.LocalDomainLists
}

// remoteOrder is the order the rule sets of the remote lists of a section and kind come
// in: each rule set file where it is, the lists written as text together, where the first
// of them is.
func remoteOrder(entries []listEntry) []listEntry {
	var ordered []listEntry
	textAdded := false
	for _, entry := range entries {
		if entry.format != "text" {
			ordered = append(ordered, entry)
			continue
		}
		if textAdded {
			continue
		}
		textAdded = true
		for _, text := range entries {
			if text.format == "text" {
				ordered = append(ordered, text)
			}
		}
	}
	return ordered
}

// addRemoteLists names the lists of a section and kind the user gave by URL; sing-box
// downloads every one of them.
func (b *builder) addRemoteLists(section *model.Section, kind string, target *rule) {
	for _, entry := range remoteOrder(listEntries(section.Name, kind, remoteLocations(section, kind), false)) {
		b.addRemoteRuleSet(entry.tag, entry.format, entry.location)
		b.refer(section, target, kind, entry.tag)
	}
}

// addLocalLists names the lists of a section and kind that are files of the router:
// sing-box reads each and reads it again when it changes. A file sing-box cannot read
// would stop the whole configuration: it is told in the log and stands as an empty rule
// set file of the backend until the settings are applied again.
func (b *builder) addLocalLists(section *model.Section, kind string, target *rule) {
	for _, entry := range listEntries(section.Name, kind, localLocations(section, kind), true) {
		about := notice.Notice{Code: notice.LocalListUnreadable, Section: section.Name, Field: "local_" + strings.TrimSuffix(kind, "s") + "_lists", Names: []string{entry.location}}
		if problem, why := b.checkLocalList(entry, about); problem != "" {
			about.Args = []string{why}
			b.tell(about, "local list ", entry.location, " ", problem, ": it is left empty until the settings are applied again")
			b.addEmptyRuleSet(entry.tag)
		} else {
			b.ruleSets = append(b.ruleSets, newObject("type", "local", "tag", entry.tag, "format", entry.format, "path", b.localPath(entry.location)))
		}
		b.refer(section, target, kind, entry.tag)
	}
}

// checkLocalList tells what is wrong with a local list for sing-box, for the log and as a word
// (notice.WhyMissing, WhyUnreadable), nothing when sing-box takes it; the lines a text list leaves
// out are told here, as what about is of.
func (b *builder) checkLocalList(entry listEntry, about notice.Notice) (problem string, why string) {
	content, err := b.options.ReadFile(entry.location)
	if err != nil {
		return "is not found", notice.WhyMissing
	}
	if b.options.CheckList == nil {
		return "", ""
	}
	skipped, first, err := b.options.CheckList(entry.format, content)
	if err != nil {
		return "cannot be read as a list (" + err.Error() + ")", notice.WhyUnreadable
	}
	if skipped > 0 {
		what := "neither a domain nor an IP CIDR"
		about.Code, about.Args = notice.LocalListItemsLeftOut, []string{first}
		b.tellLeftOut(about, leftOut{count: skipped, first: first}, what, "local list ", entry.location)
	}
	return "", ""
}

func (b *builder) localPath(path string) string {
	if b.options.LocalPath == nil {
		return path
	}
	return b.options.LocalPath(path)
}

// addEmptyRuleSet names a rule set file of the backend with no rule in it.
func (b *builder) addEmptyRuleSet(tag string) {
	path := b.options.RuleSetDir + "/" + tag + ".json"
	b.files[path] = newObject("version", versionSourceRuleSet, "rules", []any{})
	b.fileOrder = append(b.fileOrder, path)
	b.ruleSets = append(b.ruleSets, newObject("type", "local", "tag", tag, "format", "source", "path", path))
}

// listNames names a rule set of names of a rule in the DNS rules of the lists (buildDNS):
// FakeIP answers the address questions of its names, the rule of the other types the rest
// (otherTypes).
func (b *builder) listNames(section *model.Section, tag string) {
	patch(b.fakeIPRule.fields, "rule_set", argument(tag))
	if entry := b.otherTypes(section); entry != nil {
		patch(entry.fields, "rule_set", argument(tag))
	}
}

// refer names a rule set in the rule of the section and, for names, in the DNS rules of the lists.
func (b *builder) refer(section *model.Section, target *rule, kind string, tag string) {
	patch(target.fields, "rule_set", argument(tag))
	if kind == "domains" {
		b.listNames(section, tag)
	}
}

// leftOut counts what a list has that is no item, and keeps the first of it, and the first few for
// the page.
type leftOut struct {
	count int
	first string
	names []string
}

func (l *leftOut) add(item string) {
	if l == nil {
		return
	}
	if l.count == 0 {
		l.first = item
	}
	if len(l.names) < 3 {
		l.names = append(l.names, item)
	}
	l.count++
}

// tellLeftOut tells what a list had that is no item and was left out: a typo otherwise only shows
// as a name that does not go where it should. about is the notice of it but for the items, what is
// what the items are not (no domain, no subnet), list which list it is.
func (b *builder) tellLeftOut(about notice.Notice, dropped leftOut, what string, list ...any) {
	if dropped.count == 0 {
		return
	}
	about.Count = dropped.count
	if about.Names == nil {
		about.Names = dropped.names
	}
	first := dropped.first
	if len(first) > 64 {
		first = first[:64] + "…"
	}
	b.tell(about, append(list, ": ", dropped.count, " item(s) are ", what, " and are left out, the first: ", strconv.Quote(first))...)
}

// parseItems takes the items of a list written as text: comments from "//" to the end of
// a line (but not the two slashes of an address: "https://"), items separated by commas, spaces and
// line ends. clean, when set, makes an item of what a person pastes for one. What is no item is left
// out and counted in dropped, as it was written.
func parseItems(text string, clean func(string) string, valid func(string) bool, dropped *leftOut) []string {
	items := []string{}
	for _, line := range strings.Split(text, "\n") {
		for from := 0; ; {
			comment := strings.Index(line[from:], "//")
			if comment < 0 {
				break
			}
			if comment += from; comment == 0 || line[comment-1] != ':' {
				line = line[:comment]
				break
			}
			from = comment + len("//")
		}
		for _, item := range strings.FieldsFunc(line, func(character rune) bool { return character == ',' || character == ' ' }) {
			item = trimSpace(item)
			if item == "" {
				continue
			}
			cleaned := item
			if clean != nil {
				cleaned = clean(item)
			}
			if valid(cleaned) {
				items = append(items, cleaned)
			} else {
				dropped.add(item)
			}
		}
	}
	return items
}

// trimSpace removes what the shell backend's [[:space:]] removes at both ends.
func trimSpace(text string) string {
	return strings.Trim(text, " \t\n\v\f\r")
}

// patchRuleSetFile adds items to the rule of a rule-set file that has the key, or makes
// the rule.
//
// A list with no item (an enabled list left empty, or of items that are all left out) adds no
// rule: a file without a rule matches nothing. A rule of an empty list ({"domain_suffix": []}) is
// a rule without items, which matches every connection and every name where sing-box keeps it;
// it drops it as it reads a file today (the empty values of a rule set are left out), and the file
// does not depend on that.
func patchRuleSetFile(file *object, key string, items []string) {
	if len(items) == 0 {
		return
	}
	rules, _ := file.get("rules")
	list := rules.([]any)
	for _, entry := range list {
		fields := entry.(*object)
		current, found := fields.get(key)
		if !found {
			continue
		}
		merged := append(append([]string{}, anyToStrings(current.([]any))...), items...)
		sort.Strings(merged)
		unique := merged[:0]
		for index, item := range merged {
			if index == 0 || item != merged[index-1] {
				unique = append(unique, item)
			}
		}
		fields.set(key, stringsToAny(unique))
		return
	}
	file.set("rules", append(list, newObject(key, stringsToAny(items))))
}

func anyToStrings(items []any) []string {
	result := make([]string, len(items))
	for index, item := range items {
		result[index] = item.(string)
	}
	return result
}
