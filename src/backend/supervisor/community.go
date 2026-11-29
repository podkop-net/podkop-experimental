package supervisor

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
	E "github.com/sagernet/sing/common/exceptions"
)

// The names of the community lists of the latest release of allow-domains (lists.Community):
// asked of GitHub when none are kept, when those kept are older than the update interval of the
// lists, when the settings name a list they lack (once an hour at most), and with an update of
// the lists asked for; after a failure, an hour later; kept over a reboot
// (Options.CommunityListsPath). A rule takes them besides the built-in names
// (plan.Options.CommunityLists); the page offers them (ctl community_lists).
//
// The asking goes directly, or through the way that last brought the lists themselves
// (communityRoutes): every other way of the lists' downloader is the group of a rule, and a
// request through an idle group is its first connection, which starts the group's loss checks
// (engine r29: 1 MiB to each of its servers). An asking of a few KB for names is to wake no group
// the lists themselves do not go through (lab/runs/2026-11-29-0824-battery: through the server
// of an idle rule, every minute, on a stand where GitHub answers no direct connection).

const (
	// communityFetchTimeout bounds one asking of the release: the answer is a few KB
	communityFetchTimeout = time.Minute
	// communityMissingRetry is how often a release is asked for again for a list the settings
	// name and the kept release lacks (a newer release may add it)
	communityMissingRetry = time.Hour
	// communityRetry is how long an asking that failed waits for the next one when no settings wait
	// for it: the built-in names are offered meanwhile, and the backoff of a subscription (1 to 10
	// minutes) would ask through the way of the lists that often
	communityRetry = time.Hour
	// communityListsHost is the host the rule sets of the community lists come from (plan
	// urlCommunityLists): the lists' downloader remembers the way that brought them from it
	communityListsHost = "github.com"
)

// communityRuntime is what the supervisor knows of the community lists of the release. All but
// results belong to the goroutine of Run.
type communityRuntime struct {
	options *Options
	// kept is the release last asked for (or read from the file at the start); nil: none
	kept *lists.Community
	// missing is the list the settings name that was neither built in nor of kept, at the last
	// build of the settings
	missing  string
	fetching bool
	failures int
	triedAt  time.Time
	// results are the askings that ended; one at a time is under way (fetching)
	results chan communityResult
}

type communityResult struct {
	community *lists.Community
	err       error
	// told takes the line of the outcome for an update of the lists that waits for it
	told chan<- string
}

func newCommunityRuntime(options *Options) *communityRuntime {
	c := &communityRuntime{options: options, results: make(chan communityResult, 1)}
	if options.CommunityListsPath != "" {
		c.kept = lists.ReadCommunity(options.CommunityListsPath)
	}
	return c
}

// names are the names of the kept release, for the builder.
func (c *communityRuntime) names() []string {
	if c.kept == nil {
		return nil
	}
	return c.kept.Lists
}

// communityDue asks for the release when that is due.
func (s *Supervisor) communityDue(now time.Time) {
	c := s.community
	if c.options.CommunityListsPath == "" || c.fetching {
		return
	}
	if c.failures > 0 {
		retry := communityRetry
		if c.missing != "" {
			// the settings wait for a list the kept names lack and are refused until a release has
			// it: a router restored from a backup whose WAN was not up yet would stay without podkop
			// for the hour (lab/runs/2026-11-29-0824-battery, lists L6). Nothing runs then, or what
			// runs is asked through as the lists go, so the backoff of a subscription wakes no group
			retry = downloadBackoff(c.failures)
		}
		if now.Sub(c.triedAt) < retry {
			return
		}
	}
	interval := 24 * time.Hour
	if s.current != nil && s.current.settings != nil {
		if setting := parseInterval(s.current.settings.Settings.UpdateInterval); setting > 0 {
			interval = setting
		}
	}
	switch {
	case c.kept == nil, now.Sub(c.kept.Fetched) >= interval:
	case c.missing != "" && !slices.Contains(c.kept.Lists, c.missing) && now.Sub(c.triedAt) >= communityMissingRetry:
	default:
		return
	}
	s.fetchCommunity(now)
}

// fetchCommunity asks for the release in a goroutine of its own, the way a subscription is
// downloaded (the ways of the lists, directly first: a blocked GitHub still gives it). It returns
// where the line of its outcome comes (takeCommunity); nil when there is no file for the names
// or an asking is under way.
func (s *Supervisor) fetchCommunity(now time.Time) <-chan string {
	c := s.community
	if c.options.CommunityListsPath == "" || c.fetching {
		return nil
	}
	c.fetching, c.triedAt = true, now
	told := make(chan string, 1)
	download := c.options.Download
	if download == nil {
		download = subscription.Download
	}
	host := hostOf(lists.CommunityReleaseAPI)
	routes, through, together := s.routes(previewProxies, "", communityListsHost)
	routes = communityRoutes(routes)
	way := subscription.DefaultPlan
	way.Together = together
	go func() {
		result := communityResult{told: told}
		defer func() {
			if fault := recover(); fault != nil {
				result.community, result.err = nil, E.New("a fault of the backend: ", fault)
			}
			// the channel has room: one asking at a time
			c.results <- result
		}()
		ctx, cancel := context.WithTimeout(context.Background(), communityFetchTimeout)
		defer cancel()
		answer, tries, err := download(ctx, lists.CommunityReleaseAPI, http.Header{"Accept": {"application/vnd.github+json"}}, routes, way, nil)
		recordTries(through, host, routes, tries)
		if err == nil {
			result.community, err = lists.ParseRelease(answer.Body, time.Now())
		}
		result.err = err
	}()
	return told
}

// communityRoutes are the ways the release is asked through, of the ways of the lists' downloader
// to the host of the lists in its order: directly when that comes first (nothing else brought the
// lists last); else the way that brought them last, then directly.
func communityRoutes(routes []subscription.Route) []subscription.Route {
	if len(routes) == 0 || routes[0].Direct {
		return routes[:min(len(routes), 1)]
	}
	kept := routes[:1:1]
	for _, route := range routes[1:] {
		if route.Direct {
			return append(kept, route)
		}
	}
	return kept
}

// takeCommunity takes the outcome of an asking of the release: the names are kept, and the
// settings are applied again when the release brings the list they lacked.
func (s *Supervisor) takeCommunity(result communityResult) {
	c := s.community
	c.fetching = false
	var line string
	if result.err != nil {
		c.failures++
		line = "community lists: the latest release of allow-domains cannot be asked: " + model.OneLine(result.err.Error())
		if c.kept != nil {
			line += "; the names of " + c.kept.Release + " stay"
		}
		s.log("warn", line)
	} else {
		c.failures = 0
		before := c.kept
		c.kept = result.community
		if err := lists.WriteCommunity(c.options.CommunityListsPath, c.kept); err != nil {
			s.log("warn", "keep the names of the community lists: ", err)
		}
		line = E.New("community lists: ", len(c.kept.Lists), " in the release ", c.kept.Release).Error()
		if changes := communityChanges(before, c.kept); before == nil || changes != "" {
			s.log("info", line, changes)
		}
	}
	if result.told != nil {
		result.told <- line
	}
	if result.err == nil && c.missing != "" && slices.Contains(c.kept.Lists, c.missing) {
		s.log("info", "the release has the list ", c.missing, " the settings name: they are applied again")
		s.Apply()
	}
}

// communityChanges tells the names a release added and those it dropped: "" when none.
func communityChanges(before *lists.Community, after *lists.Community) string {
	if before == nil {
		return ""
	}
	var added, dropped []string
	for _, name := range after.Lists {
		if !slices.Contains(before.Lists, name) {
			added = append(added, name)
		}
	}
	for _, name := range before.Lists {
		if !slices.Contains(after.Lists, name) {
			dropped = append(dropped, name)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "new: "+strings.Join(added, ", "))
	}
	if len(dropped) > 0 {
		parts = append(parts, "no longer there: "+strings.Join(dropped, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}
