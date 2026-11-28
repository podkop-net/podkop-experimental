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
// the lists asked for; kept over a reboot (Options.CommunityListsPath). A rule takes them besides
// the built-in names (plan.Options.CommunityLists); the page offers them (ctl community_lists).

const (
	// communityFetchTimeout bounds one asking of the release: the answer is a few KB
	communityFetchTimeout = time.Minute
	// communityMissingRetry is how often a release is asked for again for a list the settings
	// name and the kept release lacks (a newer release may add it)
	communityMissingRetry = time.Hour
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
	if c.failures > 0 && now.Sub(c.triedAt) < downloadBackoff(c.failures) {
		return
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
	routes, through, together := s.routes(previewProxies, "", host)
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
