package supervisor

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"

	"github.com/stretchr/testify/require"
)

const communityRelease = `{"tag_name": "2026-11-23_20-28", "assets": [{"name": "youtube.srs"}, {"name": "google_meet.srs"}, {"name": "brand_new_list.srs"}, {"name": "youtube.lst"}]}`

func communitySupervisor(t *testing.T, source *maskSource) (*Supervisor, string, *[]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), lists.CommunityFile)
	logged := new([]string)
	s := New(Options{ConfigDir: t.TempDir(), CommunityListsPath: path, Download: source.download, Log: func(level string, message string) {
		*logged = append(*logged, "["+level+"] "+message)
	}})
	return s, path, logged
}

// awaitCommunity takes the outcome of the asking under way, as the goroutine of Run takes it.
func awaitCommunity(t *testing.T, s *Supervisor) {
	t.Helper()
	select {
	case result := <-s.community.results:
		s.takeCommunity(result)
	case <-time.After(5 * time.Second):
		t.Fatal("no outcome of the asking of the release")
	}
}

// With no names kept the release is asked for at the first tick, with the Accept of GitHub's API;
// the names are kept in the file and taken by the builder. Then it is not asked for again until
// the update interval of the lists has passed.
func TestCommunityAskedAndKept(t *testing.T) {
	source := &maskSource{body: communityRelease}
	s, path, logged := communitySupervisor(t, source)
	require.Nil(t, s.community.names())
	now := time.Now()
	s.communityDue(now)
	require.True(t, s.community.fetching)
	awaitCommunity(t, s)
	require.False(t, s.community.fetching)
	require.Equal(t, "application/vnd.github+json", source.header.Get("Accept"))
	require.Equal(t, []string{"brand_new_list", "google_meet", "youtube"}, s.community.names())
	kept := lists.ReadCommunity(path)
	require.NotNil(t, kept)
	require.Equal(t, "2026-11-23_20-28", kept.Release)
	require.Equal(t, []string{"[info] community lists: 3 in the release 2026-11-23_20-28"}, *logged)

	s.communityDue(now.Add(time.Hour))
	require.False(t, s.community.fetching, "a day has not passed")
	s.communityDue(kept.Fetched.Add(24*time.Hour + time.Second))
	require.True(t, s.community.fetching, "a day after the asking")
	awaitCommunity(t, s)

	// a backend started later reads them from the file
	again := New(Options{CommunityListsPath: path, Download: source.download})
	require.Equal(t, s.community.names(), again.community.names())
}

// An asking that fails keeps the names there were and is tried again an hour later; the line of the
// outcome tells it.
func TestCommunityFailureKeepsNames(t *testing.T) {
	source := &maskSource{body: communityRelease}
	s, _, logged := communitySupervisor(t, source)
	s.communityDue(time.Now())
	awaitCommunity(t, s)
	before := s.community.names()

	source.err = errors.New("no way to api.github.com")
	s.community.kept.Fetched = time.Now().Add(-48 * time.Hour)
	told := s.fetchCommunity(time.Now())
	require.NotNil(t, told)
	require.Nil(t, s.fetchCommunity(time.Now()), "one asking at a time")
	awaitCommunity(t, s)
	require.Equal(t, before, s.community.names())
	require.Equal(t, 1, s.community.failures)
	line := <-told
	require.Contains(t, line, "cannot be asked: no way to api.github.com; the names of 2026-11-23_20-28 stay")
	require.Contains(t, (*logged)[len(*logged)-1], "[warn] community lists: the latest release")

	s.communityDue(time.Now())
	require.False(t, s.community.fetching, "at once")
	s.communityDue(time.Now().Add(downloadBackoff(5) + time.Second))
	require.False(t, s.community.fetching, "not at the backoff of a subscription")
	s.communityDue(time.Now().Add(communityRetry + time.Second))
	require.True(t, s.community.fetching, "an hour later")
	awaitCommunity(t, s)

	// an answer that is no release is a failure too
	source.err = nil
	source.body = `{"message": "API rate limit exceeded"}`
	s.fetchCommunity(time.Now())
	awaitCommunity(t, s)
	require.Equal(t, before, s.community.names())
}

// The settings name a list the kept release lacks: the release is asked for again once an hour.
func TestCommunityMissingAskedHourly(t *testing.T) {
	source := &maskSource{body: communityRelease}
	s, _, _ := communitySupervisor(t, source)
	now := time.Now()
	s.communityDue(now)
	awaitCommunity(t, s)
	s.community.missing = []string{"newer_list"}
	s.communityDue(now.Add(10 * time.Minute))
	require.False(t, s.community.fetching)
	s.communityDue(now.Add(communityMissingRetry + time.Second))
	require.True(t, s.community.fetching)
	awaitCommunity(t, s)
	// a list the release has is not missing from it
	s.community.missing = []string{"youtube"}
	s.communityDue(now.Add(3 * communityMissingRetry))
	require.False(t, s.community.fetching)
}

// No file for the names: the release is never asked for, the built-in names alone are taken.
func TestCommunityWithoutFile(t *testing.T) {
	source := &maskSource{body: communityRelease}
	s := New(Options{Download: source.download})
	s.communityDue(time.Now())
	require.False(t, s.community.fetching)
	require.Nil(t, s.fetchCommunity(time.Now()))
}

// Settings that name a list no release kept has run without it, with a warning; the release that
// brings it applies them again, and the rule takes it.
func TestCommunityListBroughtByTheRelease(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	s.options.CommunityListsPath = filepath.Join(f.directory, lists.CommunityFile)
	f.settings("", oneName+"\tlist community_lists 'brand_new_list'\n")
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	require.True(t, f.logged(`no release of allow-domains the backend knows has a community list named "brand_new_list": it is left out of the rule`), "%v", f.lines())
	require.Equal(t, []string{"brand_new_list"}, s.community.missing)
	require.NotContains(t, string(s.current.result.Config), "brand_new_list.srs")
	f.system.take()

	s.takeCommunity(communityResult{community: &lists.Community{Release: "r", Fetched: time.Now(), Lists: []string{"brand_new_list"}}})
	require.True(t, f.logged("the release has the lists the settings name brand_new_list: they are applied again"), "%v", f.lines())
	require.Empty(t, s.community.missing)
	require.True(t, s.Running(), "%v", f.lines())
	require.Contains(t, string(s.current.result.Config), "latest/download/brand_new_list.srs")
	s.Stop()
}

// A release that drops a list the settings name keeps it in the rule: a warning at once, the running
// configuration as it was; the next build takes it from the last release that had it. A release
// that has it again applies the settings again, and the rule takes the latest.
func TestCommunityListGoneAndBack(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	s.options.CommunityListsPath = filepath.Join(f.directory, lists.CommunityFile)
	require.NoError(t, lists.WriteCommunity(s.options.CommunityListsPath, &lists.Community{Release: "2025-08-29_09-02", Fetched: time.Now(), Lists: []string{"hodca", "telegram"}}))
	s.community = newCommunityRuntime(&s.options)
	f.settings("", oneName+"\tlist community_lists 'hodca'\n")
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	require.Contains(t, string(s.current.result.Config), "latest/download/hodca.srs")
	running := s.current.result.Config

	s.takeCommunity(communityResult{community: &lists.Community{Release: "2025-08-29_13-10", Fetched: time.Now(), Lists: []string{"telegram"}}})
	require.True(t, f.logged("community lists: the release 2025-08-29_13-10 has no list hodca, which the settings name: their rules keep it as the release 2025-08-29_09-02 had it; choose another list"), "%v", f.lines())
	require.Equal(t, running, s.current.result.Config, "not applied again")
	require.Equal(t, []lists.Gone{{Name: "hodca", Release: "2025-08-29_09-02", Dropped: "2025-08-29_13-10"}}, lists.ReadCommunity(s.options.CommunityListsPath).Gone)

	s.Apply()
	require.True(t, s.Running(), "%v", f.lines())
	require.Contains(t, string(s.current.result.Config), "releases/download/2025-08-29_09-02/hodca.srs")
	require.True(t, f.logged("rule main: the community list hodca is not in the releases of allow-domains since 2025-08-29_13-10: the rule takes it as release 2025-08-29_09-02 had it; choose another list"), "%v", f.lines())
	require.Empty(t, s.community.missing)

	s.takeCommunity(communityResult{community: &lists.Community{Release: "2025-08-29_15-47", Fetched: time.Now(), Lists: []string{"hodca", "telegram"}}})
	require.True(t, f.logged("the release has the lists the settings name hodca: they are applied again"), "%v", f.lines())
	require.Contains(t, string(s.current.result.Config), "latest/download/hodca.srs")
	require.Nil(t, lists.ReadCommunity(s.options.CommunityListsPath).Gone)
	s.Stop()
}

// The release is asked directly, or through the way that brought the lists last and then directly:
// never through the other ways, each the group of a rule, which a request would wake (r29).
func TestCommunityRoutes(t *testing.T) {
	direct := subscription.Route{Name: "direct", Tag: "direct-out", Direct: true}
	a := subscription.Route{Name: "a", Tag: "a-out"}
	b := subscription.Route{Name: "b", Tag: "b-out"}
	names := func(routes []subscription.Route) []string {
		var out []string
		for _, route := range routes {
			out = append(out, route.Name)
		}
		return out
	}
	require.Equal(t, []string{"direct"}, names(communityRoutes([]subscription.Route{direct, a, b})))
	require.Equal(t, []string{"a", "direct"}, names(communityRoutes([]subscription.Route{a, direct, b})), "a brought the lists last")
	require.Equal(t, []string{"a"}, names(communityRoutes([]subscription.Route{a, b})))
	require.Empty(t, communityRoutes(nil))
	routes := []subscription.Route{a, b, direct}
	_ = append(communityRoutes(routes), b)
	require.Equal(t, []string{"a", "b", "direct"}, names(routes), "the ways given are left as they were")
}

// Settings that wait for a list the kept names lack are refused until the release has it: a failed
// asking is tried again at the backoff of a subscription, not an hour later.
func TestCommunityFailureWithSettingsWaiting(t *testing.T) {
	source := &maskSource{body: communityRelease, err: errors.New("503")}
	s, _, _ := communitySupervisor(t, source)
	// a name the release lacks too: one it had would apply the settings, which this backend has none of
	s.community.missing = []string{"newer_list"}
	now := time.Now()
	s.communityDue(now)
	awaitCommunity(t, s)
	require.Equal(t, 1, s.community.failures)
	s.communityDue(time.Now())
	require.False(t, s.community.fetching, "at once")
	source.err = nil
	s.communityDue(time.Now().Add(downloadBackoff(1) + time.Second))
	require.True(t, s.community.fetching, "after the backoff of a subscription")
	awaitCommunity(t, s)
	require.Zero(t, s.community.failures)
	require.Contains(t, s.community.names(), "brand_new_list")
}
