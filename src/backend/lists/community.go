package lists

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The community lists are the rule sets of the latest release of itdoginfo/allow-domains, one
// file <name>.srs each, which sing-box downloads itself (plan: urlCommunityLists). The names a
// rule may take are those built into the backend (plan.CommunityLists) and those of the latest
// release, which the backend asks GitHub for and keeps (Community): a list the release adds is
// offered and taken without a new podkop.

// CommunityReleaseAPI is the latest release of allow-domains in the API of GitHub: its assets
// are the files the community lists download from.
const CommunityReleaseAPI = "https://api.github.com/repos/itdoginfo/allow-domains/releases/latest"

// CommunityFile is the name of the file the names of the release are kept in, in the
// directory that stays over a reboot (dataplane.DataDir).
const CommunityFile = "community_lists.json"

// MaxCommunityLists bounds the names taken of a release: the release had 25 lists in
// 2026-11; a release of hundreds of files is not one of lists to choose from.
const MaxCommunityLists = 200

// communityName is a name of a list: what a tag of a rule set and the URL of its file can
// carry as they are, and what the settings hold (a UCI list value).
var communityName = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// CommunityName tells whether a name can be the name of a community list.
func CommunityName(name string) bool {
	return communityName.MatchString(name)
}

// Community is what the backend keeps of the latest release: its tag, when it was asked, the
// names of its lists, sorted, and the lists earlier releases had that it lacks.
type Community struct {
	Release string    `json:"release"`
	Fetched time.Time `json:"fetched"`
	Lists   []string  `json:"lists"`
	Gone    []Gone    `json:"gone,omitempty"`
}

// Gone is a list an earlier release had and a later one does not: allow-domains dropped 8 names
// a rule could take from 2025-01 to 2026-03, renamed or not, hodca among them for two and a half
// hours in 2025-08 (its 166 releases, read 2026-12-10). A rule that names one takes the file of
// Release, the last release the backend saw with it: GitHub keeps the releases (none of the 166
// was gone), and with them the list as it last was.
type Gone struct {
	Name string `json:"name"`
	// Release is the last release the backend saw with the list
	Release string `json:"release"`
	// Dropped is the first release the backend saw without it
	Dropped string `json:"dropped"`
}

// releaseTag is a tag of a release a URL can carry as it is (allow-domains: 2026-12-07_22-03).
var releaseTag = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ReleaseTag tells whether a tag of a release can be put into the URL of its files.
func ReleaseTag(tag string) bool {
	return releaseTag.MatchString(tag)
}

// Follow carries what before, the release kept so far, knew of the lists that are gone over to
// after, the release asked for since: a list before had and after lacks is gone, its release the
// last with it; one gone earlier stays gone with what was kept of it; a list after has is not
// gone. A list that went from a release under the same tag has no release to be taken from.
func Follow(before *Community, after *Community) {
	if before == nil {
		return
	}
	var gone []Gone
	for _, list := range before.Gone {
		if !slices.Contains(after.Lists, list.Name) {
			gone = append(gone, list)
		}
	}
	if before.Release != after.Release && ReleaseTag(before.Release) {
		for _, name := range before.Lists {
			if !slices.Contains(after.Lists, name) && !slices.ContainsFunc(gone, func(list Gone) bool { return list.Name == name }) {
				gone = append(gone, Gone{Name: name, Release: before.Release, Dropped: after.Release})
			}
		}
	}
	slices.SortFunc(gone, func(a Gone, b Gone) int { return strings.Compare(a.Name, b.Name) })
	after.Gone = gone[:min(len(gone), MaxCommunityLists)]
}

// ParseRelease reads an answer of CommunityReleaseAPI: the names of its assets <name>.srs,
// each a name of a list (CommunityName), sorted and without repeats. A release with none of
// them is an error: it is not a release of lists, and the names kept stay.
func ParseRelease(body []byte, fetched time.Time) (*Community, error) {
	var release struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, E.Cause(err, "the answer of GitHub is not a release")
	}
	var names []string
	for _, asset := range release.Assets {
		name, found := strings.CutSuffix(asset.Name, ".srs")
		if !found || !CommunityName(name) || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, E.New("the release ", release.TagName, " has no list (no file <name>.srs)")
	}
	if len(names) > MaxCommunityLists {
		return nil, E.New("the release ", release.TagName, " has ", len(names), " lists, more than ", MaxCommunityLists)
	}
	slices.Sort(names)
	return &Community{Release: release.TagName, Fetched: fetched.UTC(), Lists: names}, nil
}

// ReadCommunity reads the names kept at path; nil when there is no file or it cannot be read
// as one written by WriteCommunity (a name that is not one is dropped).
func ReadCommunity(path string) *Community {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var kept Community
	if json.Unmarshal(content, &kept) != nil {
		return nil
	}
	lists := kept.Lists[:0]
	for _, name := range kept.Lists {
		if CommunityName(name) && !slices.Contains(lists, name) && len(lists) < MaxCommunityLists {
			lists = append(lists, name)
		}
	}
	if len(lists) == 0 {
		return nil
	}
	kept.Lists = lists
	gone := kept.Gone[:0]
	for _, list := range kept.Gone {
		if CommunityName(list.Name) && ReleaseTag(list.Release) && !slices.Contains(lists, list.Name) &&
			!slices.ContainsFunc(gone, func(other Gone) bool { return other.Name == list.Name }) && len(gone) < MaxCommunityLists {
			gone = append(gone, list)
		}
	}
	kept.Gone = gone
	if len(gone) == 0 {
		kept.Gone = nil
	}
	return &kept
}

// WriteCommunity keeps the names at path, whole or not at all (a file beside it, renamed).
func WriteCommunity(path string, community *Community) error {
	content, err := json.Marshal(community)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, append(content, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		os.Remove(temporary)
		return err
	}
	return nil
}
