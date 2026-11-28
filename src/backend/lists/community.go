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

// Community is what the backend keeps of the latest release: its tag, when it was asked, and
// the names of its lists, sorted.
type Community struct {
	Release string    `json:"release"`
	Fetched time.Time `json:"fetched"`
	Lists   []string  `json:"lists"`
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
