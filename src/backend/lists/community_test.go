package lists

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The release of allow-domains of 2026-11-23 had its lists as .srs files beside other assets.
const releaseAnswer = `{"tag_name": "2026-11-23_20-28", "name": "x", "assets": [
	{"name": "youtube.srs", "size": 1}, {"name": "google_meet.srs"}, {"name": "russia_inside.srs"},
	{"name": "youtube.lst"}, {"name": "Bad-Name.srs"}, {"name": "../up.srs"}, {"name": ".srs"},
	{"name": "youtube.srs"}, {"name": "README.md"}, {"name": "brand_new_list.srs"}]}`

// The names are those of the .srs files that can be names of lists, sorted, once each; the tag of
// the release and the time asked are kept.
func TestParseRelease(t *testing.T) {
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.FixedZone("+3", 3*3600))
	community, err := ParseRelease([]byte(releaseAnswer), at)
	require.NoError(t, err)
	require.Equal(t, "2026-11-23_20-28", community.Release)
	require.Equal(t, []string{"brand_new_list", "google_meet", "russia_inside", "youtube"}, community.Lists)
	require.Equal(t, at.UTC(), community.Fetched)
	require.Equal(t, time.UTC, community.Fetched.Location())
}

// What is not a release of lists is an error: the names kept stay.
func TestParseReleaseRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":        "<html>rate limited</html>",
		"no assets":       `{"tag_name": "v1", "assets": []}`,
		"no .srs":         `{"tag_name": "v1", "assets": [{"name": "a.lst"}, {"name": "B.srs"}]}`,
		"an error of API": `{"message": "API rate limit exceeded"}`,
	} {
		_, err := ParseRelease([]byte(body), time.Now())
		require.Error(t, err, name)
	}
	var assets []string
	for index := range MaxCommunityLists + 1 {
		assets = append(assets, `{"name": "list_`+strconv.Itoa(index)+`.srs"}`)
	}
	_, err := ParseRelease([]byte(`{"tag_name": "huge", "assets": [`+strings.Join(assets, ",")+`]}`), time.Now())
	require.ErrorContains(t, err, "more than")
}

func TestCommunityName(t *testing.T) {
	for _, name := range []string{"youtube", "google_meet", "a", "x0_9"} {
		require.True(t, CommunityName(name), name)
	}
	for _, name := range []string{"", "YouTube", "you-tube", "you tube", "../x", "a.b", strings.Repeat("a", 65)} {
		require.False(t, CommunityName(name), name)
	}
}

// What is written is read back; a file that is not one, or names that are not names, are not taken.
func TestCommunityFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", CommunityFile)
	require.Nil(t, ReadCommunity(path), "no file")
	kept := &Community{Release: "r", Fetched: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC), Lists: []string{"anime", "google_meet"}}
	require.NoError(t, WriteCommunity(path, kept))
	require.Equal(t, kept, ReadCommunity(path))
	_, err := os.Stat(path + ".new")
	require.True(t, os.IsNotExist(err), "the file beside it is gone")

	require.NoError(t, os.WriteFile(path, []byte(`{"release": "r", "lists": ["ok_one", "Bad", "../x", "ok_one"]}`), 0o644))
	require.Equal(t, []string{"ok_one"}, ReadCommunity(path).Lists)
	require.NoError(t, os.WriteFile(path, []byte(`{"release": "r", "lists": ["Bad"]}`), 0o644))
	require.Nil(t, ReadCommunity(path), "no name that is one")
	require.NoError(t, os.WriteFile(path, []byte(`garbage`), 0o644))
	require.Nil(t, ReadCommunity(path))
}
