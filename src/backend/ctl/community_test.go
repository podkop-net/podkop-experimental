package ctl

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"

	"github.com/stretchr/testify/require"
)

func communityAnswer(t *testing.T, env Environment) communityListsAnswer {
	t.Helper()
	var output, errorOutput bytes.Buffer
	require.Equal(t, 0, Run(env, []string{"community_lists"}, &output, &errorOutput), errorOutput.String())
	var answer communityListsAnswer
	require.NoError(t, json.Unmarshal(output.Bytes(), &answer), output.String())
	return answer
}

// community_lists gives the built-in names until the backend kept a release, then those and the
// new names of the release after them; released tells the names of the release itself.
func TestCommunityListsCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), lists.CommunityFile)
	answer := communityAnswer(t, Environment{CommunityListsPath: path})
	require.Equal(t, plan.CommunityLists(), answer.Lists)
	require.Equal(t, plan.CommunityLists(), answer.BuiltIn)
	require.Empty(t, answer.Released)
	require.Empty(t, answer.Release)
	require.Nil(t, answer.Fetched)
	require.Contains(t, answer.Lists, "google_meet")

	fetched := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	require.NoError(t, lists.WriteCommunity(path, &lists.Community{Release: "2026-11-23_20-28", Fetched: fetched, Lists: []string{"anime", "brand_new_list", "youtube"}}))
	answer = communityAnswer(t, Environment{CommunityListsPath: path})
	require.Equal(t, append(plan.CommunityLists(), "brand_new_list"), answer.Lists)
	require.Equal(t, []string{"anime", "brand_new_list", "youtube"}, answer.Released)
	require.Equal(t, "2026-11-23_20-28", answer.Release)
	require.Equal(t, fetched, *answer.Fetched)
	require.Empty(t, answer.Gone)
	require.NotNil(t, answer.Gone, "a list, empty")

	gone := []lists.Gone{{Name: "voice_messengers", Release: "2026-03-16_15-03", Dropped: "2026-03-16_21-12"}}
	require.NoError(t, lists.WriteCommunity(path, &lists.Community{Release: "2026-11-23_20-28", Fetched: fetched, Lists: []string{"anime"}, Gone: gone}))
	answer = communityAnswer(t, Environment{CommunityListsPath: path})
	require.Equal(t, gone, answer.Gone)
	require.NotContains(t, answer.Lists, "voice_messengers", "not offered")

	// without the file of the backend: the built-in names
	require.Equal(t, plan.CommunityLists(), communityAnswer(t, Environment{}).Lists)
}
