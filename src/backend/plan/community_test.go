package plan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"

	"github.com/stretchr/testify/require"
)

func communityConfig(t *testing.T, list string) *model.Config {
	t.Helper()
	parsed, err := uci.Parse([]byte("config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" +
		"\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://203.0.113.15:1080'\n" +
		"\tlist community_lists '" + list + "'\n"))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	return config
}

func communityOptions(names []string) Options {
	return Options{CommunityLists: names, DecodeLink: func(string) ([]byte, []string, error) {
		return []byte(`{"type": "socks", "server": "203.0.113.15", "server_port": 1080}`), nil, nil
	}}
}

// the URL of the rule set of a community list in the configuration, "" when there is none
func communityURL(t *testing.T, result *Result, name string) string {
	t.Helper()
	var document struct {
		Route struct {
			RuleSet []map[string]any `json:"rule_set"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &document))
	for _, set := range document.Route.RuleSet {
		if set["tag"] == ruleSetTag("main", name, "community") {
			url, _ := set["url"].(string)
			return url
		}
	}
	return ""
}

// A rule takes a built-in name (google_meet too, since 0.8.24) before a release is kept, and a name
// of the release the backend keeps; a name of neither is left out of the rule with a warning, and the
// settings run.
func TestCommunityListNames(t *testing.T) {
	require.Contains(t, CommunityLists(), "google_meet")
	result, err := Build(communityConfig(t, "google_meet"), Facts{}, communityOptions(nil))
	require.NoError(t, err)
	require.Equal(t, urlCommunityLists+"/google_meet.srs", communityURL(t, result, "google_meet"))
	require.Empty(t, result.MissingCommunityLists)

	result, err = Build(communityConfig(t, "brand_new_list"), Facts{}, communityOptions([]string{"brand_new_list", "youtube"}))
	require.NoError(t, err)
	require.Equal(t, urlCommunityLists+"/brand_new_list.srs", communityURL(t, result, "brand_new_list"))
	release, found := CommunityRelease(communityURL(t, result, "brand_new_list"), "brand_new_list")
	require.True(t, found)
	require.Empty(t, release, "the latest")

	result, err = Build(communityConfig(t, "brand_new_list"), Facts{}, communityOptions(nil))
	require.NoError(t, err)
	require.Empty(t, communityURL(t, result, "brand_new_list"))
	require.Equal(t, []string{"brand_new_list"}, result.MissingCommunityLists)
	require.Contains(t, result.Warnings, `rule main: no release of allow-domains the backend knows has a community list named "brand_new_list": it is left out of the rule`)

	// a built-in name the kept release does not have is left out too: its URL would answer 404
	result, err = Build(communityConfig(t, "youtube"), Facts{}, communityOptions([]string{"brand_new_list"}))
	require.NoError(t, err)
	require.Empty(t, communityURL(t, result, "youtube"))
	require.Equal(t, []string{"youtube"}, result.MissingCommunityLists)

	// the built-in names are a copy
	names := CommunityLists()
	names[0] = "changed"
	require.Equal(t, "russia_inside", CommunityLists()[0])
}

// A list gone from the latest release that an earlier one had is taken from the last release the
// backend saw with it, with a warning; the other lists of the rule stay as they are.
func TestCommunityListGone(t *testing.T) {
	config := communityConfig(t, "voice_messengers")
	config.Sections[0].CommunityLists = []string{"voice_messengers", "telegram"}
	options := communityOptions([]string{"telegram"})
	options.GoneCommunityLists = []GoneCommunityList{{Name: "voice_messengers", Release: "2026-03-16_15-03", Dropped: "2026-03-16_21-12"}}
	result, err := Build(config, Facts{}, options)
	require.NoError(t, err)
	url := communityURL(t, result, "voice_messengers")
	require.Equal(t, "https://github.com/itdoginfo/allow-domains/releases/download/2026-03-16_15-03/voice_messengers.srs", url)
	release, found := CommunityRelease(url, "voice_messengers")
	require.True(t, found)
	require.Equal(t, "2026-03-16_15-03", release)
	_, found = CommunityRelease(url, "telegram")
	require.False(t, found)
	require.Equal(t, urlCommunityLists+"/telegram.srs", communityURL(t, result, "telegram"))
	require.Empty(t, result.MissingCommunityLists)
	require.Contains(t, result.Warnings, "rule main: the community list voice_messengers is not in the releases of allow-domains since 2026-03-16_21-12: the rule takes it as release 2026-03-16_15-03 had it; choose another list")
}

// A rule whose only lists are all left out has no route rule: one without a list would take every
// connection of the LAN through its servers.
func TestCommunityListsAllLeftOut(t *testing.T) {
	outbounds := func(result *Result) []any {
		var document struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(result.Config, &document))
		var taken []any
		for _, rule := range document.Route.Rules {
			taken = append(taken, rule["outbound"])
		}
		return taken
	}
	result, err := Build(communityConfig(t, "voice_messengers"), Facts{}, communityOptions([]string{"telegram"}))
	require.NoError(t, err)
	require.Equal(t, []string{"voice_messengers"}, result.MissingCommunityLists)
	require.NotContains(t, outbounds(result), "main-out")
	require.Contains(t, strings.Join(result.Warnings, "\n"), "rule main has no list: no route rule for it")

	// the control: with its list the rule has its route rule
	result, err = Build(communityConfig(t, "telegram"), Facts{}, communityOptions([]string{"telegram"}))
	require.NoError(t, err)
	require.Contains(t, outbounds(result), "main-out")
}
