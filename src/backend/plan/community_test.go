package plan

import (
	"encoding/json"
	"errors"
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

// A rule takes a built-in name (google_meet too, since 0.8.24) and a name of the release the
// backend keeps; a name in neither refuses the settings, with an error the supervisor tells apart.
func TestCommunityListNames(t *testing.T) {
	require.Contains(t, CommunityLists(), "google_meet")
	result, err := Build(communityConfig(t, "google_meet"), Facts{}, communityOptions(nil))
	require.NoError(t, err)
	require.Equal(t, urlCommunityLists+"/google_meet.srs", communityURL(t, result, "google_meet"))

	result, err = Build(communityConfig(t, "brand_new_list"), Facts{}, communityOptions([]string{"brand_new_list", "youtube"}))
	require.NoError(t, err)
	require.Equal(t, urlCommunityLists+"/brand_new_list.srs", communityURL(t, result, "brand_new_list"))

	_, err = Build(communityConfig(t, "brand_new_list"), Facts{}, communityOptions(nil))
	var unknown *UnknownCommunityList
	require.True(t, errors.As(err, &unknown), "%v", err)
	require.Equal(t, "brand_new_list", unknown.Name)
	require.Equal(t, `rule main: no community list is named "brand_new_list"`, unknown.Error())

	// a built-in name stays when the release does not have it
	_, err = Build(communityConfig(t, "youtube"), Facts{}, communityOptions([]string{"brand_new_list"}))
	require.NoError(t, err)

	// the built-in names are a copy
	names := CommunityLists()
	names[0] = "changed"
	require.Equal(t, "russia_inside", CommunityLists()[0])
}
