package engine

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/stretchr/testify/require"
)

// The Clash API of a configuration podkop writes with YACD on, asked for a WebSocket as a dashboard
// does. It is the key that lets a dashboard in, wherever its page came from: podkop names no origins
// (access_control_allow_origin), and sing-box takes that for every origin. So the check of the origin
// that sing-box 1.14.12 brought refuses no dashboard here, YACD on the router or one at another address,
// and no page gets anything without the key, before 1.14.12 or after it.
func TestDashboardComesInByTheKey(t *testing.T) {
	const settings = "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n" +
		"\toption enable_yacd '1'\n\toption yacd_secret_key 'stand-key'\n"
	result, err := plan.Build(devicesSettings(t, settings), plan.Facts{}, plan.Options{RuleSetDir: t.TempDir(), DecodeLink: DecodeLink, NoExternalUI: true})
	require.NoError(t, err)
	var written struct {
		Experimental struct {
			ClashAPI map[string]any `json:"clash_api"`
		} `json:"experimental"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &written))
	clashAPI := written.Experimental.ClashAPI
	require.Equal(t, map[string]any{"external_controller": "0.0.0.0:9090", "secret": "stand-key"}, clashAPI)

	// ask is the status an API answers a WebSocket of a page with, or a plain request without one
	ask := func(host string, path string, headers map[string]string) (int, http.Header) {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+path, nil)
		require.NoError(t, err)
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		response, err := client.Do(request)
		require.NoError(t, err)
		response.Body.Close()
		return response.StatusCode, response.Header
	}
	socket := func(host string, origin string, key string) int {
		headers := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
		if origin != "" {
			headers["Origin"] = origin
		}
		path := "/traffic"
		if key != "" {
			path += "?token=" + key
		}
		status, _ := ask(host, path, headers)
		return status
	}
	// run starts an instance with this API and gives its address
	run := func(clashAPI map[string]any) string {
		host := "127.0.0.1:" + strconv.Itoa(freePort(t))
		clashAPI["external_controller"] = host
		content, err := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, "experimental": map[string]any{"clash_api": clashAPI}})
		require.NoError(t, err)
		instance, err := Build(content)
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		t.Cleanup(func() { instance.Close(10 * time.Second) })
		return host
	}

	const elsewhere = "http://panel.example"
	host := run(clashAPI)
	for _, origin := range []string{"", "http://" + host, elsewhere, "null"} {
		require.Equal(t, http.StatusSwitchingProtocols, socket(host, origin, "stand-key"), origin)
		require.Equal(t, http.StatusUnauthorized, socket(host, origin, ""), origin)
		require.Equal(t, http.StatusUnauthorized, socket(host, origin, "other-key"), origin)
	}
	status, headers := ask(host, "/version", map[string]string{"Origin": elsewhere, "Authorization": "Bearer stand-key"})
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "*", headers.Get("Access-Control-Allow-Origin"))
	status, _ = ask(host, "/version", map[string]string{"Origin": elsewhere})
	require.Equal(t, http.StatusUnauthorized, status)

	// the control: an API that names its origins refuses the socket of another page, with the key too
	// (sing-box 1.14.12)
	clashAPI["access_control_allow_origin"] = []string{elsewhere}
	host = run(clashAPI)
	for _, origin := range []string{"", "http://" + host, elsewhere} {
		require.Equal(t, http.StatusSwitchingProtocols, socket(host, origin, "stand-key"), origin)
	}
	require.Equal(t, http.StatusForbidden, socket(host, "http://another.example", "stand-key"))
}
