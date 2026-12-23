package plan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The search for a hello the server answers is on whatever the settings of earlier versions say, and
// the configuration tells it, so the engine does not read its environment. 'disabled' is said once
// in the log.
func TestUTLSFallback(t *testing.T) {
	const head = "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n"
	const proxy = "\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://203.0.113.15:1080'\n"
	for option, said := range map[string]bool{
		"":                                     false,
		"\toption utls_fallback 'enabled'\n":   false,
		"\toption utls_fallback 'disabled'\n":  true,
		"\toption utls_fallback '0'\n":         true,
		"\toption enable_utls_fallback '0'\n":  false,
		"\toption enable_utls_fallback '1'\n":  false,
		"\toption utls_fallback 'something'\n": false,
	} {
		result := buildText(t, head+option+proxy, Facts{})
		var document struct {
			Experimental struct {
				UTLSFallback map[string]any `json:"utls_fallback"`
			} `json:"experimental"`
		}
		require.NoError(t, json.Unmarshal(result.Config, &document), option)
		require.Equal(t, map[string]any{"enabled": true}, document.Experimental.UTLSFallback, option)
		require.Equal(t, said, strings.Count(strings.Join(result.Warnings, "\n"), "utls_fallback 'disabled' is not used any more") == 1, option)
	}
}
