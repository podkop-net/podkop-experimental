//go:build podkop_slim && !podkop_full

package engine

// torRestricted: this build has no Tor outbound, which is another refusal (NotIncluded).
func torRestricted(any) string {
	return ""
}
