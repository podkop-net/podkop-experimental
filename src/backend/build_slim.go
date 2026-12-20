//go:build podkop_slim && !podkop_full

package podkop

// Build is the build of the sing-box inside: slim leaves out what podkop does not use (the
// package podkop-exp).
const Build = "slim"
