//go:build !podkop_slim

package podkop

// Build is the build of the sing-box inside: all has every protocol of podkop-engine, its
// inbounds too (the tests' build, no package's).
const Build = "all"
