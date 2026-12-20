//go:build !with_naive_outbound || (podkop_slim && !podkop_full)

package podkop

// Naive tells whether the sing-box inside has the naive outbound (NaiveProxy): not in podkop-exp,
// nor in podkop-exp-full where there is no cronet for the architecture, nor in the tests' build.
const Naive = false
