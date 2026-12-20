//go:build podkop_naive_arch

package engine

// naiveInFull tells that the package podkop-exp-full of this router's architecture has the naive
// outbound (NaiveProxy). Both packages are built with the tag podkop_naive_arch on the
// architectures of podkop/naive.pkgarchs, those for which sing-box publishes cronet, so that
// podkop-exp, which has no naive, names the package that has it only where there is one.
const naiveInFull = true
