//go:build !podkop_naive_arch

package engine

// naiveInFull tells that the package podkop-exp-full of this router's architecture has the naive
// outbound (NaiveProxy): not on an architecture for which sing-box publishes no cronet, where
// neither package has it (podkop/naive.pkgarchs), nor in the tests' builds.
const naiveInFull = false
