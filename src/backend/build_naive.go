//go:build with_naive_outbound && (podkop_full || !podkop_slim)

package podkop

// Naive tells whether the sing-box inside has the naive outbound (NaiveProxy): podkop-exp-full
// on the architectures for which sing-box publishes cronet (podkop/naive.pkgarchs). The slim
// build has a stub of it whatever with_naive_outbound says (podkop-engine's
// include/podkop_full_stub.go), so the tag alone is not enough.
const Naive = true
