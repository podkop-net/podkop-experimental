//go:build podkop_slim && podkop_full && !with_naive_outbound && with_quic && with_utls && with_clash_api

package plan_test

// The build of the package podkop-exp-full has the outbounds podkop does not write itself; naive's
// only with with_naive_outbound (cgo and cronet: the package on the architectures of
// podkop/naive.pkgarchs; the fork's include/naive_outbound_stub.go elsewhere).
func init() {
	slimLeftOut = []string{"naive"}
}
