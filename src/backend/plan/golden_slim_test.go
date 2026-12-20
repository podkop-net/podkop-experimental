//go:build podkop_slim && !podkop_full && with_quic && with_utls && with_clash_api

package plan_test

// The outbounds podkop does not write itself, which the build of the package podkop-exp leaves
// out (the fork's include/podkop_full.go, registerFullOutbounds, and podkop_full_quic.go,
// Hysteria 1): an outbound JSON or a link may still name one.
func init() {
	slimLeftOut = []string{"anytls", "hysteria", "naive", "shadowtls", "snell", "ssh", "tor", "vmess"}
}
