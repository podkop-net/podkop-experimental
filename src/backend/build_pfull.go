//go:build podkop_slim && podkop_full

package podkop

// Build is the build of the sing-box inside: full is slim with the outbounds podkop does not
// write itself but a link or an outbound JSON may name (vmess, shadowtls, anytls, snell, ssh,
// tor, hysteria; podkop-engine's include/podkop_full.go): the package podkop-exp-full.
const Build = "full"
