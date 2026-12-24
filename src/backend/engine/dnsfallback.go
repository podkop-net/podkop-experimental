package engine

import (
	"os"

	"github.com/sagernet/sing-box/dns"
)

// dnsFallbackVariable is the switch of sing-box (dns/client_fallback.go) for the DNS servers of the
// internet provider as the fallback of those of the settings: the service sets it from
// podkop.settings.dns_fallback, on unless that is 0.
const dnsFallbackVariable = "SING_BOX_DNS_FALLBACK"

// DNSFallback tells whether the sing-box of this process asks the DNS servers of the provider when
// those of its configuration do not answer. sing-box reads the switch once, when the process starts.
func DNSFallback() bool {
	return os.Getenv(dnsFallbackVariable) != ""
}

// ProviderDNS are the addresses of the DNS servers of the internet provider the engine asks in place of
// silent servers, and as the DNS server of the type provider: those of its output device, or of every
// uplink when it binds no socket, without the addresses of the router itself (client_fallback_provider.go
// of its dns). None when nobody has told any, or when the instance does not run. It may ask netifd, and may
// be called from any goroutine.
func (i *Instance) ProviderDNS() []string {
	if !i.enter() {
		return nil
	}
	defer i.leave()
	var servers []string
	for _, server := range dns.ProviderServers(i.ctx) {
		servers = append(servers, server.Address.Addr().String())
	}
	return servers
}
