package ctl

import "github.com/podkop-net/podkop-experimental/src/backend/api"

// udpLines are the lines of the global check on the UDP of the rules (api.RuleUDP): where it goes
// when the servers of a rule do not carry it. ⚠️ for UDP that leaves past the proxy or is lost, ℹ️
// for UDP that goes through another proxy or is refused.
func udpLines(state *api.RulesState) []string {
	if state == nil {
		return nil
	}
	var lines []string
	for _, rule := range state.Rules {
		if rule.UDP != nil {
			lines = append(lines, words(rule.UDP.Warning, "⚠️ ", "ℹ️ ")+rule.Name+": "+udpText(rule.UDP))
		}
	}
	return lines
}

func udpText(udp *api.RuleUDP) string {
	const help = "UDP over TCP would help, if the server supports it"
	why := map[string]string{
		api.UDPCauseTCPOnly:          "its servers carry only TCP",
		api.UDPCauseAnsweringTCPOnly: "those of its servers that answer carry only TCP",
		api.UDPCauseFailed:           "UDP does not get through its servers",
	}[udp.Cause]
	if udp.Lost != nil && udp.Code != api.UDPLost {
		why += " (" + udp.Lost.Server + " goes through " + udp.Lost.Through + ", which carries only TCP; " + help + ")"
	}
	switch udp.Code {
	case api.UDPDirect:
		return why + "; its UDP (" + words(udp.QUICRefused, "calls, games", "calls, games, HTTP/3") + ") goes directly, past the proxy"
	case api.UDPFallback:
		return why + "; its UDP goes through the fallback " + udp.Server
	case api.UDPRefused:
		if udp.Server != "" {
			why = "the chosen server " + udp.Server + " carries only TCP"
		}
		return why + "; its UDP is refused"
	case api.UDPLost:
		return "the UDP of " + udp.Lost.Server + " is lost: it goes through " + udp.Lost.Through + ", which carries only TCP (" + help + ")"
	}
	return "UDP does not get through " + udp.Server
}
