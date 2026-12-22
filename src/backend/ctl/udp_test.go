package ctl

import (
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/api"

	"github.com/stretchr/testify/require"
)

// The global check tells what becomes of the UDP of a rule, a line for each it is told of.
func TestUDPLines(t *testing.T) {
	t.Parallel()
	lost := &api.UDPLoss{Server: "X", Through: "Y"}
	state := &api.RulesState{Rules: []api.RuleState{
		{Name: "fine"},
		{Name: "a", UDP: &api.RuleUDP{Code: api.UDPDirect, Warning: true, Cause: api.UDPCauseTCPOnly}},
		{Name: "b", UDP: &api.RuleUDP{Code: api.UDPDirect, Warning: true, Cause: api.UDPCauseAnsweringTCPOnly, QUICRefused: true}},
		{Name: "c", UDP: &api.RuleUDP{Code: api.UDPDirect, Warning: true, Cause: api.UDPCauseFailed, Lost: lost}},
		{Name: "d", UDP: &api.RuleUDP{Code: api.UDPFallback, Cause: api.UDPCauseTCPOnly, Server: "X"}},
		{Name: "e", UDP: &api.RuleUDP{Code: api.UDPRefused, Cause: api.UDPCauseTCPOnly}},
		{Name: "f", UDP: &api.RuleUDP{Code: api.UDPRefused, Server: "X"}},
		{Name: "g", UDP: &api.RuleUDP{Code: api.UDPLost, Warning: true, Lost: lost}},
		{Name: "h", UDP: &api.RuleUDP{Code: api.UDPFailed, Warning: true, Server: "X"}},
	}}
	require.Equal(t, []string{
		"⚠️ a: its servers carry only TCP; its UDP (calls, games, HTTP/3) goes directly, past the proxy",
		"⚠️ b: those of its servers that answer carry only TCP; its UDP (calls, games) goes directly, past the proxy",
		"⚠️ c: UDP does not get through its servers (X goes through Y, which carries only TCP; UDP over TCP would help, if the server supports it); its UDP (calls, games, HTTP/3) goes directly, past the proxy",
		"ℹ️ d: its servers carry only TCP; its UDP goes through the fallback X",
		"ℹ️ e: its servers carry only TCP; its UDP is refused",
		"ℹ️ f: the chosen server X carries only TCP; its UDP is refused",
		"⚠️ g: the UDP of X is lost: it goes through Y, which carries only TCP (UDP over TCP would help, if the server supports it)",
		"⚠️ h: UDP does not get through X",
	}, udpLines(state))
	require.Empty(t, udpLines(nil))
}
