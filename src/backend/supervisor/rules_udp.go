package supervisor

import (
	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
)

// The UDP of a rule. The engine chooses for it apart from TCP: a server that carries only TCP (an
// HTTP proxy, SSH, ShadowTLS) is passed over, and so is one whose UDP did not pass its test, and the
// first fallback that takes UDP has it then: Directly, when the rule has it, so that calls, games
// and HTTP/3 leave past the proxy while every server of the rule answers. What is told here is that
// choice of the engine beside its choice for TCP, not a rule worked out again.

// udpRounds is how many rounds apart the engine tests the UDP of a server again while it stays
// down: it lets 7 pass (urltestgroup.udpRoundsMost).
const udpRounds = 8

// udp tells what is wrong with the UDP of the rule; nil when nothing is, when its TCP goes past the
// proxy or nowhere as well, or when nothing comes to the rule.
func (v *ruleView) udp(state *api.RuleState) *api.RuleUDP {
	switch state.State {
	case api.StateSilent, api.StatePinnedSilent, api.StateNoServers:
		// nothing of the rule works: that is what there is to tell
		return nil
	}
	if state.TakesNothing != "" || state.Now == nil || state.Now.Kind != plan.KindServer {
		return nil
	}
	goes := v.goes(true)
	kind := v.tags.KindOf(goes.tag)
	if goes.tag == "" || kind == plan.KindBlock {
		found := &api.RuleUDP{Code: api.UDPRefused, QUICRefused: v.quicRefused}
		if state.Pinned {
			found.Server = state.Now.Tag
			return found
		}
		v.blame(found)
		return found
	}
	if kind == plan.KindDirect {
		found := &api.RuleUDP{Code: api.UDPDirect, Warning: true, QUICRefused: v.quicRefused}
		v.blame(found)
		return found
	}
	if lost := v.lost(goes.tag); lost != nil {
		return &api.RuleUDP{Code: api.UDPLost, Warning: true, Lost: lost, QUICRefused: v.quicRefused}
	}
	if v.udpFails(goes.tag) {
		return &api.RuleUDP{Code: api.UDPFailed, Warning: true, Server: goes.tag, QUICRefused: v.quicRefused}
	}
	if goes.tier > 0 && goes.tier != state.Now.Tier {
		found := &api.RuleUDP{Code: api.UDPFallback, Server: goes.tag, QUICRefused: v.quicRefused}
		v.blame(found)
		return found
	}
	return nil
}

// blame tells why the servers of the rule do not carry its UDP, by the last word on each, however
// old: the choice of the engine is of then.
func (v *ruleView) blame(found *api.RuleUDP) {
	found.Cause = api.UDPCauseTCPOnly
	for _, tag := range v.exit.Servers {
		state := v.look(tag)
		if !state.UDP {
			continue
		}
		if state.Passed.IsZero() || !state.Failed.IsZero() {
			if found.Cause == api.UDPCauseTCPOnly {
				found.Cause = api.UDPCauseAnsweringTCPOnly
			}
			continue
		}
		found.Cause = api.UDPCauseFailed
		if found.Lost == nil {
			found.Lost = v.lost(tag)
		}
	}
}

// udpFails tells that UDP does not get through a server its TCP choice left it on for want of
// another: it failed the test of its UDP, or does not answer at all.
func (v *ruleView) udpFails(tag string) bool {
	if result, _ := v.result(tag); result == api.ResultSilent {
		return true
	}
	state := v.look(tag)
	return !state.UDPTested.IsZero() && !state.UDPPassed && v.now.Sub(state.UDPTested) <= udpRounds*v.interval+testMost
}

// lost tells a server that sends its UDP as packets of its own through an outbound that carries only
// TCP, with that outbound, itself or through another; nil when they get to it as far as is known.
func (v *ruleView) lost(tag string) *api.UDPLoss {
	from := tag
	// as deep as a chain of sources is: no farther than there are servers in it
	for range len(v.udpThrough) {
		through, sends := v.udpThrough[from]
		if !sends {
			return nil
		}
		// the best of a source: the one it chose for UDP, or none that takes it
		for v.look(through).Group {
			group := v.look(through)
			if group.NowUDP == "" {
				if group.Now == "" {
					return &api.UDPLoss{Server: tag, Through: through}
				}
				return &api.UDPLoss{Server: tag, Through: group.Now}
			}
			through = group.NowUDP
		}
		if carrier := v.look(through); carrier.Type != "" && !carrier.UDP {
			return &api.UDPLoss{Server: tag, Through: through}
		}
		from = through
	}
	return nil
}
