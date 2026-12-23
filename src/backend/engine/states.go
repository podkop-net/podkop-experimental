package engine

import (
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// OutboundState is an outbound of the instance as it is now, for the state of the rules: what goes
// where, and what the URL tests last found, with when. Nothing is tested or asked for it.
type OutboundState struct {
	// Type is the type of the outbound as the configuration has it ("vless").
	Type string
	// UDP tells whether the outbound takes UDP; a group takes it when its choice for UDP does.
	UDP bool
	// Group tells a selector or a URL test; Now is the member its TCP goes to, NowUDP the one its
	// UDP goes to, "" when none of them takes UDP.
	Group       bool
	Now, NowUDP string
	// Mode is the mode of a URL test (fastest, loss, balance), Balance the members it balances over
	// now and the devices on each.
	Mode    string
	Balance []BalanceMember
	// Passed is when the outbound last passed a URL test, and Delay what that measured, in
	// milliseconds; Failed is when it last failed one, if it has passed none since. Both zero: it
	// was not tested, or what was found belongs to another server and was forgotten.
	Passed time.Time
	Delay  uint16
	Failed time.Time
	// Rounds tells that the outbound is tested once an interval now: the rounds of a URL test that
	// holds it run. Without them nobody tests it, and what was found stays as it is, however old:
	// nothing goes through the URL test, or no URL test holds it. False while the engine has no
	// network (NoNetwork), when the rounds wait.
	Rounds, NoNetwork bool
	// UDPTested is when a test of its UDP last ended, and UDPPassed what it found: of a server
	// whose UDP has seen no test, or that failed its URL test since, there is none.
	UDPTested time.Time
	UDPPassed bool
	// of is the outbound the results are of (GiveBack)
	of adapter.Outbound
}

// BalanceMember is a member a URL test balances over and the devices with open connections on it.
type BalanceMember struct {
	Tag     string
	Devices int
}

// OutboundStates tells the state of the outbounds of the tags; one the instance does not have is
// not there.
func (i *Instance) OutboundStates(tags []string) (map[string]OutboundState, error) {
	if !i.enter() {
		return nil, ErrClosed
	}
	defer i.leave()
	states := make(map[string]OutboundState, len(tags))
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return states, nil
	}
	rounds, noNetwork := roundsOf(manager), i.networkPaused()
	for _, tag := range tags {
		if _, known := states[tag]; known {
			continue
		}
		if outbound, found := manager.Outbound(tag); found {
			state := stateOf(outbound)
			state.Rounds, state.NoNetwork = rounds(tag) && !noNetwork, noNetwork
			states[tag] = state
		}
	}
	return states, nil
}

func stateOf(outbound adapter.Outbound) OutboundState {
	state := OutboundState{of: outbound, Type: outbound.Type(), UDP: slices.Contains(outbound.Network(), N.NetworkUDP)}
	if members, isGroup := outbound.(adapter.OutboundGroup); isGroup {
		state.Group = true
		if chosen := members.Selected(N.NetworkTCP); chosen != nil {
			state.Now = chosen.Tag()
		}
		// a group says it takes UDP whatever its members do
		if chosen := members.Selected(N.NetworkUDP); chosen != nil && slices.Contains(chosen.Network(), N.NetworkUDP) {
			state.NowUDP = chosen.Tag()
		}
		state.UDP = state.NowUDP != ""
		if test, isTest := outbound.(*urltestgroup.URLTest); isTest {
			state.Mode = test.Mode()
			for _, member := range test.Balance() {
				state.Balance = append(state.Balance, BalanceMember{Tag: member.Tag, Devices: member.Devices})
			}
		}
	}
	// the results are kept by the tag of the server itself: that of a group is of the member it
	// chose
	tested := group.RealTag(outbound, N.NetworkTCP)
	if passed := history.storage.LoadURLTestHistory(tested); passed != nil {
		state.Passed, state.Delay = passed.Time, passed.Delay
	}
	if failed, found := history.storage.LoadURLTestFailure(tested); found {
		state.Failed = failed
	}
	if udp, found := history.storage.LoadUDPResult(group.RealTag(outbound, N.NetworkUDP)); found {
		state.UDPTested, state.UDPPassed = udp.At, udp.Passed
	}
	return state
}

// roundsOf tells of the outbounds of an instance which are tested by the rounds of a URL test now, and
// come to a new result by themselves (urltestgroup.RoundsRun). It is asked once for each group and not
// for each of its members: every such question goes over all outbounds.
func roundsOf(manager adapter.OutboundManager) func(tag string) bool {
	tested := make(map[string]bool)
	for _, outbound := range manager.Outbounds() {
		members, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup || !urltestgroup.RoundsRun(manager, outbound.Tag()) {
			continue
		}
		tested[outbound.Tag()] = true
		for _, member := range members.All() {
			tested[member] = true
		}
	}
	return func(tag string) bool { return tested[tag] }
}

// networkPaused tells that the engine knows of no network: its rounds wait for one.
func (i *Instance) networkPaused() bool {
	manager := service.FromContext[pause.Manager](i.ctx)
	return manager != nil && manager.IsNetworkPaused()
}
