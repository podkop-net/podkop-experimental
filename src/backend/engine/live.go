package engine

import (
	"context"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badjson"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The outbounds of an instance while it runs: their list, a test of one, a round of a group, the
// choice of a selector. The page and the commands had these from the Clash API of sing-box over
// HTTP, on its port; here they are asked in process, with nothing listening for them. The
// answers are those of the Clash API (experimental/clashapi: proxies.go, api_meta_group.go), its
// JSON and its words included, but for one thing: a test is made with the URL it is given, where
// the Clash API takes its own default for an http:// one that no group of the outbound tests with.

// Why the engine did not test or choose, in the words of its Clash API.
var (
	ErrNoOutbound  = E.New("Resource not found")
	ErrTestTimeout = E.New("Timeout")
	ErrTestFailed  = E.New("An error occurred in the delay test")
	ErrNotSelector = E.New("Must be a Selector")
	ErrNoMember    = E.New("Selector update error: not found")
	// ErrNoNetwork is not of the Clash API: a round of its own makes every server of the group silent
	ErrNoNetwork = E.New("the router has no network")
)

// named are the outbounds and the endpoints that have a tag, in the order of the configuration.
func (i *Instance) named() ([]adapter.Outbound, adapter.OutboundManager, error) {
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return nil, nil, E.New("this sing-box has no outbounds")
	}
	var all []adapter.Outbound
	for _, outbound := range manager.Outbounds() {
		if outbound.Tag() != "" {
			all = append(all, outbound)
		}
	}
	if endpoints := service.FromContext[adapter.EndpointManager](i.ctx); endpoints != nil {
		for _, endpoint := range endpoints.Endpoints() {
			if endpoint.Tag() != "" {
				all = append(all, endpoint)
			}
		}
	}
	return all, manager, nil
}

// Outbounds lists the outbounds of the instance as GET /proxies of the Clash API does: a JSON
// object whose "proxies" has each by its tag, with its type, whether it carries UDP, the delay its
// URL tests last found, what its loss probes counted, and of a group its members and its choice.
func (i *Instance) Outbounds() ([]byte, error) {
	if !i.enter() {
		return nil, ErrClosed
	}
	defer i.leave()
	outbounds, manager, err := i.named()
	if err != nil {
		return nil, err
	}
	var listed badjson.JSONObject
	first := manager.Default().Tag()
	servers := make([]string, 0, len(outbounds))
	for _, outbound := range outbounds {
		switch outbound.Type() {
		case C.TypeDirect, C.TypeBlock, C.TypeDNS:
			continue
		}
		if outbound.Tag() == first {
			servers = slices.Insert(servers, 0, first)
		} else {
			servers = append(servers, outbound.Tag())
		}
	}
	listed.Put("GLOBAL", map[string]any{
		"type": "Fallback", "name": "GLOBAL", "udp": true, "history": []*adapter.URLTestHistory{}, "all": servers, "now": first,
	})
	for _, outbound := range outbounds {
		listed.Put(outbound.Tag(), describe(outbound))
	}
	var answer badjson.JSONObject
	answer.Put("proxies", &listed)
	return answer.MarshalJSON()
}

// describe is an outbound in the list (the proxyInfo of the Clash API).
func describe(outbound adapter.Outbound) *badjson.JSONObject {
	var info badjson.JSONObject
	kind := C.ProxyDisplayName(outbound.Type())
	if outbound.Type() == C.TypeBlock {
		kind = "Reject"
	}
	info.Put("type", kind)
	info.Put("name", outbound.Tag())
	info.Put("udp", slices.Contains(outbound.Network(), N.NetworkUDP))
	tag := group.RealTag(outbound, N.NetworkTCP)
	found := []*adapter.URLTestHistory{}
	if result := history.storage.LoadURLTestHistory(tag); result != nil {
		found = append(found, result)
	}
	info.Put("history", found)
	if loss := lossOf(tag); loss != nil {
		info.Put("loss", loss)
	}
	if test, isTest := outbound.(*urltestgroup.URLTest); isTest {
		if mode := test.Mode(); mode != "fastest" {
			info.Put("mode", mode)
		}
		if balance := test.Balance(); balance != nil {
			info.Put("balance", balance)
		}
	}
	if members, isGroup := outbound.(adapter.OutboundGroup); isGroup {
		now := ""
		if chosen := members.Selected(N.NetworkTCP); chosen != nil {
			now = chosen.Tag()
		}
		info.Put("now", now)
		info.Put("all", members.All())
		if test, isTest := outbound.(*urltestgroup.URLTest); isTest && len(test.Fallbacks()) > 0 {
			info.Put("fallbacks", test.Fallbacks())
		}
	}
	return &info
}

// lossOf is what the loss probes of a tag counted (the lossInfo of the Clash API); nil when there
// was no probe.
func lossOf(tag string) *badjson.JSONObject {
	now := time.Now()
	windows, notCounted := history.storage.LossWindows(tag, now), history.storage.LossNotCounted(tag)
	if len(windows) == 0 && notCounted.IsZero() {
		return nil
	}
	var info badjson.JSONObject
	list := make([]map[string]any, 0, len(windows))
	for _, window := range windows {
		list = append(list, map[string]any{"hours": window.Hours, "probes": window.Probes, "segments": window.Segments, "lost": window.Lost})
	}
	info.Put("windows", list)
	if rtt := history.storage.LossRTT(tag, now); rtt > 0 {
		info.Put("rtt", rtt.Milliseconds())
	}
	if !notCounted.IsZero() {
		info.Put("not_counted", notCounted)
	}
	return &info
}

// TestOutbound tests an outbound with a URL ("": the engine's own) for at most wait and returns
// its delay in milliseconds: one question of the test of what goes without a proxy, which asks all
// the check URLs at once (a server is tested by TestServer). The result is kept as the Clash API
// keeps it: the groups that hold the outbound choose again by it, but the delay of an outbound that
// is the median of several rounds stays, which one test is not. A test the end of the instance cut
// is no result.
func (i *Instance) TestOutbound(tag string, link string, wait time.Duration) (uint16, error) {
	if !i.enter() {
		return 0, ErrClosed
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return 0, ErrNoOutbound
	}
	outbound, found := manager.Outbound(tag)
	if !found {
		return 0, ErrNoOutbound
	}
	ctx, cancel := context.WithTimeout(i.ctx, wait)
	defer cancel()
	delay, err := urltest.URLTest(ctx, link, outbound)
	if i.ctx.Err() != nil {
		return 0, ErrClosed
	}
	tested := group.RealTag(outbound, N.NetworkTCP)
	switch {
	case history.storage.URLTestSmoothed(tested):
	case err != nil:
		history.storage.StoreURLTestFailure(tested, time.Now())
	default:
		history.storage.StoreURLTestHistory(tested, &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
	}
	chooseAgain(manager, tested)
	switch {
	case ctx.Err() != nil:
		return 0, ErrTestTimeout
	case err != nil || delay == 0:
		return 0, ErrTestFailed
	}
	return delay, nil
}

// chooseAgain has the URL tests that hold the outbound of a tag choose by the results there are now.
func chooseAgain(manager adapter.OutboundManager, tag string) {
	for _, other := range manager.Outbounds() {
		if test, isTest := other.(adapter.URLTestGroup); isTest && holds(manager, test, tag, map[string]bool{other.Tag(): true}) {
			test.PerformUpdateCheck()
		}
	}
}

// holds tells whether a group has the outbound of a tag among its members, itself or through a
// group in it (the groupContains of the Clash API).
func holds(manager adapter.OutboundManager, members adapter.OutboundGroup, tag string, seen map[string]bool) bool {
	for _, name := range members.All() {
		if name == tag {
			return true
		}
		member, found := manager.Outbound(name)
		if !found {
			continue
		}
		if group.RealTag(member, N.NetworkTCP) == tag {
			return true
		}
		inner, isGroup := member.(adapter.OutboundGroup)
		if !isGroup || seen[name] {
			continue
		}
		seen[name] = true
		if holds(manager, inner, tag, seen) {
			return true
		}
	}
	return false
}

// TestGroup makes a round of a URL test now, for at most wait, and returns the delays of the
// members that passed, by tag, in milliseconds; none when a round of it is under way. It ends with
// the context. No round is made without a network (unreached): it would find every server silent and
// take the delays they have.
func (i *Instance) TestGroup(ctx context.Context, tag string, wait time.Duration) (map[string]uint16, error) {
	if !i.enter() {
		return nil, ErrClosed
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return nil, ErrNoOutbound
	}
	outbound, _ := manager.Outbound(tag)
	test, isTest := outbound.(adapter.URLTestGroup)
	if !isTest {
		return nil, ErrNoOutbound
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	stop := context.AfterFunc(i.ctx, cancel)
	defer stop()
	if i.unreached(ctx, manager, test) {
		return nil, ErrNoNetwork
	}
	delays, err := test.URLTest(ctx)
	if i.ctx.Err() != nil {
		return nil, ErrClosed
	}
	return delays, err
}

// unreached tells that a round of a group could test nothing, as there is no network. Where the routes
// are in another table than the main one the engine sees no network for good, and a member that passed a
// test since proves it wrong: the group judges that at the test of one of them, the one that passed last
// (urltestgroup.TestMember). That test is not waited for: a member that has just died takes longer than
// the whole answer may, and the round, which begins at once, waits for a test it finds under way. With no
// result at all there is nothing to lose, and the round is made: it may be the one that finds the way.
func (i *Instance) unreached(ctx context.Context, manager adapter.OutboundManager, members adapter.OutboundGroup) bool {
	if !i.networkPaused() {
		return false
	}
	var last string
	var at time.Time
	for _, name := range members.All() {
		member, found := manager.Outbound(name)
		if !found {
			continue
		}
		tag := group.RealTag(member, N.NetworkTCP)
		if passed := history.storage.LoadURLTestHistory(tag); passed != nil && passed.Time.After(at) {
			last, at = tag, passed.Time
		}
	}
	over, cancel := context.WithCancel(ctx)
	cancel()
	return last != "" && urltestgroup.TestMember(over, manager, last, true).Result == urltestgroup.MemberNotTested
}

// Choose gives a selector its choice, which the cache file keeps.
func (i *Instance) Choose(selector string, member string) error {
	if !i.enter() {
		return ErrClosed
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return ErrNoOutbound
	}
	outbound, found := manager.Outbound(selector)
	if !found {
		return ErrNoOutbound
	}
	choosing, isSelector := outbound.(*group.Selector)
	if !isSelector {
		return ErrNotSelector
	}
	if !choosing.SelectOutbound(member) {
		return ErrNoMember
	}
	return nil
}
