package engine

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxdialer "github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The test of one server somebody asks for: the page, a command, the block detector after a probe. It
// is the test the rounds of its URL test make, and what it finds is written where theirs is, so that
// the page, the dashboard YACD and the choice of the groups all tell the same (chat 1844842: a server
// that had died kept its delay for hours, as the group at rest tested it no more, a test by hand of a
// server of several check URLs was dropped, and the check of the server left the number alone).

// The ends of a test of a server.
type TestEnd int

const (
	// TestLeft: it was not tested and nothing was written: there is no network, the rounds of its URL
	// test do it, or it is a block.
	TestLeft TestEnd = iota
	// TestUnfinished: it took longer than such a test is waited for; it goes on, and what it finds is
	// written. Or its group was replaced in the middle of it.
	TestUnfinished
	TestFailed
	TestPassed
)

// ServerTest is what a test of a server came to.
type ServerTest struct {
	// Tag is the outbound tested: of a group the one its connections went to.
	Tag string
	End TestEnd
	// Delay is the delay the server has now, in milliseconds, when it passed.
	Delay uint16
	// Asked is the check URL that delay is of, Silent are those that did not answer: of a server no URL
	// test holds only. The others are asked by their group, which tells the result alone.
	Asked  string
	Silent []string
}

const (
	// testSpacing is the least time between two connections of tests to one server: hellos one every
	// 2 s passed 20 of 20 where one a second passed 12 and 7 (hopSpacing of urltestgroup, which keeps
	// it between its own).
	testSpacing = 2 * time.Second
	// serverTestMost is how long a test of a server may take: two URLs, each up to the time limit of a
	// test, each after the spacing, and a second to spare.
	serverTestMost = 2*(C.TCPTimeout+testSpacing) + time.Second
)

// TestServer has the URL test that holds the outbound of a tag test it now, as one of its rounds
// would: with its check URLs, a second one when the first does not answer, and its limits; the groups
// choose again by the result. A server no URL test holds (the one server of a rule) is tested the same
// way with links. The tag of a group is that of the outbound it has chosen.
//
// probed is zero for a test somebody waits for. Else it is when a probe of the block detector last
// connected to the server, and the test is the one after it: 2 s from that connection, one such test at
// a time, and a server the rounds test is left to them.
func (i *Instance) TestServer(tag string, links []string, probed time.Time) (ServerTest, error) {
	if !i.enter() {
		return ServerTest{}, ErrClosed
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return ServerTest{}, ErrNoOutbound
	}
	outbound, found := manager.Outbound(tag)
	if found {
		outbound, found = manager.Outbound(group.RealTag(outbound, N.NetworkTCP))
	}
	if !found {
		return ServerTest{}, ErrNoOutbound
	}
	tested := ServerTest{Tag: outbound.Tag()}
	if outbound.Type() == C.TypeBlock {
		return tested, nil
	}
	if !probed.IsZero() {
		urltestgroup.NoteTest(manager, outbound, probed)
	}
	ctx, cancel := context.WithTimeout(i.ctx, serverTestMost)
	defer cancel()
	result := urltestgroup.TestMember(ctx, manager, tested.Tag, probed.IsZero())
	if i.ctx.Err() != nil {
		return ServerTest{}, ErrClosed
	}
	switch result.Result {
	case urltestgroup.MemberPassed:
		tested.End, tested.Delay = TestPassed, result.Delay
	case urltestgroup.MemberFailed:
		tested.End = TestFailed
	case urltestgroup.MemberNotFinished:
		tested.End = TestUnfinished
	case urltestgroup.MemberNoGroup:
		return i.testAlone(manager, outbound, links, probed)
	}
	return tested, nil
}

// aloneTest is a test of a server no URL test holds, while it runs.
type aloneTest struct {
	done   chan struct{}
	tested ServerTest
	err    error
}

// testAlone tests a server no URL test holds, and keeps the result by its tag, as the groups keep
// theirs. One test of it runs at a time: who asks for it meanwhile gets what that one finds.
func (i *Instance) testAlone(manager adapter.OutboundManager, outbound adapter.Outbound, links []string, last time.Time) (ServerTest, error) {
	i.aloneAccess.Lock()
	running, found := i.alone[outbound]
	if !found {
		running = &aloneTest{done: make(chan struct{}), err: ErrTestFailed}
		if i.alone == nil {
			i.alone = make(map[adapter.Outbound]*aloneTest)
		}
		i.alone[outbound] = running
	}
	i.aloneAccess.Unlock()
	if found {
		<-running.done
		return running.tested, running.err
	}
	defer func() {
		i.aloneAccess.Lock()
		delete(i.alone, outbound)
		i.aloneAccess.Unlock()
		close(running.done)
	}()
	running.tested, running.err = i.askAlone(manager, outbound, links, last)
	return running.tested, running.err
}

// askAlone asks the first of links through the outbound, and the second when it does not answer, the
// second no sooner than testSpacing after the first. Not when the name of the server got no reply:
// after a second lookup in a row without one the DNS client of the engine takes that DNS server for
// silent, and the queries of every rule to it fail at once. What goes out through an interface (type
// direct) looks up the name in the URL, and the next URL has another (nameUnanswered of urltestgroup).
func (i *Instance) askAlone(manager adapter.OutboundManager, outbound adapter.Outbound, links []string, last time.Time) (ServerTest, error) {
	tested := ServerTest{Tag: outbound.Tag(), End: TestFailed}
	for _, link := range links[:min(len(links), 2)] {
		if !last.IsZero() {
			select {
			case <-time.After(time.Until(last.Add(testSpacing))):
			case <-i.ctx.Done():
				return ServerTest{}, ErrClosed
			}
		}
		last = time.Now()
		urltestgroup.NoteTest(manager, outbound, last)
		ctx, cancel := context.WithTimeout(i.ctx, C.TCPTimeout)
		delay, err := urltest.URLTest(ctx, link, outbound)
		cancel()
		if i.ctx.Err() != nil {
			return ServerTest{}, ErrClosed
		}
		if err == nil {
			// a delay under a millisecond is 0, which the history takes for none
			tested.End, tested.Delay, tested.Asked = TestPassed, max(delay, 1), link
			break
		}
		tested.Silent = append(tested.Silent, link)
		if unanswered := (*boxdialer.UnansweredError)(nil); outbound.Type() != C.TypeDirect && errors.As(err, &unanswered) {
			break
		}
	}
	// a swap may have given the tag to another server meanwhile
	if now, found := manager.Outbound(tested.Tag); !found || now != outbound {
		return ServerTest{Tag: tested.Tag, End: TestUnfinished}, nil
	}
	switch {
	case tested.End == TestPassed:
		history.storage.StoreURLTestHistory(tested.Tag, &adapter.URLTestHistory{Time: time.Now(), Delay: tested.Delay})
	case i.networkPaused():
		// nothing answers without a network: that says nothing of the server
		tested.End = TestLeft
	default:
		history.storage.StoreURLTestFailure(tested.Tag, time.Now())
	}
	return tested, nil
}

// GiveBack forgets the failure a test of a server just found (TestServer), and gives the server the result
// it had before, with its time: whoever asked for the test found that it tells nothing of the server, as
// the line was out. The URL tests that hold it choose again. It tells whether it did: not when it had no
// result before, when it has a new one since, when the tag names another server by now, or when rounds test
// it again, which know better.
func (i *Instance) GiveBack(tag string, before OutboundState) bool {
	if !i.enter() {
		return false
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil || before.Passed.IsZero() || !before.Failed.IsZero() || urltestgroup.RoundsRun(manager, tag) {
		return false
	}
	if now, _ := manager.Outbound(tag); now == nil || now != before.of {
		return false
	}
	if _, failed := history.storage.LoadURLTestFailure(tag); !failed {
		return false
	}
	history.storage.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: before.Passed, Delay: before.Delay})
	if !before.UDPTested.IsZero() {
		history.storage.StoreUDPResult(tag, urltest.UDPResult{At: before.UDPTested, Passed: before.UDPPassed})
	}
	chooseAgain(manager, tag)
	return true
}

// ExtraRound has a URL test at rest make a round nobody asked for, and tells whether it began one. The
// engine holds the limit: one after a test of a server (TestServer) found a server silent that had
// answered, and with repeat also one an interval while no server of it answers.
func (i *Instance) ExtraRound(tag string, repeat bool) bool {
	if !i.enter() {
		return false
	}
	defer i.leave()
	manager := service.FromContext[adapter.OutboundManager](i.ctx)
	if manager == nil {
		return false
	}
	outbound, _ := manager.Outbound(tag)
	test, isTest := outbound.(*urltestgroup.URLTest)
	return isTest && test.ExtraRound(repeat)
}
