package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
)

// The outbounds of the sing-box that runs, for the page and the commands (api.OutboundBackend):
// each asks the instance that runs, from any goroutine, and is answered false when none does, or
// when it was replaced meanwhile.

// Outbounds lists the outbounds of what runs as the Clash API of sing-box does.
func (s *Supervisor) Outbounds() (json.RawMessage, bool) {
	live := s.liveInstance()
	if live == nil {
		return nil, false
	}
	listed, err := live.Outbounds()
	return listed, err == nil
}

// TestOutbound tests an outbound of what runs with a URL.
func (s *Supervisor) TestOutbound(tag string, link string, wait time.Duration) (api.OutboundTest, bool) {
	live := s.liveInstance()
	if live == nil {
		return api.OutboundTest{}, false
	}
	delay, err := live.TestOutbound(tag, link, wait)
	switch {
	case errors.Is(err, engine.ErrClosed):
		return api.OutboundTest{}, false
	case err != nil:
		return api.OutboundTest{Error: err.Error()}, true
	}
	return api.OutboundTest{Delay: int(delay)}, true
}

// TestGroup makes a round of a URL test of what runs.
func (s *Supervisor) TestGroup(ctx context.Context, tag string, wait time.Duration) (api.GroupTest, bool) {
	live := s.liveInstance()
	if live == nil {
		return api.GroupTest{}, false
	}
	delays, err := live.TestGroup(ctx, tag, wait)
	s.detector.testEnded()
	switch {
	case errors.Is(err, engine.ErrClosed):
		return api.GroupTest{}, false
	case errors.Is(err, engine.ErrNoNetwork):
		return api.GroupTest{NotTested: true}, true
	case err != nil:
		return api.GroupTest{Error: err.Error()}, true
	}
	return api.GroupTest{Delays: delays}, true
}

// Choose gives a selector of what runs its choice.
func (s *Supervisor) Choose(selector string, member string) (api.Choice, bool) {
	live := s.liveInstance()
	if live == nil {
		return api.Choice{}, false
	}
	err := live.Choose(selector, member)
	switch {
	case err == nil:
		return api.Choice{}, true
	case errors.Is(err, engine.ErrNoOutbound):
		return api.Choice{Error: api.ChoiceNoGroup}, true
	case errors.Is(err, engine.ErrNotSelector):
		return api.Choice{Error: api.ChoiceNotSelector}, true
	case errors.Is(err, engine.ErrNoMember):
		return api.Choice{Error: api.ChoiceNoMember}, true
	}
	return api.Choice{}, false
}
