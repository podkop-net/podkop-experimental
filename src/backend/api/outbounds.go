package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The outbounds of the sing-box that runs, asked of the backend, which has it in its own process:
// their list, a test of one, a round of a group, the choice of a selector. They came over HTTP
// from the Clash API of sing-box, on its port 9090: with the port taken by another program, or an
// API that did not listen, the page had no servers while the traffic went on.

// OutboundTest is what a test of an outbound came to: its delay in milliseconds, or why there is
// none, in the words of the engine.
type OutboundTest struct {
	Delay int    `json:"delay,omitempty"`
	Error string `json:"error,omitempty"`
}

// GroupTest is what a round of a URL test came to: the delays in milliseconds of the members that
// answered, by their tags, none while a round of it was under way; or why it was not made.
type GroupTest struct {
	Delays map[string]uint16 `json:"delays"`
	Error  string            `json:"error,omitempty"`
}

// Choice is what a choice given to a selector came to: a code, empty when it was taken.
type Choice struct {
	Error string `json:"error,omitempty"`
}

// The codes of Choice.
const (
	ChoiceNoGroup     = "group_not_found"
	ChoiceNotSelector = "not_a_selector"
	ChoiceNoMember    = "proxy_not_found"
)

// OutboundBackend is what the backend answers of the outbounds of the sing-box that runs. The last
// value is false when none runs.
type OutboundBackend interface {
	// Outbounds lists them as GET /proxies of the Clash API does (engine.Instance.Outbounds).
	Outbounds() (json.RawMessage, bool)
	// TestOutbound tests one with a URL for at most wait.
	TestOutbound(tag string, link string, wait time.Duration) (OutboundTest, bool)
	// TestGroup makes a round of a URL test for at most wait.
	TestGroup(ctx context.Context, tag string, wait time.Duration) (GroupTest, bool)
	// Choose gives a selector its choice.
	Choose(selector string, member string) (Choice, bool)
}

// errNothingRuns is the answer when no sing-box runs.
var errNothingRuns = E.New("sing-box does not run")

// outboundAsked is the body of a request about an outbound.
type outboundAsked struct {
	Tag    string `json:"tag"`
	URL    string `json:"url,omitempty"`
	Member string `json:"member,omitempty"`
	WaitMS int64  `json:"wait_ms,omitempty"`
}

func (a outboundAsked) wait() time.Duration { return time.Duration(a.WaitMS) * time.Millisecond }

// serveOutbounds puts the routes of OutboundBackend on the socket.
func serveOutbounds(mux *http.ServeMux, backend OutboundBackend, answer func(writer http.ResponseWriter, value any)) {
	asked := func(answered func(ctx context.Context, asked outboundAsked) (any, bool)) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			var body outboundAsked
			if json.NewDecoder(io.LimitReader(request.Body, 64<<10)).Decode(&body) != nil || body.Tag == "" {
				http.Error(writer, "the request is not JSON", http.StatusBadRequest)
				return
			}
			value, running := answered(request.Context(), body)
			if !running {
				http.Error(writer, errNothingRuns.Error(), http.StatusServiceUnavailable)
				return
			}
			answer(writer, value)
		}
	}
	mux.HandleFunc("GET /outbounds", func(writer http.ResponseWriter, request *http.Request) {
		listed, running := backend.Outbounds()
		if !running {
			http.Error(writer, errNothingRuns.Error(), http.StatusServiceUnavailable)
			return
		}
		// as it is: an encoder would write the & of a name as \u0026
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(listed)
	})
	mux.HandleFunc("POST /outbounds/test", asked(func(_ context.Context, asked outboundAsked) (any, bool) {
		return outboundAnswer(backend.TestOutbound(asked.Tag, asked.URL, asked.wait()))
	}))
	mux.HandleFunc("POST /outbounds/round", asked(func(ctx context.Context, asked outboundAsked) (any, bool) {
		return outboundAnswer(backend.TestGroup(ctx, asked.Tag, asked.wait()))
	}))
	mux.HandleFunc("POST /outbounds/choose", asked(func(_ context.Context, asked outboundAsked) (any, bool) {
		return outboundAnswer(backend.Choose(asked.Tag, asked.Member))
	}))
}

func outboundAnswer[T any](value T, running bool) (any, bool) { return value, running }

// Outbounds lists the outbounds of the sing-box that runs, as GET /proxies of its Clash API does;
// an error when none runs, or none answers within patience.
func (c Client) Outbounds(patience time.Duration) (json.RawMessage, error) {
	var listed json.RawMessage
	err := c.call(http.MethodGet, "/outbounds", patience, &listed)
	return listed, err
}

// TestOutbound tests an outbound with a URL for at most wait; the answer is waited for within
// patience.
func (c Client) TestOutbound(tag string, link string, wait time.Duration, patience time.Duration) (*OutboundTest, error) {
	return asked[OutboundTest](c, "/outbounds/test", patience, outboundAsked{Tag: tag, URL: link, WaitMS: wait.Milliseconds()})
}

// TestGroup makes a round of a URL test for at most wait; the answer is waited for within patience.
func (c Client) TestGroup(tag string, wait time.Duration, patience time.Duration) (*GroupTest, error) {
	return asked[GroupTest](c, "/outbounds/round", patience, outboundAsked{Tag: tag, WaitMS: wait.Milliseconds()})
}

// Choose gives a selector its choice.
func (c Client) Choose(selector string, member string) (*Choice, error) {
	return asked[Choice](c, "/outbounds/choose", chooseWait, outboundAsked{Tag: selector, Member: member})
}

// chooseWait is how long the choice of a selector is waited for: it is written to the cache file.
const chooseWait = 10 * time.Second

func asked[T any](c Client, path string, patience time.Duration, body outboundAsked) (*T, error) {
	result := new(T)
	if err := c.send(http.MethodPost, path, patience, body, result); err != nil {
		return nil, err
	}
	return result, nil
}

// Outbounds is Client.Outbounds.
func (d Direct) Outbounds(patience time.Duration) (json.RawMessage, error) {
	return ask(d, patience, func(context.Context) (json.RawMessage, error) {
		listed, running := d.Backend.Outbounds()
		if !running {
			return nil, errNothingRuns
		}
		return listed, nil
	})
}

// TestOutbound is Client.TestOutbound.
func (d Direct) TestOutbound(tag string, link string, wait time.Duration, patience time.Duration) (*OutboundTest, error) {
	return ask(d, patience, func(context.Context) (*OutboundTest, error) {
		return whileRunning(d.Backend.TestOutbound(tag, link, wait))
	})
}

// TestGroup is Client.TestGroup.
func (d Direct) TestGroup(tag string, wait time.Duration, patience time.Duration) (*GroupTest, error) {
	return ask(d, patience, func(ctx context.Context) (*GroupTest, error) {
		return whileRunning(d.Backend.TestGroup(ctx, tag, wait))
	})
}

// Choose is Client.Choose.
func (d Direct) Choose(selector string, member string) (*Choice, error) {
	return ask(d, chooseWait, func(context.Context) (*Choice, error) {
		return whileRunning(d.Backend.Choose(selector, member))
	})
}

// whileRunning is an answer of the sing-box that runs, an error when none does.
func whileRunning[T any](value T, running bool) (*T, error) {
	if !running {
		return nil, errNothingRuns
	}
	return &value, nil
}
