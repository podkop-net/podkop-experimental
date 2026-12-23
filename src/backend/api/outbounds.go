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

// OutboundTest is what a test of an outbound with one URL came to: its delay in milliseconds, or why
// there is none, in the words of the engine.
type OutboundTest struct {
	Delay int    `json:"delay,omitempty"`
	Error string `json:"error,omitempty"`
}

// ServerTest is what a test of a server came to: the test its URL test makes (engine.TestServer).
type ServerTest struct {
	// Result is a code below, Tag the server that was tested: with the tag of a group the one its
	// connections went to.
	Result string `json:"result"`
	Tag    string `json:"tag,omitempty"`
	// Delay is the delay the server has now, in milliseconds, when it passed.
	Delay int `json:"delay,omitempty"`
	// Round tells that the failure began a round of all the servers of the rule, whose results come in
	// the next half minute.
	Round bool `json:"round,omitempty"`
	// Asked is the check URL the delay is of, Silent are those that did not answer: of a server without
	// a URL test only.
	Asked  string   `json:"asked,omitempty"`
	Silent []string `json:"silent,omitempty"`
}

// The codes of ServerTest.
const (
	TestPassed = "passed"
	TestFailed = "failed"
	// TestNotFinished: the server had not answered when the time of the call was over. The test goes on
	// and writes what it finds.
	TestNotFinished = "not_finished"
	// TestNotTested: nothing changed: the router has no network, the line of the provider is out (also when
	// that was found after the test failed), or the rounds of its URL test test it.
	TestNotTested = "not_tested"
	// TestUnknown: there is no such outbound any more.
	TestUnknown = "unknown"
)

// ServerState is what the last test of a server came to, for the list of the servers.
type ServerState struct {
	// Result is answer, silent or old; Delay is there when the last test passed, also when it is old.
	Result string `json:"result"`
	Delay  int    `json:"delay,omitempty"`
	Age    *int   `json:"age_s,omitempty"`
	// AtRest: nobody tests it now but who asks for it.
	AtRest bool `json:"at_rest,omitempty"`
}

// GroupTest is what a round of a URL test came to: the delays in milliseconds of the members that
// answered, by their tags, none while a round of it was under way; or why it was not made. NotTested:
// there is no network, so no server was tested, and what is known of them stays.
type GroupTest struct {
	Delays    map[string]uint16 `json:"delays"`
	NotTested bool              `json:"not_tested,omitempty"`
	Error     string            `json:"error,omitempty"`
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
	// ServerStates tell what the last test of each server came to, by its tag; one that was never
	// tested is not there.
	ServerStates() (map[string]ServerState, bool)
	// TestServer tests a server as its URL test does, and is waited for no longer than wait: the test
	// goes on then. The tag may be that of a group.
	TestServer(tag string, wait time.Duration) (ServerTest, bool)
	// TestOutbound tests an outbound with one URL for at most wait.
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
	mux.HandleFunc("GET /outbounds/states", func(writer http.ResponseWriter, request *http.Request) {
		states, running := backend.ServerStates()
		if !running {
			http.Error(writer, errNothingRuns.Error(), http.StatusServiceUnavailable)
			return
		}
		answer(writer, states)
	})
	mux.HandleFunc("POST /outbounds/test-server", asked(func(_ context.Context, asked outboundAsked) (any, bool) {
		return outboundAnswer(backend.TestServer(asked.Tag, asked.wait()))
	}))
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

// ServerStates tell what the last test of each server came to; an error when nothing runs.
func (c Client) ServerStates() (map[string]ServerState, error) {
	states := make(map[string]ServerState)
	err := c.call(http.MethodGet, "/outbounds/states", stateWait, &states)
	if err != nil {
		return nil, err
	}
	return states, nil
}

// TestServer tests a server and waits for the end of the test for at most wait; the answer is waited
// for within patience.
func (c Client) TestServer(tag string, wait time.Duration, patience time.Duration) (*ServerTest, error) {
	return asked[ServerTest](c, "/outbounds/test-server", patience, outboundAsked{Tag: tag, WaitMS: wait.Milliseconds()})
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

// ServerStates is Client.ServerStates.
func (d Direct) ServerStates() (map[string]ServerState, error) {
	return ask(d, stateWait, func(context.Context) (map[string]ServerState, error) {
		states, running := d.Backend.ServerStates()
		if !running {
			return nil, errNothingRuns
		}
		return states, nil
	})
}

// TestServer is Client.TestServer.
func (d Direct) TestServer(tag string, wait time.Duration, patience time.Duration) (*ServerTest, error) {
	return ask(d, patience, func(context.Context) (*ServerTest, error) {
		return whileRunning(d.Backend.TestServer(tag, wait))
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
