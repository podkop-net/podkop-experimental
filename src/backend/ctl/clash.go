package ctl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
)

// engineCaller asks the backend that runs of the outbounds of its sing-box: their list, their
// tests, the choice of a selector (api.OutboundBackend). What runs beside them, the tags among it
// (api.Facts), it asks once, at the first use. With no backend, or one that runs no sing-box, every
// call answers nothing.
type engineCaller struct {
	client daemon
	once   sync.Once
	facts  api.Facts
}

func (c *engineCaller) ask() {
	c.once.Do(func() {
		if facts, _ := c.client.Facts(); facts != nil {
			c.facts = *facts
		}
	})
}

// tags tell what the outbounds of the configuration that runs are; nil when no backend
// tells.
func (c *engineCaller) tags() *plan.Tags {
	c.ask()
	var tags plan.Tags
	if len(c.facts.Tags) == 0 || json.Unmarshal(c.facts.Tags, &tags) != nil {
		return nil
	}
	return &tags
}

// list are the outbounds as GET /proxies of the Clash API has them; nil when none runs.
func (c *engineCaller) list(patience time.Duration) []byte {
	listed, err := c.client.Outbounds(patience)
	if err != nil {
		return nil
	}
	return listed
}

// round makes a round of a URL test for at most wait: the delays of the members that answered, none
// while a round was under way; the error of the engine, or that nothing answered (false).
func (c *engineCaller) round(tag string, wait time.Duration, patience time.Duration) (delays map[string]uint16, failure string, answered bool) {
	result, err := c.client.TestGroup(tag, wait, patience)
	if err != nil {
		return nil, "", false
	}
	return result.Delays, result.Error, true
}

// upgradeDashboard makes sing-box download the dashboard of GitHub (Yacd-meta) and put it in place
// of the one it serves, through its direct outbound, as the button of the dashboard asks: POST
// /upgrade/ui of its Clash API, which serves it. It is the one thing left to that API, for it is
// of the dashboard alone. The status is 0 when the API does not answer.
func (c *engineCaller) upgradeDashboard() (status int, content []byte) {
	c.ask()
	if c.facts.ClashAPI == "" {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+c.facts.ClashAPI+"/upgrade/ui", nil)
	if err != nil {
		return 0, nil
	}
	if c.facts.ClashSecret != "" {
		request.Header.Set("Authorization", "Bearer "+c.facts.ClashSecret)
	}
	transport := &http.Transport{DisableKeepAlives: true, Proxy: nil}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return 0, nil
	}
	defer response.Body.Close()
	content, _ = io.ReadAll(io.LimitReader(response.Body, 64<<10))
	return response.StatusCode, content
}
