package detect

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// lineProber takes connections at the addresses of up, refuses those of refused at once, and leaves every
// other one without an answer.
type lineProber struct {
	Prober
	up, refused []string
	access      sync.Mutex
	asked       []string
}

func (p *lineProber) Reachable(ctx context.Context, address string) bool {
	p.access.Lock()
	p.asked = append(p.asked, address)
	p.access.Unlock()
	switch {
	case slices.Contains(p.up, address):
		time.Sleep(20 * time.Millisecond)
		return true
	case !slices.Contains(p.refused, address):
		<-ctx.Done()
	}
	return false
}

// The line carries something when an address of the uplink check takes a connection, or a server does. No
// server is asked while the addresses answer; without an answer it takes the time limit of one connect.
func TestLineCarries(t *testing.T) {
	servers := []Server{{Destination: "192.0.2.1:443"}, {Destination: "192.0.2.2:443"}}
	for name, test := range map[string]struct {
		up, refused []string
		want        bool
		took        time.Duration
		asked       int
	}{
		"an address answers":           {up: uplinkAddresses[1:], want: true, took: 20 * time.Millisecond, asked: 2},
		"a server does":                {up: []string{"192.0.2.2:443"}, want: true, took: lineSecondSYN + 20*time.Millisecond, asked: 4},
		"nothing answers":              {took: tcpTimeout, asked: 4},
		"the router has no way out":    {refused: append([]string{"192.0.2.1:443", "192.0.2.2:443"}, uplinkAddresses...), asked: 4},
		"addresses refused, a server":  {up: []string{"192.0.2.1:443"}, refused: uplinkAddresses, want: true, took: 20 * time.Millisecond, asked: 4},
		"one address refused, no more": {refused: uplinkAddresses[:1], took: tcpTimeout, asked: 4},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				prober := &lineProber{up: test.up, refused: test.refused}
				began := time.Now()
				require.Equal(t, test.want, LineCarries(t.Context(), prober, servers))
				require.Equal(t, test.took, time.Since(began))
				synctest.Wait()
				require.Len(t, prober.asked, test.asked)
			})
		})
	}
}

// Of the servers those are asked that a connect past the engine reaches, each destination once and not
// more than a probe asks at once. No name is looked up.
func TestLineServers(t *testing.T) {
	servers := []Server{{Destination: "192.0.2.1:443"}, {Destination: "192.0.2.1:443", Tag: "again"}, {Destination: "server.example:443"},
		{Destination: "192.0.2.2:443", Kind: KindUDP}, {Destination: "192.0.2.3:443", Kind: KindNone}, {Destination: "192.0.2.4:443", Detour: "other"},
		{}, {Destination: "[2001:db8::1]:443", Kind: KindPooled}}
	require.Equal(t, []string{"192.0.2.1:443", "[2001:db8::1]:443"}, lineServers(servers))
	for port := range 20 {
		servers = append(servers, Server{Destination: "192.0.2.9:" + strconv.Itoa(port+1)})
	}
	require.Len(t, lineServers(servers), othersAsked)
}
