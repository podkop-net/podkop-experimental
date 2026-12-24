//go:build with_quic && with_utls

package supervisor

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/btstats"
	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/firewall"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/sockets"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The tests run a real sing-box of generated configurations: the DNS inbound at
// 127.0.0.42:53 and a transparent proxy inbound need root and the right to administer
// the network, as a container run with NET_ADMIN has them. What is outside
// sing-box, the firewall, the routing and dnsmasq, is a recorder here.

// recorder is a System that remembers what it was asked to do.
type recorder struct {
	calls []string
	// forwarding are the devices fw4 forwards to an uplink (System.Forwarding)
	forwarding []string
	plans      []*firewall.Plan
	firewalls  int
	// dnsOurs is whether dnsmasq asks the backend; routingGone and firewallGone make the
	// routing and the table look taken away
	dnsOurs                   bool
	routingGone, firewallGone bool
	// rulesLost takes rules out of a chain of the table (FirewallCount), until an update of the
	// firewall; dnsStamp is the stamp of the settings of dnsmasq ("stamp" when empty);
	// routingLookError is what a look at the routing fails with
	rulesLost        bool
	dnsStamp         string
	routingLookError error
	// ipv6 is whether the router has IPv6 (System.IPv6); routingErrorIPv6 is what setting up the
	// routing with IPv6 fails with, firewallFailsIPv6 makes the updates of the firewall with IPv6
	// fail
	ipv6              bool
	routingErrorIPv6  error
	firewallFailsIPv6 bool
	// firewallFails are the next updates of the firewall that fail, the table before them
	// staying as it was
	firewallFails int
	// secrets are the keys of the Clash API written into the settings
	secrets []string
	// bridged is whether bridged packets pass the IP firewall hooks (br_netfilter)
	bridged bool
	// devices are what netifd says the interface names stand for
	devices map[string]string
	// lan is the address of the LAN when it is not 127.0.0.1, noLAN that there is none
	lan   string
	noLAN bool
	// listening are the sockets that listen; nil: not known
	listening []sockets.Listener
	// portsTaken are the programs that hold the TCP addresses of mixed proxies (System.PortTaken)
	portsTaken map[string]string
	// dnsAtRouter are the addresses dnsmasq answers at (System.DNSAtRouter)
	dnsAtRouter []netip.Prefix
	// ntpNames are the names of the NTP servers of the router
	ntpNames []string
	// routingError is what setting up the routing fails with
	routingError error
	// dnsError is what the take-over of the DNS fails with, handOverError what leaving it to the
	// next backend does
	dnsError, handOverError error
	// uplinks are the devices RouteUplinks adds a rule for, once
	uplinks []string
	// noUplink: no interface has a default route; netifdSilent: netifd does not answer
	noUplink, netifdSilent bool
	// lanMoved: none of the source interfaces has an address
	lanMoved bool
	// endCause is what EndCause tells of any process
	endCause string
}

func (r *recorder) EndCause(int) string { return r.endCause }

func (r *recorder) Devices(names []string) map[string]string { return r.devices }
func (r *recorder) Forwarding() ([]string, bool)             { return r.forwarding, true }
func (r *recorder) Listening() []sockets.Listener            { return r.listening }
func (r *recorder) DNSAtRouter() []netip.Prefix              { return r.dnsAtRouter }
func (r *recorder) PortTaken(at netip.AddrPort) (string, bool) {
	program, taken := r.portsTaken[at.String()]
	return program, taken
}
func (r *recorder) PortFree(at netip.AddrPort) bool {
	_, taken := r.portsTaken[at.String()]
	return !taken
}

func (r *recorder) AllowBridgedTraffic() []string {
	if !r.bridged {
		return nil
	}
	r.bridged = false
	return []string{"net.bridge.bridge-nf-call-iptables"}
}

func (r *recorder) SetClashSecret(key string) error { r.secrets = append(r.secrets, key); return nil }
func (r *recorder) RoutingPresent(bool) (bool, error) {
	if r.routingLookError != nil {
		return false, r.routingLookError
	}
	return !r.routingGone, nil
}
func (r *recorder) IPv6() bool { return r.ipv6 }
func (r *recorder) FirewallCount() (firewall.Fingerprint, error) {
	if r.firewallGone {
		return firewall.Fingerprint{}, nil
	}
	rules := uint32(2)
	if r.rulesLost {
		rules = 1
	}
	return firewall.Fingerprint{Present: true, Table: 3, Chains: map[string]uint32{"mangle": rules, "proxy": 4}}, nil
}
func (r *recorder) DNSStamp() string { return cmp.Or(r.dnsStamp, "stamp") }

func (r *recorder) RouteUplinks() ([]string, error) {
	added := r.uplinks
	r.uplinks = nil
	return added, nil
}

func (r *recorder) DefaultRoute() (bool, bool) {
	return !r.noUplink && !r.netifdSilent, !r.netifdSilent
}

func (r *recorder) SourcesWithoutAddress(names []string, now []string) []string {
	if !r.lanMoved || len(now) == 0 {
		return nil
	}
	return names
}

func (r *recorder) NTPServerNames() []string { return r.ntpNames }

func (r *recorder) LANAddress() string {
	if r.noLAN {
		return ""
	}
	return cmp.Or(r.lan, "127.0.0.1")
}
func (r *recorder) ApplyRouting(ipv6 bool) error {
	call := "routing"
	if ipv6 {
		call = "routing ipv6"
	}
	r.calls = append(r.calls, call)
	if ipv6 && r.routingErrorIPv6 != nil {
		return r.routingErrorIPv6
	}
	return r.routingError
}
func (r *recorder) RemoveRouting() error  { r.calls = append(r.calls, "no routing"); return nil }
func (r *recorder) RemoveFirewall() error { r.calls = append(r.calls, "no firewall"); return nil }
func (r *recorder) TakeOverDNS() (bool, error) {
	r.calls = append(r.calls, "dns")
	if r.dnsError != nil {
		return false, r.dnsError
	}
	changed := !r.dnsOurs
	r.dnsOurs = true
	return changed, nil
}

func (r *recorder) HandOverDNS() (bool, error) {
	r.calls = append(r.calls, "dns stays")
	if r.handOverError != nil {
		r.dnsOurs = false
	}
	return r.handOverError != nil, r.handOverError
}
func (r *recorder) RestoreDNS(update bool) (bool, error) {
	r.calls = append(r.calls, "no dns")
	if update {
		r.calls[len(r.calls)-1] += " for an update"
	}
	changed := r.dnsOurs
	r.dnsOurs = false
	return changed, nil
}

func (r *recorder) ForgetBitTorrentFlows(which firewall.Forget) error {
	r.calls = append(r.calls, "forget bittorrent "+which.String())
	return nil
}

func (r *recorder) BitTorrentFlows() ([]btstats.Flow, error) { return nil, nil }
func (r *recorder) BitTorrentDrops() (btstats.Drops, error)  { return btstats.Drops{}, nil }

func (r *recorder) UpdateFirewall(previous *firewall.Plan, next *firewall.Plan) error {
	if previous == nil {
		r.calls = append(r.calls, "firewall")
	} else {
		r.calls = append(r.calls, "firewall update")
	}
	if r.firewallFails > 0 {
		r.firewallFails--
		return errors.New("the firewall fails")
	}
	if r.firewallFailsIPv6 && next.IPv6 {
		return errors.New("the firewall of IPv6 fails")
	}
	r.plans = append(r.plans, next)
	r.firewallGone, r.rulesLost = false, false
	return nil
}

func (r *recorder) take() []string {
	calls := r.calls
	r.calls = nil
	return calls
}

// watchRecorder is a watch of dnsmasq that records what it was asked.
type watchRecorder struct {
	access sync.Mutex
	asked  []string
}

func (w *watchRecorder) Kick(after time.Duration) {
	w.access.Lock()
	defer w.access.Unlock()
	w.asked = append(w.asked, "look after "+after.String())
}

func (w *watchRecorder) Settle(budget time.Duration) {
	w.access.Lock()
	defer w.access.Unlock()
	w.asked = append(w.asked, "settle within "+budget.String())
}

func (w *watchRecorder) take() []string {
	w.access.Lock()
	defer w.access.Unlock()
	asked := w.asked
	w.asked = nil
	return asked
}

type fixture struct {
	t          *testing.T
	directory  string
	system     *recorder
	watch      *watchRecorder
	supervisor *Supervisor
	// the log is written from the goroutines of the backend as well
	logAccess sync.Mutex
	log       []string
}

func newFixture(t *testing.T) *fixture {
	if os.Getuid() != 0 {
		t.Skip("not root")
	}
	f := &fixture{t: t, directory: t.TempDir(), system: new(recorder), watch: new(watchRecorder)}
	f.supervisor = New(Options{
		SettingsPath: filepath.Join(f.directory, "podkop"),
		RuleSetDir:   filepath.Join(f.directory, "rulesets"),
		StagingDir:   filepath.Join(f.directory, "candidate"),
		StatePath:    filepath.Join(f.directory, "state"),
		ConfigDir:    filepath.Join(f.directory, "run"),
		ReadyTimeout: 10 * time.Second,
		System:       f.system,
		Dnsmasq:      f.watch,
		Log: func(level string, message string) {
			f.logAccess.Lock()
			defer f.logAccess.Unlock()
			f.log = append(f.log, "["+level+"] "+message)
		},
	})
	return f
}

// settings writes the settings file: one section with a list of names, and what a test adds.
func (f *fixture) settings(settings string, section string) {
	text := "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n\toption update_interval '1d'\n" +
		// podkop 0.7 wrote the configuration where config_path named: the backend does not
		"\toption config_path '" + filepath.Join(f.directory, "config.json") + "'\n" +
		"\toption cache_path '" + filepath.Join(f.directory, "cache.db") + "'\n" + settings +
		"\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://u:p@203.0.113.15:1080#s5'\n" + section
	require.NoError(f.t, os.WriteFile(f.supervisor.options.SettingsPath, []byte(text), 0o644))
}

const oneName = "\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'one.lab.example'\n"

// answer asks the DNS inbound for a name and tells whether a FakeIP address came.
func answer(name string) bool {
	message := new(mDNS.Msg)
	message.SetQuestion(mDNS.Fqdn(name), mDNS.TypeA)
	response, _, err := (&mDNS.Client{Net: "udp", Timeout: time.Second}).Exchange(message, dataplane.DNSServer.String())
	if err != nil {
		return false
	}
	for _, record := range response.Answer {
		if address, isAddress := record.(*mDNS.A); isAddress && isFakeIP(address.A.String()) {
			return true
		}
	}
	return false
}

// isFakeIP tells an address of the FakeIP range: the engine gives them out from a place of
// the range drawn at its start (podkop-engine r31), not from its first address.
func isFakeIP(address string) bool {
	parsed, err := netip.ParseAddr(address)
	return err == nil && netip.MustParsePrefix("198.18.0.0/15").Contains(parsed)
}

// lines returns what was logged so far.
func (f *fixture) lines() []string {
	f.logAccess.Lock()
	defer f.logAccess.Unlock()
	return append([]string{}, f.log...)
}

func (f *fixture) logged(part string) bool {
	return f.count(part) > 0
}

// count tells how many lines logged so far have part.
func (f *fixture) count(part string) int {
	count := 0
	for _, line := range f.lines() {
		if strings.Contains(line, part) {
			count++
		}
	}
	return count
}

// kept is the content of a file of ConfigDir, "" when it is not there.
func (f *fixture) kept(name string) string {
	content, _ := os.ReadFile(filepath.Join(f.directory, "run", name))
	return string(content)
}

// state is the first word of the state file, after checking the process.
func (f *fixture) state() string {
	content, err := os.ReadFile(filepath.Join(f.directory, "state"))
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(content))
	if len(fields) != 3 || fields[1] != strconv.Itoa(os.Getpid()) {
		return "malformed: " + string(content)
	}
	return fields[0]
}

func TestBootApplyStop(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	// sing-box first, then the routing and the firewall, the DNS of the LAN last
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	require.True(t, answer("one.lab.example"))
	require.False(t, answer("two.lab.example"))
	first := s.current.instance
	require.Equal(t, string(s.current.result.Config), f.kept(RunningConfig), "the configuration that runs is kept for the user interface")
	// the state the page reads after an apply (get_status): what each boot or change came to,
	// the message of its log line, and when; since when the configuration that runs runs
	status := s.Status()
	require.True(t, status.Running)
	require.True(t, status.Last.OK, status.Last.Message)
	require.Regexp(t, `^started in \d+ ms$`, status.Last.Message)
	require.Equal(t, api.OutcomeStarted, status.Last.Code)
	require.False(t, status.LastAt.IsZero())
	require.Equal(t, status.LastAt, status.Since, "the boot started what runs")
	// each result is later than the one before; Since moves only when sing-box is replaced
	after := func(previous Status, replaced bool) Status {
		t.Helper()
		next := s.Status()
		require.True(t, next.LastAt.After(previous.LastAt), "%v is not after %v", next.LastAt, previous.LastAt)
		if replaced {
			require.Equal(t, next.LastAt, next.Since)
		} else {
			require.Equal(t, previous.Since, next.Since)
		}
		return next
	}

	// the same settings again: sing-box is left alone
	s.Apply()
	require.Same(t, first, s.current.instance)
	require.Equal(t, []string{"routing", "firewall update", "dns"}, f.system.take())
	status = after(status, false)
	require.True(t, status.Last.OK)
	require.Regexp(t, `^applied in \d+ ms, sing-box keeps running$`, status.Last.Message)
	require.Equal(t, api.OutcomeApplied, status.Last.Code)

	// a name added to a list: the configuration is the same, a file changes, and
	// sing-box reads it again by itself
	f.settings("", oneName+"\tlist user_domains 'two.lab.example'\n")
	s.Apply()
	require.Same(t, first, s.current.instance)
	require.Eventually(t, func() bool { return answer("two.lab.example") }, 10*time.Second, 100*time.Millisecond, "the new name of the list is not answered from FakeIP")
	require.True(t, answer("one.lab.example"))
	f.system.take()
	status = after(status, false)

	// another configuration: sing-box is replaced
	f.settings("\toption dns_rewrite_ttl '120'\n", oneName+"\tlist user_domains 'two.lab.example'\n")
	s.Apply()
	require.NotSame(t, first, s.current.instance)
	require.True(t, answer("two.lab.example"))
	require.Equal(t, []string{"routing", "firewall update", "dns"}, f.system.take())
	second := s.current.instance
	status = after(status, true)
	require.True(t, status.Last.OK)
	require.Regexp(t, `^applied in \d+ ms, sing-box runs the new configuration$`, status.Last.Message)
	require.Equal(t, api.OutcomeApplied, status.Last.Code)

	// settings that cannot be used change nothing
	f.settings("\toption dns_rewrite_ttl '120'\n\toption urltest_tolerance 'much'\n", strings.Replace(oneName, "one.lab.example", "three.lab.example", 1))
	s.Apply()
	require.Same(t, second, s.current.instance)
	require.True(t, f.logged("nothing is changed"), "%v", f.lines())
	require.Empty(t, f.system.take())
	require.True(t, answer("two.lab.example"))
	require.False(t, answer("three.lab.example"))
	status = after(status, false)
	require.True(t, status.Running, "what ran runs on")
	require.False(t, status.Last.OK)
	require.True(t, strings.HasPrefix(status.Last.Message, "the settings cannot be used, nothing is changed: "), status.Last.Message)
	require.True(t, f.logged(status.Last.Message), "the refusal is the message of the log line: %v", f.lines())
	require.Equal(t, api.OutcomeRefused, status.Last.Code)

	// a configuration sing-box builds and cannot start: a port of it is taken. The
	// previous configuration is started again.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	f.settings("\toption dns_rewrite_ttl '120'\n", strings.Replace(oneName, "one.lab.example", "four.lab.example", 1)+fmt.Sprintf("\toption mixed_proxy_enabled '1'\n\toption mixed_proxy_port '%d'\n", port))
	s.Apply()
	require.True(t, s.Running(), "%v", f.lines())
	require.True(t, f.logged("going back to the previous one"), "%v", f.lines())
	// who holds the port is told: this test, which listens there
	require.True(t, f.logged(fmt.Sprintf("127.0.0.1:%d (tcp) is taken: ", port)), "%v", f.lines())
	require.True(t, f.logged(fmt.Sprintf("(pid %d) on 127.0.0.1:%d", os.Getpid(), port)), "%v", f.lines())
	require.NotSame(t, second, s.current.instance)
	require.True(t, answer("two.lab.example"), "the previous configuration does not answer after the way back")
	require.False(t, answer("four.lab.example"))
	status = after(status, true)
	require.True(t, status.Running)
	require.False(t, status.Last.OK)
	require.True(t, strings.HasPrefix(status.Last.Message, "the new configuration does not come up, the previous one runs again: "), status.Last.Message)
	require.Equal(t, api.OutcomeReturned, status.Last.Code)
	f.system.take()
	// what is shown is what runs: the previous configuration; the refused one, with the
	// mixed proxy at the port that is taken, is beside it
	require.Equal(t, string(s.current.result.Config), f.kept(RunningConfig))
	takenPort := fmt.Sprintf(`"listen_port": %d`, port)
	require.Contains(t, f.kept(RejectedConfig), takenPort)
	require.NotContains(t, f.kept(RunningConfig), takenPort)

	// the configuration that runs is in the directory of the copies only: nothing is
	// written where the settings of podkop 0.7 named (config_path)
	_, err = os.Stat(filepath.Join(f.directory, "config.json"))
	require.True(t, os.IsNotExist(err), "a configuration outside the directory of the copies: %v", err)
	ran := string(s.current.result.Config)
	files, err := os.ReadDir(s.options.RuleSetDir)
	require.NoError(t, err)
	require.NotEmpty(t, files)

	// the stop gives the DNS of the LAN back before anything else, and leaves no rule-set
	// file; the configuration that ran is kept as the last one, nothing as running or
	// refused
	s.Stop()
	require.False(t, s.Running())
	require.Equal(t, []string{"no dns", "no firewall", "no routing"}, f.system.take())
	require.Empty(t, f.kept(RunningConfig))
	require.Empty(t, f.kept(RejectedConfig))
	require.Equal(t, ran, f.kept(LastConfig))
	require.False(t, answer("one.lab.example"))
	files, err = os.ReadDir(s.options.RuleSetDir)
	require.NoError(t, err)
	require.Empty(t, files)
}

// Settings without a key of the Clash API get one, written into them; settings saved
// without it again get the same one back, and sing-box keeps running.
func TestClashKey(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.Len(t, f.system.secrets, 1)
	key := f.system.secrets[0]
	require.Len(t, key, 32)
	require.Contains(t, string(s.current.result.Config), `"secret": "`+key+`"`)
	// the commands ask the API where it listens, with the key
	facts := s.Facts()
	require.Equal(t, "127.0.0.1:9090", facts.ClashAPI)
	require.Equal(t, key, facts.ClashSecret)
	require.JSONEq(t, `{"rules":{"main":{"name":"main","selector":"main-out"}},"outbounds":{"main-out":{"rule":"main"},"s5":{"source":"main_link"}}}`, string(facts.Tags),
		"what the outbounds are, for the page")
	first := s.current.instance
	s.Apply()
	require.Equal(t, []string{key, key}, f.system.secrets)
	require.Same(t, first, s.current.instance)
	// a key of the settings is the key, and none is written
	f.settings("\toption yacd_secret_key 'mine'\n", oneName)
	s.Apply()
	require.Len(t, f.system.secrets, 2)
	require.Contains(t, string(s.current.result.Config), `"secret": "mine"`)
	require.Equal(t, "mine", s.Facts().ClashSecret)
	s.Stop()
	require.Equal(t, api.Facts{}, s.Facts(), "nothing runs")

	// the next process finds the key in the settings; a save without it gets that key
	// back, and sing-box keeps running
	next := New(s.options)
	next.Boot()
	require.True(t, next.Running(), "%v", f.lines())
	defer next.Stop()
	running := next.current.instance
	f.settings("", oneName)
	next.Apply()
	require.Equal(t, "mine", f.system.secrets[len(f.system.secrets)-1])
	require.Len(t, f.system.secrets, 3)
	require.Same(t, running, next.current.instance)
}

// After a reboot /tmp is empty: settings whose lists sing-box downloads or reads itself
// write no rule-set file, and the directory of the cache file is made by the backend.
func TestCacheDirectoryIsMade(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	cache := filepath.Join(f.directory, "after-reboot", "sing-box", "cache.db")
	text := "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n" +
		"\toption cache_path '" + cache + "'\n" +
		"\nconfig section 'main'\n\toption connection_type 'proxy'\n\toption proxy_config_type 'url'\n\toption proxy_string 'socks5://203.0.113.15:1080'\n"
	require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(text), 0o644))
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	_, err := os.Stat(cache)
	require.NoError(t, err)
}

// The facts of a state are those of its plan; nothing runs, nothing is told.
func TestFactsOf(t *testing.T) {
	require.Equal(t, api.Facts{}, factsOf(nil))
	require.Equal(t, api.Facts{ClashAPI: "192.168.1.1:9090", ClashSecret: "k"}, factsOf(&running{result: &plan.Result{Dataplane: dataplane.Intent{ClashAPI: "192.168.1.1:9090", ClashSecret: "k"}}}))
	tags := plan.Tags{Rules: map[string]plan.RuleTags{"main": {Name: "Main", Selector: "Main-out"}}}
	require.JSONEq(t, `{"rules":{"main":{"name":"Main","selector":"Main-out"}},"outbounds":null}`,
		string(factsOf(&running{result: &plan.Result{Tags: tags}}).Tags))
}

// dont_touch_dhcp turned on gives back, at the apply, the dnsmasq the backend took.
func TestDontTouchDHCP(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	require.False(t, s.DNSTaken())
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.True(t, s.DNSTaken(), "the watch of dnsmasq keeps it running from the take-over")
	f.system.take()
	f.settings("\toption dont_touch_dhcp '1'\n", oneName)
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "no dns"}, f.system.take())
	require.True(t, f.logged("dont_touch_dhcp is on"), "%v", f.lines())
	require.False(t, s.DNSTaken())
}

// The stop gives the DNS of the LAN back: the watch of dnsmasq no longer keeps it running.
func TestDNSTakenEndsAtStop(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	require.True(t, s.DNSTaken())
	s.Stop()
	require.False(t, s.DNSTaken())
}

// A change of the mode of BitTorrent while the backend runs ends the connections past podkop the
// new mode takes another way, once the firewall has it (one the router offloads passes no rule of
// it): leaving bypass those podkop takes, the block of the whole LAN all of them. Not at a start,
// not with the same mode, not between the modes that take them as they were.
func TestBitTorrentModeChangeForgets(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\toption bittorrent 'bypass'\n", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "dns"}, f.system.take())
	f.settings("\toption bittorrent 'block'\n", oneName)
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "forget bittorrent intercepted", "dns"}, f.system.take())
	require.True(t, f.logged("BitTorrent went from the mode bypass to block: its connections past podkop were ended, and the mode block takes them"), "%v", f.lines())
	f.settings("\toption bittorrent 'block'\n\toption bittorrent_block_scope 'lan'\n", oneName)
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "forget bittorrent all", "dns"}, f.system.take())
	require.True(t, f.logged("BitTorrent went from the mode block to block of the whole LAN"), "%v", f.lines())
	f.settings("\toption bittorrent 'block'\n", oneName)
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "dns"}, f.system.take())
	f.settings("\toption bittorrent 'off'\n", oneName)
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update", "dns"}, f.system.take())
}

// The statistics of BitTorrent tell the mode the firewall has, from its update on (their first read
// comes later), and nothing once BitTorrent is off or the table is gone.
func TestBitTorrentStatsMode(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\toption bittorrent 'bypass'\n", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	report := s.BitTorrentStats()
	require.Equal(t, "bypass", report.Mode)
	require.NotNil(t, report.Rows)
	f.settings("\toption bittorrent 'block'\n\toption bittorrent_block_scope 'lan'\n", oneName)
	s.Apply()
	report = s.BitTorrentStats()
	require.Equal(t, "block", report.Mode)
	require.True(t, report.LAN)
	f.settings("\toption bittorrent 'off'\n", oneName)
	s.Apply()
	require.Empty(t, s.BitTorrentStats().Mode)
	f.settings("\toption bittorrent 'bypass'\n", oneName)
	s.Apply()
	require.Equal(t, "bypass", s.BitTorrentStats().Mode)
	s.Stop()
	require.Empty(t, s.BitTorrentStats().Mode)
}

// An update of the firewall that failed left the table of bypass in the kernel: the update after
// it, from no plan, still ends the connections bypass let past podkop.
func TestBitTorrentForgetsAfterAFailedUpdate(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\toption bittorrent 'bypass'\n", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	f.system.take()
	f.settings("\toption bittorrent 'block'\n", oneName)
	f.system.firewallFails = 1
	s.Apply()
	require.Equal(t, []string{"routing", "firewall update"}, f.system.take())
	s.refreshFirewall()
	require.Equal(t, []string{"routing", "firewall", "forget bittorrent intercepted", "dns"}, f.system.take())
}

// The firewall and the settings name the modes alike: the plan hands the name of the settings
// over as it is.
func TestBitTorrentModeNames(t *testing.T) {
	require.Equal(t, model.BitTorrentBypass, firewall.BitTorrentBypass)
	require.Equal(t, model.BitTorrentBlock, firewall.BitTorrentBlock)
	require.Equal(t, model.BitTorrentSection, firewall.BitTorrentSection)
}

// What the network took (a restart of netifd flushes the rule, the loopback going down
// takes the route) is put back, and only that.
func TestRestoreRouting(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	require.Equal(t, "nothing runs", s.restoreRouting())
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	f.system.take()
	require.Equal(t, "nothing was missing", s.restoreRouting())
	require.Equal(t, []string{"dns"}, f.system.take())
	f.system.routingGone, f.system.firewallGone = true, true
	message := s.restoreRouting()
	require.Contains(t, message, "the rule and the route of the routing table")
	require.Contains(t, message, "the firewall table")
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	require.True(t, f.logged("the network changed"), "%v", f.lines())
	// another program let bridged packets through the IP firewall hooks (dockerd does):
	// turned off again, told, and the rest left as it is
	f.system.routingGone, f.system.firewallGone = false, false
	f.system.bridged = true
	require.Contains(t, s.restoreRouting(), "br_netfilter")
	require.True(t, f.logged("net.bridge.bridge-nf-call-iptables was 1 (br_netfilter): set to 0"), "%v", f.lines())
	require.Equal(t, []string{"dns"}, f.system.take())
}

// The regular check puts back what went with no interface coming up: the firewall table (a
// stop of the firewall), rules of it, the routing; it looks at the take-over of dnsmasq only
// when the stamp of its settings changed, and logs what it cannot do once.
func TestRegularCheck(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	s.keepDataplane()
	require.Empty(t, f.system.take(), "nothing runs: nothing is looked at")
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	f.system.take()
	f.watch.take()
	// the first look takes the stamp of the settings of dnsmasq: the take-over is looked at once
	s.keepDataplane()
	require.Equal(t, []string{"dns"}, f.system.take())
	s.keepDataplane()
	require.Empty(t, f.system.take())
	require.False(t, f.logged("the regular check"), "%v", f.lines())
	require.Empty(t, f.watch.take(), "dnsmasq was not started again: nothing to look at")
	// a "uci revert" or another program's commit: the stamp changed
	f.system.dnsStamp, f.system.dnsOurs = "reverted", false
	s.keepDataplane()
	require.Equal(t, []string{"dns"}, f.system.take())
	require.True(t, f.logged("the regular check: the DNS of the LAN had gone and are back"), "%v", f.lines())
	require.Equal(t, []string{"look after 3s"}, f.watch.take(), "the take-over started dnsmasq again")
	s.keepDataplane()
	require.Empty(t, f.system.take())
	// a stop of the firewall deletes the table
	f.system.firewallGone = true
	s.keepDataplane()
	require.Equal(t, []string{"firewall"}, f.system.take())
	require.True(t, f.logged("the regular check: the firewall table had gone and are back"), "%v", f.lines())
	// rules deleted from a chain
	f.system.rulesLost = true
	s.keepDataplane()
	require.Equal(t, []string{"firewall"}, f.system.take())
	require.True(t, f.logged("the firewall table (it had lost rules of the chain mangle (1 of 2 counted))"), "%v", f.lines())
	s.keepDataplane()
	require.Empty(t, f.system.take())
	// the routing flushed
	f.system.routingGone = true
	s.keepDataplane()
	require.Equal(t, []string{"routing"}, f.system.take())
	f.system.routingGone = false
	// what it cannot look at is logged once, and again when it comes back after it went
	f.system.routingLookError = errors.New("netlink is down")
	s.keepDataplane()
	s.keepDataplane()
	require.Equal(t, 1, f.count("the regular check: look at the routing: netlink is down"), "%v", f.lines())
	f.system.routingLookError = nil
	s.keepDataplane()
	f.system.routingLookError = errors.New("netlink is down")
	s.keepDataplane()
	require.Equal(t, 2, f.count("the regular check: look at the routing: netlink is down"), "%v", f.lines())
	f.system.routingLookError = nil
	// after the stop nothing is looked at
	s.Stop()
	f.system.take()
	s.keepDataplane()
	require.Empty(t, f.system.take())
}

// An ask for the regular check does not wait, and asks made while one waits are one.
func TestCheckDataplaneAsked(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	require.Equal(t, "the check is asked for", s.CheckDataplane())
	require.Equal(t, "the check is asked for already", s.CheckDataplane())
	<-s.checkDue
	require.Equal(t, "the check is asked for", s.CheckDataplane())
}

// A restore asked for while the backend is busy is not lost: it runs when the backend is free,
// once for the asks made meanwhile, and each that still waits is told what it did (F32).
func TestRestoreNeverLost(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	require.Equal(t, "the backend is busy: it restores when it is free", s.RestoreRouting(gone))
	require.Equal(t, "the backend is busy: it restores when it is free", s.RestoreRouting(gone))
	answer := make(chan string, 1)
	go func() { answer <- s.RestoreRouting(context.Background()) }()
	require.Eventually(t, func() bool {
		s.restoreAccess.Lock()
		defer s.restoreAccess.Unlock()
		return len(s.restoreWaiters) == 3
	}, 5*time.Second, 10*time.Millisecond)
	f.system.take()
	f.system.firewallGone = true
	<-s.restoreDue
	s.restoreAsked(false)
	require.Contains(t, <-answer, "the firewall table")
	require.Equal(t, []string{"firewall", "dns"}, f.system.take(), "one restore for the three asks")
	select {
	case <-s.restoreDue:
		t.Fatal("a second restore was asked for")
	default:
	}
	// a backend that stops tells those that wait so
	go func() { answer <- s.RestoreRouting(context.Background()) }()
	<-s.restoreDue
	s.restoreAsked(true)
	require.Equal(t, "the backend stops", <-answer)
}

// The watch of dnsmasq looks a while after the backend changed dnsmasq and after an interface
// came up, and the release waits for dnsmasq to run with its file.
func TestDnsmasqWatchAsked(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	require.Equal(t, []string{"look after 3s"}, f.watch.take())
	// asking the backend already: no reload, nothing to look at
	require.True(t, s.Apply().OK, "%v", f.lines())
	require.Empty(t, f.watch.take())
	require.Equal(t, "nothing was missing", s.restoreRouting())
	require.Equal(t, []string{"look after 12s"}, f.watch.take())
	s.Release()
	require.Equal(t, []string{"look after 3s", "settle within 15s"}, f.watch.take())
	s.Stop()
}

// An interface of the settings that comes up after the backend, or gets another device, is
// taken at the next ifup: the firewall gets the device, and sing-box keeps running when its
// configuration stays the same.
func TestDevicesMoved(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\tlist source_network_interfaces 'lan'\n", oneName)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.Equal(t, []string{"lan"}, f.system.plans[len(f.system.plans)-1].Interfaces)
	require.Equal(t, "nothing was missing", s.restoreRouting())
	f.system.take()
	f.system.devices = map[string]string{"lan": "br-lan"}
	message := s.restoreRouting()
	require.Contains(t, message, "lan: br-lan")
	require.Contains(t, message, "sing-box keeps running")
	require.Equal(t, []string{"br-lan"}, f.system.plans[len(f.system.plans)-1].Interfaces)
	require.Contains(t, f.system.take(), "firewall update")
	require.True(t, f.logged("the network changed under the settings (lan: br-lan): they are applied again"), "%v", f.lines())
	// the same devices at the next ifup: nothing is applied
	require.Equal(t, "nothing was missing", s.restoreRouting())
	// netifd that does not answer: an apply keeps the devices the names stood for, and no
	// name moves
	f.system.devices = nil
	require.True(t, s.Apply().OK, "%v", f.lines())
	require.Equal(t, []string{"br-lan"}, f.system.plans[len(f.system.plans)-1].Interfaces)
	require.Equal(t, "nothing was missing", s.restoreRouting())
}

// The networks fw4 forwards to an uplink are the others of the firewall (F26): a change of them,
// which the include of fw4 tells after a reload of the firewall (keepForwarding, asked by
// CheckDataplane) or an ifup tells, applies the settings again for the firewall alone; the
// same networks again apply nothing (the review of 0.8.25).
func TestForwardingFollowsTheFirewall(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\tlist source_network_interfaces 'lan'\n", oneName)
	f.system.forwarding = []string{"br-lan"}
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.Equal(t, []string{"br-lan"}, f.system.plans[len(f.system.plans)-1].Others)
	f.system.take()

	// a guest zone given a forwarding to the WAN, and fw4 reloaded
	f.system.forwarding = []string{"br-guest", "br-lan"}
	s.keepForwarding()
	require.Equal(t, []string{"br-guest", "br-lan"}, f.system.plans[len(f.system.plans)-1].Others)
	require.Contains(t, f.system.take(), "firewall update")
	require.True(t, f.logged("the firewall changed under the settings (the networks fw4 forwards to an uplink: br-guest, br-lan): they are applied again"), "%v", f.lines())
	s.keepForwarding()
	require.Equal(t, "nothing was missing", s.restoreRouting())

	// the forwarding taken away again, seen at an ifup
	f.system.forwarding = nil
	require.Contains(t, s.restoreRouting(), "the networks fw4 forwards to an uplink: none")
	require.Empty(t, f.system.plans[len(f.system.plans)-1].Others)
}

// Settings that cannot be used at the boot leave the router without the backend and with
// its own DNS; settings that can be used later bring it up.
func TestBootWithUnusableSettings(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("\toption urltest_tolerance 'much'\n", oneName)
	require.Equal(t, api.OutcomeRefused, s.Boot().Code)
	require.False(t, s.Running())
	require.Equal(t, []string{"no dns", "no firewall", "no routing"}, f.system.take())
	require.True(t, f.logged("[error]"))
	require.Equal(t, "released", f.state(), "a backend that has given the router back says so")
	f.settings("", oneName)
	s.Apply()
	require.True(t, s.Running(), "%v", f.lines())
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	require.True(t, answer("one.lab.example"))
	require.Equal(t, "running", f.state())
	s.Stop()
	require.Equal(t, "stopped", f.state())
}

// Settings whose rules name no filled source (those of a fresh install) leave the router alone
// without an error; a source filled brings the backend up, and emptied again gives the router
// back.
func TestNothingToRoute(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	write := func(link string) {
		text := "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '127.0.0.1:9'\n" +
			"\toption cache_path '" + filepath.Join(f.directory, "cache.db") + "'\n" +
			"\nconfig source 'src1'\n" + link +
			"\nconfig section 'main'\n" + oneName +
			"\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source 'src1'\n"
		require.NoError(t, os.WriteFile(s.options.SettingsPath, []byte(text), 0o644))
	}
	write("")
	result := s.Boot()
	require.True(t, result.OK, result.Message)
	require.Equal(t, api.OutcomeEmpty, result.Code)
	require.False(t, s.Running())
	require.Equal(t, []string{"no dns", "no firewall", "no routing"}, f.system.take())
	require.Equal(t, "released", f.state())
	require.False(t, f.logged("[error]"), "%v", f.lines())
	require.True(t, f.logged("no rule has a server yet"), "%v", f.lines())
	write("\toption type 'links'\n\tlist link 'socks5://u:p@203.0.113.15:1080#s5'\n")
	require.True(t, s.Apply().OK, "%v", f.lines())
	require.True(t, s.Running())
	require.Equal(t, []string{"routing", "firewall", "dns"}, f.system.take())
	require.True(t, answer("one.lab.example"))
	write("")
	result = s.Apply()
	require.True(t, result.OK, result.Message)
	require.False(t, s.Running())
	require.Equal(t, []string{"no dns", "no firewall", "no routing"}, f.system.take())
	require.Equal(t, "released", f.state())
	require.False(t, answer("one.lab.example"))
	s.Stop()
}

// A fault while the settings are read refuses them as unusable settings are refused: the
// process stays, and procd does not start it again and again on the same settings.
func TestBootSurvivesAFault(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName)
	faultWhileReading = func() { panic("a fault for the test") }
	defer func() { faultWhileReading = nil }()
	result := s.Boot()
	require.False(t, s.Running())
	require.Contains(t, result.Message, "a fault for the test")
	require.Equal(t, "released", f.state())
	faultWhileReading = nil
	s.Apply()
	require.True(t, s.Running(), "%v", f.lines())
	require.True(t, answer("one.lab.example"))
	s.Stop()
}

// The firewall sets are what the rule sets hold: the settings give the first content,
// and a rule set sing-box reads again gives the next.
func TestFirewallFollowsTheRuleSets(t *testing.T) {
	f := newFixture(t)
	s := f.supervisor
	subnets := "\toption user_subnet_list_type 'dynamic'\n\tlist user_subnets '198.51.100.8/30'\n\tlist fully_routed_ips '192.168.1.60'\n"
	f.settings("\tlist source_network_interfaces 'br-lan'\n\tlist source_network_interfaces 'eth1'\n\toption exclude_ntp '1'\n", oneName+subnets)
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	first := f.system.plans[len(f.system.plans)-1]
	require.Equal(t, []string{"br-lan", "eth1"}, first.Interfaces)
	require.True(t, first.ExcludeNTP)
	require.Equal(t, "[192.168.1.60/32]", fmt.Sprint(first.Sources))
	require.Equal(t, "[198.51.100.8/30]", fmt.Sprint(firewall.RangeStrings(first.Subnets)))

	// the list changes: the settings are applied, and sing-box tells of the file it read again
	f.settings("\tlist source_network_interfaces 'br-lan'\n\tlist source_network_interfaces 'eth1'\n\toption exclude_ntp '1'\n",
		oneName+strings.Replace(subnets, "198.51.100.8/30", "203.0.113.0/24", 1))
	instance := s.current.instance
	s.Apply()
	require.Same(t, instance, s.current.instance)
	require.Equal(t, "[203.0.113.0/24]", fmt.Sprint(firewall.RangeStrings(f.system.plans[len(f.system.plans)-1].Subnets)))
	select {
	case <-s.derive:
	case <-time.After(10 * time.Second):
		t.Fatal("sing-box did not tell of the rule set it read again")
	}
	before := len(f.system.plans)
	s.refreshFirewall()
	require.Len(t, f.system.plans, before+1)
	require.Equal(t, "[203.0.113.0/24]", fmt.Sprint(firewall.RangeStrings(f.system.plans[len(f.system.plans)-1].Subnets)))
}

// An update asked for from outside downloads again every list: the rule set files and the
// lists written as plain text alike, all of them rule sets sing-box downloads. None waits
// for its interval.
func TestUpdateListsOnRequest(t *testing.T) {
	var ruleSetName, plainName atomic.Value
	ruleSetName.Store("first.lab.example")
	plainName.Store("plain-one.lab.example")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/names.json":
			io.WriteString(writer, `{"version":3,"rules":[{"domain_suffix":["`+ruleSetName.Load().(string)+`"]}]}`)
		case "/plain.lst":
			io.WriteString(writer, plainName.Load().(string)+"\n")
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	f := newFixture(t)
	s := f.supervisor
	f.settings("", oneName+"\tlist remote_domain_lists '"+server.URL+"/names.json'\n\tlist remote_domain_lists '"+server.URL+"/plain.lst'\n")
	s.Boot()
	require.True(t, s.Running(), "%v", f.lines())
	defer s.Stop()
	require.Eventually(t, func() bool { return answer("first.lab.example") && answer("plain-one.lab.example") },
		20*time.Second, 100*time.Millisecond, "the lists of the start did not come: %v", f.lines())

	// both lists change where they are published; the next download of each is a day away
	ruleSetName.Store("second.lab.example")
	plainName.Store("plain-two.lab.example")
	reply := make(chan ListsUpdate, 1)
	s.updateLists(reply)
	var result ListsUpdate
	select {
	case result = <-reply:
	case <-time.After(30 * time.Second):
		t.Fatal("the update did not end")
	}
	require.True(t, result.OK, "%v", result.Lines)
	require.Equal(t, []string{"rule sets: 2 asked, 2 with a new list, 0 failed"}, result.Lines)
	require.Eventually(t, func() bool { return answer("second.lab.example") && answer("plain-two.lab.example") },
		20*time.Second, 100*time.Millisecond, "the new lists are not used: %v", f.lines())
	require.False(t, answer("first.lab.example"), "a name the list no longer has is still answered from FakeIP")

	// a list that cannot be downloaded is told, and the update is not a success
	server.Close()
	s.updateLists(reply)
	select {
	case result = <-reply:
	case <-time.After(60 * time.Second):
		t.Fatal("the update did not end")
	}
	require.False(t, result.OK, "%v", result.Lines)
	require.Contains(t, result.Lines[0], "rule sets: 2 asked, 0 with a new list, 2 failed")
	require.True(t, answer("second.lab.example") && answer("plain-two.lab.example"), "a failed update took away the lists that were there")

	// the state of the lists: each downloaded one in its format, with the time of its
	// last download; the user list is a file of the backend
	formats := make(map[string]ListState)
	for _, state := range s.listStatus() {
		formats[state.Kind+" "+state.Format] = state
	}
	require.Equal(t, server.URL+"/names.json", formats["remote source"].URL, "%+v", formats)
	require.NotNil(t, formats["remote source"].LastUpdated)
	require.Equal(t, server.URL+"/plain.lst", formats["remote text"].URL, "%+v", formats)
	require.NotNil(t, formats["remote text"].LastUpdated)
	require.Contains(t, formats, "file ", "%+v", formats)

	// nothing runs: nothing to update
	s.Stop()
	s.updateLists(reply)
	require.Equal(t, ListsUpdate{Lines: []string{"nothing runs: there are no lists to update"}}, <-reply)
}

// A check name: its DNS question is answered from FakeIP, a connection to it through the
// transparent proxy inbound is seen and ends on this host, and the backend tells both.
// The firewall that would bring a connection of the LAN to the inbound is not here: the
// test connects to the inbound itself, and sing-box learns the name from the TLS hello.
func TestProbe(t *testing.T) {
	f := newFixture(t)
	watcher := probe.NewWatcher()
	f.supervisor.options.Watcher = watcher
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go probe.ServeDeadEnd(ctx, func(string, string) {})
	s := f.supervisor
	f.settings("", oneName)
	done := make(chan struct{})
	go func() {
		s.Run(ctx, nil)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	require.Eventually(t, func() bool { return answer("one.lab.example") }, 20*time.Second, 100*time.Millisecond, "%v", f.lines())

	// nothing was asked and nothing came: the answer waits its time and says so
	label := probe.NewLabel()
	began := time.Now()
	require.Equal(t, ProbeResult{}, s.Probe(ctx, label, 300*time.Millisecond))
	require.GreaterOrEqual(t, time.Since(began), 300*time.Millisecond)

	// the DNS question alone
	require.True(t, answer(probe.Name(label)), "a check name is not answered from FakeIP: %v", f.lines())
	result := s.Probe(ctx, label, 300*time.Millisecond)
	require.True(t, result.DNS)
	require.False(t, result.Connection)
	require.True(t, isFakeIP(result.Address), result.Address)

	// and the connection: the question is asked first and answered when it comes
	answered := make(chan ProbeResult, 1)
	go func() { answered <- s.Probe(ctx, label, 10*time.Second) }()
	time.Sleep(200 * time.Millisecond)
	connection, err := net.DialTimeout("tcp", "127.0.0.1:1602", 5*time.Second)
	require.NoError(t, err)
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	// the hello is all that matters; the handshake ends when the dead end closes
	require.Error(t, tls.Client(connection, &tls.Config{ServerName: probe.Name(label), InsecureSkipVerify: true}).Handshake())
	select {
	case result = <-answered:
	case <-time.After(15 * time.Second):
		t.Fatal("the question about the check name was not answered")
	}
	require.Equal(t, ProbeResult{DNS: true, Connection: true, Client: "127.0.0.1", Address: result.Address}, result, "%v", f.lines())
	require.Less(t, time.Since(began), 8*time.Second, "the answer waited for its whole time")

	// what is no label is not asked about
	require.Equal(t, ProbeResult{}, s.Probe(ctx, "NO SUCH", time.Second))
	// the configuration that runs has the rules of the check names, after the service ones
	config := f.kept(RunningConfig)
	require.Contains(t, config, `"domain_suffix": "fakeipchecker.podkop.net"`)
	require.Contains(t, config, `"override_address": "127.0.0.1"`)
}
