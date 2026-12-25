// Package supervisor is the backend as a running thing: it brings the router from its
// settings to a working state, keeps it there when the settings change, and takes it back.
//
// One goroutine does everything, one step after another, so no two changes of the router
// meet. A change of the settings is applied by comparing what it would write with what
// runs: sing-box is replaced only for another configuration, a list that changed is a
// file sing-box reads again, a firewall set that changed is refilled in place.
//
// Three parts of the Supervisor hold what is theirs only: the subscriptions (subscriptionRuntime,
// subscriptions.go), BitTorrent (bitTorrentRuntime, bittorrent.go), the block detector with the
// treatments (detectorRuntime, diagnose.go). The goroutines of a part (the downloads, the reads of
// the traffic, the probes) are told at its type, with its locks. None of them changes the router:
// that is left to the goroutine of Run.
package supervisor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/btstats"
	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/firewall"
	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/migrate"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/render"
	"github.com/podkop-net/podkop-experimental/src/backend/sockets"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	"github.com/podkop-net/podkop-experimental/src/backend/yacd"
	"github.com/podkop-net/podkop-experimental/src/backend/zone"
	E "github.com/sagernet/sing/common/exceptions"
)

// System is the router outside sing-box as the supervisor changes it. The real one is
// Router; a test has its own and sees the order of the calls.
type System interface {
	// LANAddress is the IPv4 address of the LAN, empty when it is not known.
	LANAddress() string
	// Devices are the devices of layer 3 interface names stand for now, those that
	// stand for another device than their own name (netcfg.Devices).
	Devices(names []string) map[string]string
	// Forwarding are the devices of the networks whose zone of fw4 forwards to the zone of an
	// uplink (netcfg.ForwardingDevices), sorted; false when they could not be read.
	Forwarding() ([]string, bool)
	// Listening are the sockets of the system that listen (sockets.Bound); nil when they
	// cannot be read, and then they are not looked at.
	Listening() []sockets.Listener
	// PortTaken tells whether another program has a TCP address a mixed proxy is to listen on, and
	// names it (portTaken).
	PortTaken(at netip.AddrPort) (program string, taken bool)
	// PortFree tells whether sing-box could listen on a TCP address now (portFree).
	PortFree(at netip.AddrPort) bool
	// DNSAtRouter are the addresses the dnsmasq of the router answers at, port 53
	// (netcfg.OwnAddresses); none when dnsmasq has another port (dnsmasq.HasDNSPort).
	DNSAtRouter() []netip.Prefix
	// ApplyRouting makes the rules and the route that hand marked packets to the proxy, of
	// IPv6 as well with ipv6 (and without it removes those of IPv6); RemoveRouting removes
	// those of both.
	ApplyRouting(ipv6 bool) error
	RemoveRouting() error
	// AllowBridgedTraffic keeps bridged packets out of the IP firewall hooks and names
	// the switches it had to turn off (netcfg.AllowBridgedTraffic).
	AllowBridgedTraffic() []string
	// RoutingPresent tells whether the rule and the route of ApplyRouting are both there (of
	// IPv6 as well with ipv6).
	RoutingPresent(ipv6 bool) (bool, error)
	// IPv6 tells whether the router has IPv6: the address ::1 on its loopback, where the
	// inbound of IPv6 listens (netcfg.IPv6Loopback).
	IPv6() bool
	// FirewallCount reads what the kernel counts of the firewall table (firewall.Count): one
	// read after the table was set up and one later tell what of it went.
	FirewallCount() (firewall.Fingerprint, error)
	// RouteUplinks keeps the rules that route the sockets of sing-box bound to an uplink by
	// the main table, and tells the devices it added a rule for (netcfg.RouteUplinks);
	// RemoveRouting removes them.
	RouteUplinks() ([]string, error)
	// SetClashSecret writes the key of the Clash API into the settings.
	SetClashSecret(key string) error
	// DefaultRoute tells whether an interface of the router is up with a default route; known is
	// false when netifd does not answer (netcfg.DefaultRoute). From any goroutine.
	DefaultRoute() (routed bool, known bool)
	// SourcesWithoutAddress are the source interfaces of the settings (names) when the LAN is behind
	// none of them: podkop gets no traffic of it. None when one has an address, and when that is not
	// certain; now are the devices the names stood for (netcfg.SourcesWithoutAddress). From any goroutine.
	SourcesWithoutAddress(names []string, now []string) []string
	// UpdateFirewall brings the firewall table from the previous plan to the next; with
	// no previous plan the table is made anew.
	UpdateFirewall(previous *firewall.Plan, next *firewall.Plan) error
	// ForgetBitTorrentFlows ends the conntrack entries of the connections the detector of
	// BitTorrent decided were its, those podkop takes or all (firewall.ForgetBitTorrentFlows).
	ForgetBitTorrentFlows(which firewall.Forget) error
	// BitTorrentFlows reads the conntrack entries the detector of BitTorrent marked, with what the
	// kernel counted of them (firewall.BitTorrentFlows); BitTorrentDrops the counters of its rules
	// that drop (firewall.BitTorrentDrops).
	BitTorrentFlows() ([]btstats.Flow, error)
	BitTorrentDrops() (btstats.Drops, error)
	RemoveFirewall() error
	// TakeOverDNS points the resolver of the LAN at the backend, RestoreDNS gives it back
	// what it had, with a short life of its answers for an update (dnsmasq.RestoreForUpdate).
	// Each tells whether it changed anything.
	TakeOverDNS() (bool, error)
	RestoreDNS(update bool) (bool, error)
	// HandOverDNS leaves the resolver of the LAN pointed at the backend, for the next one; it tells
	// whether it had to give it back all the same (dnsmasq.HandOver).
	HandOverDNS() (bool, error)
	// DNSStamp tells the settings of dnsmasq apart without reading them (dnsmasq.Stamp): the
	// take-over is looked at again when the stamp changed.
	DNSStamp() string
	// NTPServerNames are the names of the NTP servers of the router (clock.ServerNames).
	NTPServerNames() []string
	// EndCause tells what ended the process with this PID, as far as the router knows
	// (the kernel's OOM-killer), and the memory now; empty when it knows nothing.
	EndCause(pid int) string
}

// Clock is the help the router's NTP service gets (clock.Keeper): it looks before the backend
// comes up, for some seconds at the most (AtStart), and kicked when sing-box has started and when
// an interface comes up it runs in the background. lanWaits tells that the DNS of the LAN asks this
// backend already, so that every second before the start is one without DNS.
type Clock interface {
	AtStart(ctx context.Context, lanWaits bool)
	Kick()
}

// DnsmasqWatch looks that dnsmasq runs with the configuration written for it
// (dnsmasq.Watch): asked to look a while after the backend changed dnsmasq and after an
// interface came up, and to settle it at the stop, after the backend gave it back.
type DnsmasqWatch interface {
	Kick(after time.Duration)
	Settle(budget time.Duration)
}

// When the watch of dnsmasq looks, from measurements on an emulated MIPS 24Kc (a program
// start 9.7 ms, 5.4 times rodeo's aarch64) and an x86-64 VM, twice over for a router slower
// than the emulator; research_notes/guard/README.md has the numbers.
const (
	// dnsmasqAfterChange: after the backend changed dnsmasq, procd has the new process up
	// 1.35-1.50 s after "start" (MIPS; 0.11-0.24 s on x86-64). A look before that only
	// finds the old process, which counts once it has stayed Hold.
	dnsmasqAfterChange = 3 * time.Second
	// dnsmasqAfterNetwork: after an interface came up, the reload procd runs for dnsmasq ends
	// 3.1-4.3 s later (MIPS; 1.6-2.2 s on x86-64: its PROCD_RELOAD_DELAY of 1 s and the
	// script), and a changed file has the new process up 1.5 s after that. A look before
	// then would see nothing wrong and the next would be Every away.
	dnsmasqAfterNetwork = 12 * time.Second
	// dnsmasqAtStop: the stop waits for an old process to stay Hold (12 s) and the new one
	// to start
	dnsmasqAtStop = 15 * time.Second
)

// Engine is sing-box as the supervisor uses it. The real one is the package engine's
// (Options.Engine nil); a test has its own and runs the supervisor without sing-box.
type Engine interface {
	// Check builds a configuration as it will run, the rule-set files it names included,
	// and tells why sing-box refuses it (render.Check).
	Check(config []byte, links []plan.Link) error
	// Build makes an instance of a configuration; nothing runs yet (engine.BuildLogged).
	Build(config []byte, sink engine.LogSink, hooks ...engine.ConnectionHook) (Instance, error)
	// Ready asks the DNS inbound of a started instance for the readiness name until an
	// answer from FakeIP comes or the context ends (engine.Probe).
	Ready(ctx context.Context) error
	// Notes returns what sing-box noted that was not returned before (engine.Notes).
	Notes() []string
	// CheckServers finds the servers of a list sing-box cannot build, those of known taking
	// the verdicts they had, and returns the verdicts of the list (subscription.Check).
	CheckServers(servers []subscription.Server, known map[string]string) map[string]string
	// Delays are what the URL tests last found for outbounds, by tag (engine.Delays).
	Delays(tags []string) map[string]uint16
	// URLTestFailure is when the last URL test of an outbound failed, if it has passed none since
	// (engine.URLTestFailure); DownloadResult what its last download test found
	// (engine.DownloadResult).
	URLTestFailure(tag string) (time.Time, bool)
	DownloadResult(tag string) (detect.DownloadResult, bool)
	// ExcludeDownloads sets the outbounds the downloads of the lists and the subscriptions must
	// not go through (engine.ExcludeDownloads, plan.NoDownloads).
	ExcludeDownloads(tags []string)
}

// Instance is a sing-box of one configuration (engine.Instance).
type Instance interface {
	OnRuleSetUpdate(tags []string, updated func(tag string))
	Start() error
	// Close returns engine.ErrStuck when the instance does not close in time.
	Close(patience time.Duration) error
	RuleSetContent(tag string) ([]byte, bool)
	RuleSetHasAddresses(tag string) (bool, bool)
	RuleSetUpdated(tag string) (time.Time, bool)
	UpdateRuleSets(ctx context.Context) (engine.RuleSetUpdate, error)
	FakeIPAddress(name string) (netip.Addr, bool, error)
	Traffic() (engine.Traffic, error)
	// Cache tells where the cache file keeps what it saves when that is not its path.
	Cache() engine.Cache
	// ProviderDNS are the DNS servers of the internet provider the instance asks.
	ProviderDNS() []string
	// Connections are the open TCP connections the tracker keeps, DetectFlows what it keeps of the
	// closed ones, DetectOutcome what the engine recorded of the handshakes with a server, StartedAt
	// when the instance started: what the block detector reads (diagnose.go).
	Connections() ([]detect.Conn, error)
	DetectFlows() (map[string]detect.FlowSample, error)
	DetectOutcome(fingerprint string, serverName string, destination string) (detect.Outcome, bool)
	StartedAt() time.Time
	// Prober is the instance as the probes of the block detector use it.
	Prober() detect.Prober
	// SuggestMask probes whitelisted SNIs for one that lifts the limit on a server, for the cure
	// of a limit. candidates nil = the engine's built-in list.
	SuggestMask(ctx context.Context, content []byte, names <-chan string) (string, int, error)
	Dial(ctx context.Context, tag string, address string) (net.Conn, error)
	// DownloadWays and RecordDownload are the downloader of an HTTP client of the configuration:
	// the order of its ways for a host, and what a download through one came to.
	DownloadWays(client string, host string) ([]string, bool)
	RecordDownload(client string, host string, way string, err error, took time.Duration, bytes int64)
	// Swap replaces outbounds while the instance runs (hot.go).
	Swap(configuration []byte, swap engine.Swap, limit int) (engine.Swapped, error)
	// CarrySelections moves the choices of the selectors to the tags the servers chosen have in
	// configuration, for the instance that takes the cache file over; it returns the choices it
	// changed, as they were.
	CarrySelections(configuration []byte) map[string]string
	// Select gives the selectors the choices, by the tag of the selector.
	Select(choices map[string]string)
	// AdoptSelections takes over the choices kept under the old tags of renamed selectors.
	AdoptSelections(selectors map[string]string, members map[string]string)
	// Outbounds lists the outbounds as the Clash API does; TestOutbound, TestGroup and Choose are a
	// test of one with a URL, a round of a URL test and the choice of a selector (outbounds.go).
	Outbounds() ([]byte, error)
	// OutboundStates is where the groups send what goes through them now and what the URL tests
	// last found of each outbound (rules.go).
	OutboundStates(tags []string) (map[string]engine.OutboundState, error)
	// TestServer tests a server as its URL test does, GiveBack gives one the result it had before such a
	// test, ExtraRound has a URL test at rest make a round within its limit (servertest.go).
	TestServer(tag string, links []string, probed time.Time) (engine.ServerTest, error)
	GiveBack(tag string, before engine.OutboundState) bool
	ExtraRound(tag string, repeat bool) bool
	TestOutbound(tag string, link string, wait time.Duration) (uint16, error)
	TestGroup(ctx context.Context, tag string, wait time.Duration) (map[string]uint16, error)
	Choose(selector string, member string) error
}

var _ Instance = (*engine.Instance)(nil)

// realEngine is the Engine of the package engine; its instances are built with the services
// (Options.EngineServices).
type realEngine struct {
	services engine.Services
}

func (realEngine) Check(config []byte, links []plan.Link) error {
	_, err := render.Check(config, links)
	return err
}

func (e realEngine) Build(config []byte, sink engine.LogSink, hooks ...engine.ConnectionHook) (Instance, error) {
	instance, err := engine.BuildLogged(config, sink, e.services, hooks...)
	if err != nil {
		return nil, err
	}
	return instance, nil
}

func (realEngine) Ready(ctx context.Context) error {
	return engine.Probe(ctx, dataplane.DNSServer.String(), dataplane.ReadinessName, dataplane.FakeIPPrefix)
}

func (realEngine) Notes() []string { return engine.Notes() }

func (realEngine) CheckServers(servers []subscription.Server, known map[string]string) map[string]string {
	checkAll := func(configuration []byte) error {
		_, err := engine.Check(configuration)
		return err
	}
	// a server that only the fingerprint of its link keeps out is of use on a CPU without the AES
	// instructions: whether the settings keep the fingerprints is seen when the configuration is checked
	return subscription.Check(servers, known, checkAll, func(link string) error { return engine.CheckLink(link, false) })
}

func (realEngine) ExcludeDownloads(tags []string)         { engine.ExcludeDownloads(tags) }
func (realEngine) Delays(tags []string) map[string]uint16 { return engine.Delays(tags) }

func (realEngine) URLTestFailure(tag string) (time.Time, bool) { return engine.URLTestFailure(tag) }

func (realEngine) DownloadResult(tag string) (detect.DownloadResult, bool) {
	return engine.DownloadResult(tag)
}

// Options say where the supervisor finds and puts things.
type Options struct {
	// SettingsPath is the UCI file of the backend.
	SettingsPath string
	// RuleSetDir is where the rule-set files go; the usual place when empty.
	RuleSetDir string
	// StagingDir is where a candidate's files are put to be checked before anything of
	// the running state is touched.
	StagingDir string
	// StatePath is the file that tells what the backend is doing (see writeState): the
	// init script waits by it after a start, the next backend tells by it how this one
	// ended (Begin); none when empty.
	StatePath string
	// EndsPath keeps the count of the ends without a stop in a row (Begin); none when empty.
	EndsPath string
	// StopReasonPath is the file in which the init script tells what a stop is for (stopReason);
	// none when empty.
	StopReasonPath string
	// ConfigDir is where the configuration that runs and the last one that was refused
	// are kept for the user interface (RunningConfig, RejectedConfig); in RAM; none when
	// empty.
	ConfigDir string
	// DownloadURL is the download test URL of urltest groups whose section does not set
	// one; none when empty.
	DownloadURL string
	// YACDBuiltinDir holds the dashboard YACD of the package, YACDServedDir is where
	// sing-box serves it (yacd.Ensure); none: the dashboard is left to sing-box.
	YACDBuiltinDir, YACDServedDir string
	// ReadyTimeout is how long a started sing-box has to answer the probe.
	ReadyTimeout time.Duration
	System       System
	// Log is told what happens: a level (info, warn, error) and a message.
	Log func(level string, message string)
	// EngineLog, when set, is given the lines sing-box logs.
	EngineLog engine.LogSink
	// Engine is sing-box; the real one when nil, which gives podkop's own services of sing-box
	// EngineServices (the hooks of the BitTorrent module into the firewall).
	Engine         Engine
	EngineServices engine.Services
	// Watcher, when set, makes the checks with made-up names possible: the configuration
	// gets their rules, and sing-box shows the watcher the connections it routes. Who
	// sets it serves the dead end of those connections (probe.ServeDeadEnd).
	Watcher *probe.Watcher
	// Clock, when set, looks at the clock before the backend comes up, and is kicked after a start
	// of sing-box and when an interface comes up.
	Clock Clock
	// Dnsmasq is the watch of dnsmasq; none in a test or a command.
	Dnsmasq DnsmasqWatch
	// SubscriptionDir is where the lists of the subscriptions are kept over a reboot; none:
	// in memory only.
	SubscriptionDir string
	// Device is what a provider is told of the router, Version the version of the backend
	// it is told as the client (subscription.Device.Headers), SingBoxVersion the version of
	// the engine's sing-box (constant.Version) the preset sing-box tells as SFA does
	// (subscription.ParseRequest).
	Device         subscription.Device
	Version        string
	SingBoxVersion string
	// EngineBuild tells the sing-box inside from another (podkop.Engine): a list of a
	// subscription kept by another is checked again when it is loaded (subscription.Saved.Engine).
	EngineBuild string
	// CommunityListsPath is the file the names of the community lists of the latest release of
	// allow-domains are kept in (lists.CommunityFile in dataplane.DataDir); none: the built-in
	// names only, and the release is not asked for.
	CommunityListsPath string
	// Download downloads a list in place of subscription.Download (a test).
	Download func(ctx context.Context, address string, header http.Header, routes []subscription.Route, plan subscription.Plan, report func([]subscription.Try)) (*subscription.Answer, []subscription.Try, error)
}

// The files of Options.ConfigDir (api.RunningConfig, api.LastConfig, api.RejectedConfig).
// The configuration that runs is there while it runs, written after every start that came
// up, the start of the previous configuration included; at the stop and when the router is
// given back it becomes the last one, shown while nothing runs. The last configuration
// sing-box refused is there until the next settings are read, so a message that names a
// place in it (outbounds[2]) can be read beside it; it goes at the stop.
const (
	RunningConfig  = api.RunningConfig
	LastConfig     = api.LastConfig
	RejectedConfig = api.RejectedConfig
)

// Result, Status, ListsUpdate, ListState and ProbeResult are what the supervisor answers
// those who ask from outside, the types of the socket.
type (
	Result      = api.Result
	Status      = api.Status
	ListsUpdate = api.ListsUpdate
	ListState   = api.ListState
	ProbeResult = api.ProbeResult
)

// Supervisor holds what runs now.
type Supervisor struct {
	options Options
	// current is nil when nothing runs: before the boot, after a boot or a change that
	// could not bring anything up, after the stop.
	current *running
	// settingsRead are the settings read last, taken or refused: those that run, when the last change
	// was accepted. None when they could not be read.
	settingsRead *model.Config
	// refusals are the servers sing-box refused, left out of the configuration (leftout.go); warned
	// the lines the log has of this apply; notices what the last settings read ask for and do not get
	refusals refusals
	warned   map[string]bool
	notices  []notice.Notice
	// built is the configuration built last while nothing runs, its plan without its files: the
	// servers a treatment that keeps it from starting is cleared by (builtStable, clear_cure)
	built *running
	// derive is signalled when sing-box has loaded new content into a rule set
	derive chan struct{}
	// requests are changes asked for from another goroutine, each with where to answer
	requests chan chan Result
	// updates are updates of the lists asked for from another goroutine
	updates chan chan ListsUpdate
	// probes are questions about a check name asked from another goroutine
	probes chan probeRequest
	// statuses are questions about the state of the lists from another goroutine
	statuses chan chan []ListState
	// firewallTold is what the log last said of the sets of the firewall, configTold of the
	// configuration (describeConfig)
	firewallTold string
	configTold   string
	// restoreDue asks for a restore of what the network took (RestoreRouting), from another
	// goroutine: an ask is never lost, and a restore takes every ask made before it. Those that
	// asked wait in restoreWaiters for what it did, as long as they want.
	restoreDue     chan struct{}
	restoreAccess  sync.Mutex
	restoreWaiters []chan string
	// checkDue asks for the regular check now (CheckDataplane), from another goroutine
	checkDue chan struct{}
	// firewallSeen is what the kernel counted of the firewall table after the backend last set
	// it up (none when that failed), dnsSeen the stamp of the settings of dnsmasq when the
	// take-over was last looked at: the regular check holds the router to them (keepDataplane).
	// keepTold is what the regular check logged last of what it could not do.
	firewallSeen firewall.Fingerprint
	dnsSeen      string
	keepTold     string
	// finishFailures are the tries of finish that failed in a row, finishAt when the regular check
	// tries again, finishSeen what the kernel counted of the table after the last of them
	finishFailures int
	finishAt       time.Time
	finishSeen     firewall.Fingerprint
	// dnsTaken tells that the backend has the DNS of the LAN (DNSTaken), read by the watch of
	// dnsmasq from its own goroutine
	dnsTaken atomic.Bool
	// failed tells that the last start of sing-box failed, or the start of the settings
	// around it (not settings that cannot be used, nor a stop), or that the backends before
	// this one kept ending without their stop (Begin): the router is given back and the
	// start is tried again at the next change of the network (restoreRouting) and by the
	// clock (retryDue)
	failed bool
	// failures are the starts that failed in a row, the last at failedAt: after the first
	// few, a try waits longer each time (retryPause)
	failures int
	failedAt time.Time
	// endWait is the constant of that name, shorter in a test
	endWait time.Duration
	// awaited tells that the init script waits for this backend to take the DNS of the LAN, which
	// the one before left pointed at it (stopReason)
	awaited bool
	// rolledBack tells that the last apply ended with the configuration before it started
	// again: the new one did not come up (done)
	rolledBack bool
	// unapplied is the change of the network the settings were last applied again for
	// without taking: the same change is not tried again at every event of the network
	unapplied string
	// stuck tells that an instance of sing-box did not close: nothing more can run in
	// this process (see close)
	stuck bool
	// excluded is the configuration whose sources the engine was told last to keep off the
	// downloads (excludeDownloads), nil before the first and once nothing runs (release)
	excluded *plan.Result
	// written is what the rule-set files hold, by path, as this process wrote them (writeFiles): one
	// that could not be written differs from what the settings ask. Nil once nothing runs (release).
	written map[string][]byte
	// clashSecret is the key of the Clash API the settings had last, or the one this
	// process made when they had none (see clashKey)
	clashSecret string
	// listChecks are what the checks of local lists found, by format and content: a list
	// that did not change is not read again. checkedLists are the
	// lists the configuration that runs was checked with.
	listChecks   map[listKey]listCheck
	checkedLists map[listKey]bool
	// derived is what the firewall sets were made of last, read what was read of each
	// rule set for them, known what each rule set held when it was read last
	derived *derivation
	read    map[derivationKey]readRules
	known   map[string]knownSource
	// loads are the loads of rule sets sing-box reported, by instance
	loads ruleSetLoads

	statusAccess sync.Mutex
	status       Status
	facts        api.Facts
	// live is the instance that runs, for the goroutines that ask what goes through it, and
	// liveLinks the proxy links of its configuration
	live      Instance
	liveLinks []plan.Link
	// liveServers are the proxies of its configuration, for the block detector; the outbounds in
	// them hold secrets and are never logged. liveEpoch counts their changes.
	liveServers []detect.Server
	liveEpoch   uint64
	// liveMaskLists are the public lists of names a mask search downloads, none when off
	liveMaskLists []string
	// liveCacheRAM is the cache path of its settings when that is in RAM (dataplane.OnRAM)
	liveCacheRAM string
	// liveStable is the stable identity, the way (via) and the applied cure of every live server,
	// by tag: what the detect report tells the page so it shows a treatment badge and joins a tag
	// to its stable id (serversOf)
	liveStable map[string]detect.Identity
	// builtStable is the same of the configuration built last while nothing runs (built)
	builtStable map[string]detect.Identity
	// liveStaleCures counts the stored treatments that name no live server (detect report)
	liveStaleCures int
	// liveRules is what the rules of its configuration go through, and retryAt when a start that
	// failed is tried again by the clock, zero when none is: the state of the rules (rules.go)
	liveRules *ruleSet
	retryAt   time.Time

	// detector is the block detector and the treatments of the servers, with locks of their own
	detector *detectorRuntime
	// line is what is known of the line of the provider, with a lock of its own
	line lineRuntime
	// subscriptions are the lists of the subscriptions and their downloads, with a lock of their own
	subscriptions *subscriptionRuntime
	// community is the names of the community lists of the latest release of allow-domains and
	// their downloads (community.go), of the goroutine of Run
	community *communityRuntime
	// bitTorrent is the detector of BitTorrent in the firewall table and what the reads of its
	// traffic came to
	bitTorrent *bitTorrentRuntime
}

// running is a state of the router that was brought up.
type running struct {
	settings *model.Config
	result   *plan.Result
	instance Instance
	// firewall is the plan the table was last brought to
	firewall *firewall.Plan
	// unfinished is why the router around sing-box is not as the settings ask: the routing, the
	// firewall or the take-over of the DNS could not be set up (surround), or the firewall not brought
	// to what a rule set holds now. It is tried again (finish); nil: nothing is missing.
	unfinished error
	// notWritten is why a rule-set file does not hold what the settings ask: with a full /tmp a name or
	// an address added to a list goes on as before the change. It is tried again too (finish).
	notWritten error
	// noIPv6 tells that the routing or the firewall of IPv6 failed when the state was brought up
	// (surround): IPv6 goes past podkop for its life, IPv4 as the settings say. A state that was not
	// brought up whole has it tried again with the rest (finish).
	noIPv6 bool
}

// missing is what of the settings of a state is not done yet, nil when all is.
func (r *running) missing() error {
	if r.unfinished != nil {
		return r.unfinished
	}
	return r.notWritten
}

// ipv6 tells whether IPv6 goes through podkop in a state: the settings and the router allow it
// (Dataplane.IPv6), and its routing and firewall did not fail.
func (r *running) ipv6() bool {
	return r.result.Dataplane.IPv6 && !r.noIPv6
}

// what an update of the lists asked for from outside may take
const listsUpdateTimeout = 5 * time.Minute

type probeRequest struct {
	// label is the label of the name; empty when the backend is to open the connection
	// itself, as a program of the router
	label string
	wait  time.Duration
	reply chan ProbeResult
}

// how long a question about a check name may wait for the connection, at the most and
// when the caller does not say
const (
	probeWaitLimit   = 10 * time.Second
	probeWaitDefault = 3 * time.Second
)

// New makes a supervisor; nothing is touched yet.
func New(options Options) *Supervisor {
	if options.RuleSetDir == "" {
		options.RuleSetDir = plan.DefaultRuleSetDir
	}
	if options.StagingDir == "" {
		options.StagingDir = "/tmp/podkop/candidate"
	}
	if options.ReadyTimeout == 0 {
		options.ReadyTimeout = 15 * time.Second
	}
	if options.Log == nil {
		options.Log = func(string, string) {}
	}
	if options.Engine == nil {
		options.Engine = realEngine{services: options.EngineServices}
	}
	s := &Supervisor{options: options, derive: make(chan struct{}, 1), requests: make(chan chan Result), updates: make(chan chan ListsUpdate), probes: make(chan probeRequest), statuses: make(chan chan []ListState), restoreDue: make(chan struct{}, 1), checkDue: make(chan struct{}, 1), endWait: endWait}
	s.subscriptions = newSubscriptionRuntime(&s.options, s)
	s.bitTorrent = newBitTorrentRuntime(&s.options, s)
	s.detector = newDetectorRuntime(&s.options, s)
	s.community = newCommunityRuntime(&s.options)
	return s
}

func (s *Supervisor) log(level string, message ...any) {
	s.options.Log(level, model.OneLine(E.New(message...).Error()))
}

// DNSTaken tells that the backend has the DNS of the LAN: the take-over of the running state
// is in place, and dnsmasq has to run for the LAN to have DNS (dnsmasq.Watch). It may be
// called from any goroutine.
func (s *Supervisor) DNSTaken() bool {
	return s.dnsTaken.Load()
}

// Running tells whether a state is up.
func (s *Supervisor) Running() bool {
	return s.current != nil
}

// Status returns the state of the backend. It may be called from any goroutine.
func (s *Supervisor) Status() Status {
	s.statusAccess.Lock()
	status, live, cacheRAM := s.status, s.live, s.liveCacheRAM
	s.statusAccess.Unlock()
	// read when asked: the engine also moves the cache while it runs, when the overlay fills
	// up or turns read-only
	if live != nil {
		if cache := live.Cache(); cache != (engine.Cache{}) {
			status.Cache = &api.Cache{Moved: cache.Moved, Reason: cache.Reason, Unopened: cache.Unopened}
		} else if cacheRAM != "" {
			status.Cache = &api.Cache{RAM: cacheRAM}
		}
	}
	status.DNSFallbackOff = !engine.DNSFallback()
	return status
}

// ProviderDNS are the DNS servers of the internet provider that the sing-box that runs asks
// (engine.Instance.ProviderDNS); none when nothing runs. It may be called from any goroutine.
func (s *Supervisor) ProviderDNS() []string {
	s.statusAccess.Lock()
	live := s.live
	s.statusAccess.Unlock()
	if live == nil {
		return nil
	}
	return live.ProviderDNS()
}

// Facts tells what the commands need to know of what runs. It may be called from any
// goroutine.
func (s *Supervisor) Facts() api.Facts {
	s.statusAccess.Lock()
	defer s.statusAccess.Unlock()
	return s.facts
}

// Traffic tells what went through the sing-box that runs (engine.Instance.Traffic); false
// when nothing runs, or for the moment one instance gives way to another. It may be called
// from any goroutine.
func (s *Supervisor) Traffic() (engine.Traffic, bool) {
	s.statusAccess.Lock()
	live := s.live
	s.statusAccess.Unlock()
	if live == nil {
		return engine.Traffic{}, false
	}
	traffic, err := live.Traffic()
	return traffic, err == nil
}

// factsOf are the facts of a state that runs.
func factsOf(current *running) api.Facts {
	if current == nil {
		return api.Facts{}
	}
	facts := api.Facts{ClashAPI: current.result.Dataplane.ClashAPI, ClashSecret: current.result.Dataplane.ClashSecret}
	if tags := current.result.Tags; len(tags.Rules)+len(tags.Outbounds) > 0 {
		facts.Tags, _ = json.Marshal(tags)
	}
	return facts
}

// done records what a boot or a change came to and returns it; replaced tells that another
// sing-box runs now. A change that was applied to sing-box and not to the router around it
// (running.missing) is not told as applied.
func (s *Supervisor) done(outcome api.Outcome, replaced bool, message ...any) Result {
	if outcome == api.OutcomeApplied && s.current != nil && s.current.missing() != nil {
		outcome = api.OutcomeIncomplete
		message = []any{"sing-box runs the settings, but podkop could not ", s.current.missing(), "; it is tried again by itself"}
	}
	ok := outcome.OK()
	left := s.leftOut()
	lost := notice.Lost(left)
	if ok && lost > 0 {
		message = append(message, "; left out or changed: ", lost, ", see the log")
	}
	result := Result{OK: ok, Code: outcome, Message: model.OneLine(E.New(message...).Error()), LeftOut: lost}
	result.Notices, result.NoticesMore = notice.Report(left)
	s.rolledBack = !outcome.Taken() && replaced
	if outcome.Taken() && s.current != nil {
		// whatever the cause of the apply, it took the lists of the subscriptions taken
		s.subscriptions.applied()
	}
	if outcome == api.OutcomeEmpty || s.current != nil && s.current.settings == s.settingsRead {
		// the settings read last are those in force: not when they were refused, nor when the
		// configuration of those before was started again
		s.subscriptions.accepted()
	}
	var servers []detect.Server
	var stable map[string]detect.Identity
	var stale int
	var builtStable map[string]detect.Identity
	if s.current != nil {
		servers, stable = serversOf(s.current)
		stale = staleCures(s.current.settings, stable)
		s.built = nil
	} else if s.built != nil {
		_, builtStable = serversOf(s.built)
	}
	// a cache path in RAM, written by the conversion of podkop 0.7's settings (0.8.8–0.8.24) or
	// chosen: what the cache keeps is lost at every reboot. Asked of the filesystem once per
	// state, not under the lock.
	var cacheRAM string
	if s.current != nil {
		if path := s.current.settings.Settings.CachePath; onRAM(path) {
			cacheRAM = path
		}
	}
	var rules *ruleSet
	if s.current != nil {
		rules = ruleSetOf(s.current)
	}
	retryAt, _ := s.retryDue()
	s.statusAccess.Lock()
	defer s.statusAccess.Unlock()
	now := time.Now()
	if s.current == nil {
		s.status.Running = false
	} else if !s.status.Running || replaced {
		s.status.Running, s.status.Since = true, now
	}
	s.status.Last, s.status.LastAt = result, now
	s.facts = factsOf(s.current)
	s.live, s.liveLinks, s.liveRules = nil, nil, rules
	if s.current != nil {
		s.live, s.liveLinks = s.current.instance, s.current.result.Links
	}
	s.retryAt = retryAt
	s.liveServers = servers
	s.liveMaskLists, s.liveCacheRAM = nil, ""
	if s.current != nil {
		s.liveMaskLists = s.current.settings.Settings.MaskLists
		s.liveCacheRAM = cacheRAM
	}
	s.liveStable, s.builtStable = stable, builtStable
	if stale > 0 && stale != s.liveStaleCures {
		s.log("warn", stale, " stored treatment(s) name no server in use (it changed, went away, or its subscription is not downloaded yet); they apply again if it comes back, and the dashboard can remove them")
	}
	s.liveStaleCures = stale
	s.liveEpoch++
	switch {
	case s.current != nil:
		s.failed, s.failures = false, 0
		s.writeState(stateRunning)
	case s.failed:
		s.writeState(stateFailed)
	default:
		s.writeState(stateReleased)
	}
	return result
}

// What the backend is doing, for the init script (which waits after a start until the
// backend has come up or given the router back) and for the next backend (which tells by a
// state other than stopped that this one ended without its stop, Begin). Released: there
// is no sing-box, and the DNS of the LAN is the router's own, on purpose. Failed: released
// after a start that failed, tried again later (Supervisor.failed).
const (
	stateBooting  = "booting"
	stateApplying = "applying"
	stateRunning  = "running"
	stateReleased = "released"
	stateFailed   = "failed"
	stateStopped  = "stopped"
)

// writeState records what the backend is doing: the word, the process and the time, one
// line. The file is in RAM; a failure to write it is no failure of the backend. On a full /tmp
// the copy written beside it gets no block: the file is then written over in place, which first
// gives back the block of what it held (the next backend counts the ends by it, Begin).
func (s *Supervisor) writeState(state string) {
	if s.options.StatePath == "" {
		return
	}
	line := state + " " + strconv.Itoa(os.Getpid()) + " " + strconv.FormatInt(time.Now().Unix(), 10) + "\n"
	if render.WriteFile(s.options.StatePath, []byte(line)) != nil {
		_ = os.WriteFile(s.options.StatePath, []byte(line), 0o644)
	}
}

// Request asks the goroutine of Run to apply the settings and waits for what it came
// to. It is for callers outside that goroutine.
func (s *Supervisor) Request(ctx context.Context) Result {
	reply := make(chan Result, 1)
	select {
	case s.requests <- reply:
	case <-ctx.Done():
		return Result{Message: "the backend is busy"}
	}
	select {
	case result := <-reply:
		return result
	case <-ctx.Done():
		return Result{Message: "the backend did not finish in time; its log tells how it went"}
	}
}

// UpdateLists downloads every list now instead of at the update interval and waits for
// what it came to: the rule sets sing-box downloads, and the plain lists the backend
// downloads itself. It is for callers outside the goroutine of Run.
func (s *Supervisor) UpdateLists(ctx context.Context) ListsUpdate {
	reply := make(chan ListsUpdate, 1)
	select {
	case s.updates <- reply:
	case <-ctx.Done():
		return ListsUpdate{Lines: []string{"the backend is busy"}}
	}
	select {
	case result := <-reply:
		return result
	case <-ctx.Done():
		return ListsUpdate{Lines: []string{"the update did not finish in time; the log of the backend tells how it went"}}
	}
}

// updateLists starts an update of the lists of the state that runs and answers when it
// is over. The goroutine of Run is not held: the settings can be applied meanwhile, and
// an update of a state that was replaced ends with that state.
func (s *Supervisor) updateLists(reply chan<- ListsUpdate) {
	// the names of the community lists are asked for with them: a list the release added is
	// offered after the update (community.go)
	community := s.fetchCommunity(time.Now())
	current := s.current
	if current == nil {
		if community == nil {
			reply <- ListsUpdate{Lines: []string{"nothing runs: there are no lists to update"}}
			return
		}
		go func() {
			reply <- ListsUpdate{Lines: []string{"nothing runs: there are no lists to update", <-community}}
		}()
		return
	}
	instance := current.instance
	go func() {
		defer s.survive("the update of the lists asked for", func() {
			// the answer may have gone already
			select {
			case reply <- ListsUpdate{Lines: []string{"the update ended with a fault of the backend; its log has it"}}:
			default:
			}
		})
		deadline := time.Now().Add(listsUpdateTimeout)
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		result := ListsUpdate{OK: true}
		summary, err := instance.UpdateRuleSets(ctx)
		switch {
		case err != nil:
			result.OK = false
			result.Lines = append(result.Lines, "rule sets: "+model.OneLine(err.Error()))
		case summary.Total > 0:
			result.OK = summary.Failed == 0
			result.Lines = append(result.Lines, E.New("rule sets: ", summary.Total, " asked, ", summary.Loaded, " with a new list, ", summary.Failed, " failed").Error())
		}
		if len(result.Lines) == 0 {
			result.Lines = []string{"the settings have no list that is downloaded"}
		}
		if community != nil {
			// bounded by communityFetchTimeout; a failure to ask for the names is told, the
			// lists themselves were updated
			select {
			case line := <-community:
				result.Lines = append(result.Lines, line)
			case <-ctx.Done():
			}
		}
		level := "info"
		if !result.OK {
			level = "warn"
		}
		s.log(level, "lists updated on request: ", strings.Join(result.Lines, "; "))
		reply <- result
	}()
}

// ListStatus tells what is known of the rule sets of the configuration that runs: none
// when nothing runs. It is for callers outside the goroutine of Run.
func (s *Supervisor) ListStatus(ctx context.Context) []ListState {
	reply := make(chan []ListState, 1)
	select {
	case s.statuses <- reply:
	case <-ctx.Done():
		return nil
	}
	select {
	case states := <-reply:
		return states
	case <-ctx.Done():
		return nil
	}
}

// listStatus collects the state of the lists of what runs. A remote rule set's last
// error and next try are sing-box's own and not told here; its log has them (the first
// failure as an error, then a count every ten minutes).
func (s *Supervisor) listStatus() []ListState {
	current := s.current
	states := []ListState{}
	if current == nil {
		return states
	}
	for _, ruleSet := range current.result.RuleSets {
		state := ListState{Tag: ruleSet.Tag}
		switch {
		case ruleSet.Path == "":
			state.Kind, state.URL, state.Format = "remote", ruleSet.URL, ruleSet.Format
			if updated, known := current.instance.RuleSetUpdated(ruleSet.Tag); known {
				state.LastUpdated = &updated
			}
		default:
			state.Kind, state.Path = "file", ruleSet.Path
		}
		states = append(states, state)
	}
	return states
}

// RestoreRouting puts back what something of the router took from the backend, as at
// "/etc/init.d/network restart": netifd, restarted, flushes the rules it does not own,
// and the loopback that goes down takes the route of the table with it. The firewall
// table and the DNS of the LAN are put back too when they are gone. Nothing is rebuilt;
// with nothing running nothing is done. It tells what it did; it is for callers outside
// the goroutine of Run (the hotplug script of the package asks at every ifup). The ask is
// never lost: a backend busy for longer than the caller waits (a start of sing-box on a slow
// router) restores when it is free, and asks made meanwhile come to one restore (F32).
func (s *Supervisor) RestoreRouting(ctx context.Context) string {
	reply := make(chan string, 1)
	s.restoreAccess.Lock()
	s.restoreWaiters = append(s.restoreWaiters, reply)
	s.restoreAccess.Unlock()
	select {
	case s.restoreDue <- struct{}{}:
	default:
		// a restore is asked for already, and it takes this ask too
	}
	select {
	case result := <-reply:
		return result
	case <-ctx.Done():
		return "the backend is busy: it restores when it is free"
	}
}

// restoreAsked runs the restore asked for (RestoreRouting) and tells each that asked what it
// did; a backend that stops tells them so.
func (s *Supervisor) restoreAsked(stopping bool) {
	s.restoreAccess.Lock()
	waiters := s.restoreWaiters
	s.restoreWaiters = nil
	s.restoreAccess.Unlock()
	result := "the backend stops"
	if !stopping {
		result = s.restoreRouting()
	}
	for _, reply := range waiters {
		reply <- result
	}
}

// CheckDataplane asks for the regular check now (keepDataplane), without waiting for it: the
// script include of the package has fw4 ask after each start and reload of the firewall, and a
// stop of the firewall before a start deletes the table. An ask made while one waits is the
// same ask.
func (s *Supervisor) CheckDataplane() string {
	select {
	case s.checkDue <- struct{}{}:
		return "the check is asked for"
	default:
		return "the check is asked for already"
	}
}

func (s *Supervisor) restoreRouting() string {
	// procd reloads dnsmasq for the interface that came up as well
	s.kickDnsmasq(dnsmasqAfterNetwork)
	// the downloads of the lists that failed may go now (the hotplug script of the clock asks
	// too, when the clock is set); they go directly when nothing runs. They go last: through
	// the sing-box the settings applied again for the change of the network start, not through
	// the one that is replaced under them
	defer func() {
		if now := time.Now(); s.subscriptions.retryFailed(now) {
			s.downloadDue(now, "")
		}
	}()
	current := s.current
	if current == nil {
		if !s.failed {
			return "nothing runs"
		}
		return s.retryFailed()
	}
	// an uplink that came up: sysntpd learns of it only at its next try
	s.kickClock()
	var restored []string
	if s.allowBridged() {
		restored = append(restored, "bridged packets out of the IP firewall (br_netfilter)")
	}
	// what could not be set up may be possible with the network as it is now
	finished := s.finish(true)
	// procd reloads dnsmasq for the interface that came up: the take-over is looked at
	// whatever the stamp of its settings says
	back, problems := s.putBack(current, true)
	restored = append(restored, back...)
	for _, problem := range problems {
		s.log(problem.level, problem.text)
	}
	// an uplink that came up, or the rules a restart of the network flushed
	routed := s.routeUplinks()
	var message string
	if len(restored) > 0 {
		message = strings.Join(restored, ", ") + " had gone and are back"
		s.log("warn", "the network changed: ", message)
	}
	if finished {
		if message != "" {
			message += "; "
		}
		message += "what could not be set up before is set up now"
	}
	if routed != "" {
		if message != "" {
			message += "; "
		}
		message += routed
	}
	if changes, lost := s.drift(current); len(changes) > 0 {
		// The router has changed under the configuration: an interface came up after
		// podkop or got another device, the LAN got its address or another one (the
		// mixed proxies listen on it). The firewall takes the new devices, and a
		// configuration that is the same leaves sing-box running. A socket sing-box
		// listened on and has lost is listened on again by a new instance.
		change := strings.Join(changes, "; ")
		if message != "" {
			message += "; "
		}
		if !lost && change == s.unapplied {
			// the settings did not take for it before; a change of the settings or another
			// one of the network tries again
			message += "the settings did not take for " + change + " before: not applied again"
		} else {
			s.log("info", "the network changed under the settings (", change, "): they are applied again")
			result := s.apply(lost)
			s.unapplied = ""
			if !result.Code.Taken() {
				s.unapplied = change
			}
			message += "the settings applied again for " + change + ": " + result.Message
		}
	}
	if message == "" {
		return "nothing was missing"
	}
	return message
}

// retryFailed tries a start that failed again when a try is due (retryPause): an address
// that was not there (the loopback while the network restarted), a port another program
// held, a backend before this one that kept ending: what kept sing-box from starting may be
// gone. It tells what it did.
func (s *Supervisor) retryFailed() string {
	if wait := retryPause(s.failures) - time.Since(s.failedAt); wait > 0 {
		return "the start failed " + strconv.Itoa(s.failures) + " times in a row: it is tried again from " + time.Now().Add(wait).In(zone.Local()).Format(time.TimeOnly)
	}
	s.log("info", "the start failed before (", s.failures, " in a row): it is tried again")
	result := s.Boot()
	return "the start that had failed was tried again: " + result.Message
}

// problem is a line putBack leaves to its caller to log.
type problem struct{ level, text string }

// putBack puts back the rules and the route of the routing table, the firewall table and the
// take-over of the DNS of the LAN when they are gone, and tells what it put back, and what
// it could not look at or put back. lookDNS looks at the take-over whatever the stamp of the
// settings of dnsmasq says; else only a stamp that changed since the last look is looked at
// (the uci program runs then).
func (s *Supervisor) putBack(current *running, lookDNS bool) (restored []string, problems []problem) {
	ipv6 := current.ipv6()
	present, err := s.options.System.RoutingPresent(ipv6)
	if err != nil {
		problems = append(problems, problem{"warn", "look at the routing: " + err.Error()})
	} else if !present {
		err = s.options.System.ApplyRouting(ipv6)
		if err != nil {
			problems = s.notPutBack(current, E.Cause(err, "put the routing back"), problems)
		} else {
			restored = append(restored, "the rule and the route of the routing table")
		}
	}
	now, err := s.options.System.FirewallCount()
	if err != nil {
		problems = append(problems, problem{"warn", "look at the firewall table: " + err.Error()})
	} else if lost := s.firewallSeen.Lost(now); lost != "" && current.firewall != nil {
		// (without a plan the table was not set up: finish has it)
		err = s.updateFirewall(nil, current.firewall)
		if err != nil {
			current.firewall = nil
			s.notFinished(current, E.Cause(err, "put the firewall table back"))
			// that was the first try
			s.finishFailed()
		} else {
			if lost == "the table" {
				restored = append(restored, "the firewall table")
			} else {
				restored = append(restored, "the firewall table (it had lost "+lost+")")
			}
		}
	}
	if current.result.Dataplane.TakeDNS {
		if lookDNS || s.options.System.DNSStamp() != s.dnsSeen {
			changed, err := s.options.System.TakeOverDNS()
			if err != nil {
				problems = s.notPutBack(current, E.Cause(err, "point the DNS of the LAN at the backend"), problems)
			} else {
				s.dnsTaken.Store(true)
				// after the take-over's own change, if it made one
				s.dnsSeen = s.options.System.DNSStamp()
				if changed {
					restored = append(restored, lanDNS)
				}
			}
		}
	}
	return restored, problems
}

// notPutBack takes what putBack could not put back of the routing or the DNS: the settings do not run
// whole from then on, and it is told and tried again as what an apply could not set up. While something is
// missing already it is told, and this is one more problem for the log.
func (s *Supervisor) notPutBack(current *running, err error, problems []problem) []problem {
	if current.unfinished != nil {
		return append(problems, problem{"error", err.Error()})
	}
	s.notFinished(current, err)
	// that was the first try
	s.finishFailed()
	return problems
}

// lanDNS is what putBack tells when it took the DNS of the LAN over again.
const lanDNS = "the DNS of the LAN"

// keepDataplane is the regular check of a running backend (checkInterval, and CheckDataplane):
// it puts back what something of the router took from the backend with no interface coming up,
// which restoreRouting would look at. A stop of the firewall deletes every nftables table (fw4
// flush; opkg's upgrade of firewall4 stops it too), and so does "nft flush ruleset"; a flush of
// the routing rules takes the backend's; a "uci revert" or a "uci commit" of another program
// changes what dnsmasq is given (F25, F116). The check reads what the kernel counts of the
// firewall table (firewall.Count), the routing rules and the routes of the table once per
// family, and the stamp of the settings of dnsmasq: 0.2-0.8 ms of CPU on the router VM
// (x86-64), 6.5-26 ms on the emulated MIPS 24Kc, the slow end of the routers (the more with 20
// chains and IPv6; lab/v0825/dpcheck, notes/2026-12-09-dataplane-check.md). Not the rules
// themselves: decoding them costs 37-790 ms there. Left to the changes of the network: the
// rules of the uplinks and the devices of the interfaces (netifd tells of their changes), and
// the sockets sing-box listens on, whose reading costs with every socket of the router (20 ms
// on the VM, 305 ms on the emulated MIPS, with 6700 sockets).
func (s *Supervisor) keepDataplane() {
	current := s.current
	if current == nil {
		return
	}
	s.finish(false)
	restored, problems := s.putBack(current, false)
	if len(restored) > 0 {
		s.log("warn", "the regular check: ", strings.Join(restored, ", "), " had gone and are back")
		if current.unfinished != nil {
			// it may be all that was missing: the settings are told as applied now, not at the next try
			s.finish(true)
		}
	}
	if slices.Contains(restored, lanDNS) {
		// the take-over started dnsmasq with its settings, as a start of the backend does: the
		// watch looks whether it runs with them (no interface came up, whose look is later)
		s.kickDnsmasq(dnsmasqAfterChange)
	}
	// what it cannot do it would log every 30 s: each new problem once
	var told []string
	for _, problem := range problems {
		told = append(told, problem.text)
	}
	if text := strings.Join(told, "; "); text != s.keepTold {
		for _, problem := range problems {
			s.log(problem.level, "the regular check: ", problem.text)
		}
		s.keepTold = text
	}
}

// notFinished records that something around the sing-box that runs could not be set up, and has the
// next regular check try it again.
func (s *Supervisor) notFinished(current *running, err error) {
	s.log("error", err)
	current.unfinished = err
	s.finishFailures, s.finishAt = 0, time.Time{}
	s.tellAgain("")
}

// finish tries again what of the settings that run is not done (running.missing): the rule-set files that
// could not be written, which sing-box reads as soon as they change, and what could not be set up around
// it, all of it, as at a start. The regular check tries first within checkInterval and then after 1, 2, 4, 8 and
// every 10 minutes (downloadBackoff, as an apply of taken lists is tried again): what the kernel
// refused it mostly refuses again, and setting the whole table up costs with every set of it. A table
// that is not what the last try left (tableMoved) is a try at its next look: with the table gone nothing
// takes the FakeIP traffic. asked is a try whatever that says: the network or fw4 changed, a rule set
// brought another list. It tells whether everything is set up since.
func (s *Supervisor) finish(asked bool) bool {
	current := s.current
	if current == nil || current.missing() == nil || !asked && time.Now().Before(s.finishAt) && !s.tableMoved() {
		return false
	}
	before := current.missing().Error()
	if current.notWritten != nil {
		current.notWritten = s.writeFiles(current.result)
	}
	if current.unfinished != nil {
		// IPv6 as well, as at a start: what failed with it and then without it was not of IPv6 alone
		current.noIPv6 = false
		current.unfinished = s.surround(nil)
	}
	err := current.missing()
	if err == nil {
		s.finishFailures = 0
		s.log("info", "what podkop could not do before is done: ", before)
		s.tellAgain("what could not be set up before is set up: the settings are applied")
		return true
	}
	again := s.finishFailed()
	level := "info"
	if err.Error() != before {
		level = "error"
	}
	s.log(level, "podkop could not ", err, " (tried again ", s.finishFailures, " times in a row), the next try at ", again.In(zone.Local()).Format(time.TimeOnly))
	return false
}

// finishFailed counts a try of finish that failed and tells when the regular check tries again.
func (s *Supervisor) finishFailed() time.Time {
	s.finishFailures++
	s.finishAt = time.Now().Add(downloadBackoff(s.finishFailures))
	s.finishSeen, _ = s.options.System.FirewallCount()
	return s.finishAt
}

// tableMoved tells that the kernel counts another firewall table than after the last try of finish: it
// went, came back or was changed, and what kept podkop from setting it up may have ended with that (a
// program that held it, whose table goes with it).
func (s *Supervisor) tableMoved() bool {
	now, err := s.options.System.FirewallCount()
	seen := s.finishSeen
	return err == nil && (now.Present != seen.Present || now.Table != seen.Table || !maps.Equal(now.Chains, seen.Chains))
}

// tellAgain makes the last result again after what is around sing-box changed with no apply: applied,
// or incomplete (done). A result of settings that were refused since stays: they are not those that run.
func (s *Supervisor) tellAgain(message string) {
	if s.current.settings == s.settingsRead {
		s.done(api.OutcomeApplied, false, message)
	}
}

// routeUplinks keeps the rules for the sockets of sing-box bound to an uplink
// (System.RouteUplinks) and tells the uplinks it added a rule for; a failure is only
// logged: sockets that are not bound do not need the rules.
func (s *Supervisor) routeUplinks() string {
	added, err := s.options.System.RouteUplinks()
	if err != nil {
		s.log("warn", "route the sockets bound to an uplink: ", err)
	}
	if len(added) == 0 {
		return ""
	}
	message := "what sing-box sends bound to " + strings.Join(added, ", ") + " goes by the main routing table"
	s.log("info", message)
	return message
}

// drift tells what of the router the running configuration no longer matches: the
// interface names that stand for another device now than when it was built ("wan:
// pppoe-wan"), the address of the LAN, and the sockets of its inbounds that nothing
// listens on any more; lost tells there is one of these.
func (s *Supervisor) drift(current *running) (changes []string, lost bool) {
	built := current.result.Facts
	// netifd that does not answer (busy while the network restarts) tells nothing
	if names := plan.InterfaceNames(current.settings); len(names) > 0 {
		now := s.options.System.Devices(names)
		for _, name := range names {
			if now == nil {
				break
			}
			if now[name] != built.Devices[name] {
				device := now[name]
				if device == "" {
					device = name
				}
				changes = append(changes, name+": "+device)
			}
		}
	}
	// an address that went away is no change: the sockets bound to it listen again when
	// it is back, and one that is not there cannot be listened on
	if address := s.options.System.LANAddress(); address != "" && address != built.LANAddress {
		changes = append(changes, "the address of the LAN: "+address+" (was "+cmp.Or(built.LANAddress, "none")+")")
	}
	// a DNS server of the list that is an address of the router now: one that came up after podkop
	if current.settings != nil && len(newOwnDNSRows(&current.settings.Settings, built.DNSAtRouter, s.options.System.DNSAtRouter())) > 0 {
		changes = append(changes, "a DNS server of the list is an address of this router")
	}
	// IPv6 of the router (::1) that came or went since, while the settings send IPv6 through podkop
	if current.settings != nil && current.settings.Settings.IPv6Routing == model.IPv6Podkop && s.options.System.IPv6() != built.IPv6 {
		changes = append(changes, "the IPv6 of the router (::1): "+map[bool]string{true: "there", false: "gone"}[s.options.System.IPv6()])
	}
	if change := s.forwardingChange(current); change != "" {
		changes = append(changes, change)
	}
	// a user of the router's torrent clients that the router has gained or lost since (the package
	// of the client installed after the setting was made): its number is in the firewall's rules
	if routerUsersChanged(current) {
		changes = append(changes, "the users of the router's torrent clients")
	}
	if listening := s.options.System.Listening(); listening != nil {
		for _, inbound := range inboundSockets(current.result.Config) {
			if !listensOn(listening, inbound.protocol, inbound.address) {
				changes = append(changes, "nothing listens on "+inbound.protocol+" "+inbound.address.String()+" ("+inbound.tag+")")
				lost = true
			}
		}
	}
	return changes, lost
}

// newOwnDNSRows are the rows of the DNS server list that are the router itself now and were not when
// the configuration was built. One that is no longer is no change: an address that went away with
// its interface comes back with it.
func newOwnDNSRows(settings *model.Settings, built []netip.Prefix, now []netip.Prefix) []int {
	before := plan.OwnDNSRows(settings, built)
	return slices.DeleteFunc(plan.OwnDNSRows(settings, now), func(row int) bool { return slices.Contains(before, row) })
}

// forwardingChange tells the networks fw4 forwards to an uplink (System.Forwarding) when they are
// not those the configuration that runs was built with: a zone or a forwarding of fw4 changed, a
// network of such a zone came up or went down. "" when they are the same or cannot be read.
func (s *Supervisor) forwardingChange(current *running) string {
	now, known := s.options.System.Forwarding()
	if !known || slices.Equal(now, current.result.Facts.Forwarding) {
		return ""
	}
	return "the networks fw4 forwards to an uplink: " + cmp.Or(strings.Join(now, ", "), "none")
}

// keepForwarding applies the settings again when the networks fw4 forwards to an uplink changed
// (forwardingChange): the include of fw4 asks after each start and reload of the firewall
// (CheckDataplane), a change of its zones or forwardings among them. Only the firewall's table
// changes with it; sing-box keeps running.
func (s *Supervisor) keepForwarding() {
	current := s.current
	if current == nil {
		return
	}
	change := s.forwardingChange(current)
	if change == "" || change == s.unapplied {
		return
	}
	s.log("info", "the firewall changed under the settings (", change, "): they are applied again")
	result := s.apply(false)
	s.unapplied = ""
	if !result.Code.Taken() {
		s.unapplied = change
	}
}

// listensOn tells whether a socket listens on exactly this address: sing-box binds the
// address of an inbound as it is, and a wildcard socket of another program (dnsmasq on
// [::]:53) is not one of its own.
func listensOn(listening []sockets.Listener, protocol string, at netip.AddrPort) bool {
	return slices.ContainsFunc(listening, func(listener sockets.Listener) bool {
		return listener.Protocol == protocol && listener.Address.Port() == at.Port() && listener.Address.Addr().Unmap() == at.Addr().Unmap()
	})
}

type inboundSocket struct {
	tag      string
	protocol string
	address  netip.AddrPort
}

// inboundSockets are the sockets the inbounds of a configuration listen on: TCP, and UDP
// too for the transparent proxy and the DNS inbound (types tproxy and direct) unless their
// network says otherwise.
func inboundSockets(config []byte) []inboundSocket {
	var document struct {
		Inbounds []struct {
			Type       string `json:"type"`
			Tag        string `json:"tag"`
			Listen     string `json:"listen"`
			ListenPort uint16 `json:"listen_port"`
			Network    string `json:"network"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(config, &document) != nil {
		return nil
	}
	var result []inboundSocket
	for _, inbound := range document.Inbounds {
		address, err := netip.ParseAddr(inbound.Listen)
		if err != nil || inbound.ListenPort == 0 {
			continue
		}
		at := netip.AddrPortFrom(address, inbound.ListenPort)
		if inbound.Network != "udp" {
			result = append(result, inboundSocket{tag: inbound.Tag, protocol: "tcp", address: at})
		}
		if (inbound.Type == "tproxy" || inbound.Type == "direct") && inbound.Network != "tcp" {
			result = append(result, inboundSocket{tag: inbound.Tag, protocol: "udp", address: at})
		}
	}
	return result
}

// Probe tells what the backend saw of the check name of a label: whether its DNS question
// came, and whether a connection to it came in through the transparent proxy inbound. It
// waits for the connection for the given time, the usual one when that is zero. A
// device of the LAN is checked this way: it opens a connection to the name and asks.
func (s *Supervisor) Probe(ctx context.Context, label string, wait time.Duration) ProbeResult {
	if !probe.ValidLabel(label) {
		return ProbeResult{}
	}
	return s.probe(ctx, probeRequest{label: label, wait: wait})
}

// ProbeSelf checks the router itself: the backend opens a connection to a fresh check
// name with the resolver and the routing a program of the router has, and tells what
// came of it.
func (s *Supervisor) ProbeSelf(ctx context.Context) ProbeResult {
	return s.probe(ctx, probeRequest{})
}

func (s *Supervisor) probe(ctx context.Context, request probeRequest) ProbeResult {
	if request.wait <= 0 {
		request.wait = probeWaitDefault
	}
	request.wait = min(request.wait, probeWaitLimit)
	request.reply = make(chan ProbeResult, 1)
	select {
	case s.probes <- request:
	case <-ctx.Done():
		return ProbeResult{}
	}
	select {
	case result := <-request.reply:
		return result
	case <-ctx.Done():
		return ProbeResult{}
	}
}

// answerProbe answers a question about a check name without holding the goroutine of Run.
func (s *Supervisor) answerProbe(request probeRequest) {
	current, watcher := s.current, s.options.Watcher
	if current == nil || watcher == nil {
		request.reply <- ProbeResult{}
		return
	}
	instance := current.instance
	go func() {
		defer s.survive("a check name", func() {
			select {
			case request.reply <- ProbeResult{}:
			default:
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), request.wait)
		defer cancel()
		label := request.label
		if label == "" {
			label = probe.NewLabel()
			go func() {
				defer s.survive("a knock at a check name", nil)
				_, _ = probe.Knock(ctx, label)
			}()
		}
		arrival, arrived := watcher.Wait(ctx, label)
		var result ProbeResult
		address, known, err := instance.FakeIPAddress(probe.Name(label))
		if err != nil {
			s.log("error", "a check name: ", err)
		} else if known {
			result.DNS, result.Address = true, address.String()
		}
		// through another inbound a connection proves nothing of the firewall and the
		// routing: a proxy inbound of a section is reached without them
		if arrived && (arrival.Inbound == plan.TProxyInboundTag || arrival.Inbound == plan.BitTorrentCheckInboundTag) {
			result.Connection, result.Client = true, arrival.Source.String()
		}
		request.reply <- result
	}()
}

// Run boots, then serves until the context ends: reload applies the settings again, a
// rule set that sing-box reloaded refills the firewall sets. At the end everything is
// taken back.
func (s *Supervisor) Run(ctx context.Context, reload <-chan struct{}) error {
	s.Begin(ctx)
	go s.bitTorrent.poll(ctx)
	// a download brings several rule sets one after another: the firewall is refilled
	// once, deriveMerge after the last of them (deriveMergeLimit after the first at the
	// latest), and nothing else waits meanwhile
	var merge <-chan time.Time
	var mergeFirst time.Time
	check := time.NewTicker(checkInterval)
	defer check.Stop()
	subscriptionTicker := time.NewTicker(subscriptionTick)
	defer subscriptionTicker.Stop()
	// a start that failed is tried again by the clock too (retryDue)
	var retry <-chan time.Time
	var retryAt time.Time
	for !s.stuck {
		if due, ok := s.retryDue(); !ok {
			retry, retryAt = nil, time.Time{}
		} else if !due.Equal(retryAt) {
			retry, retryAt = time.After(max(time.Until(due), 0)), due
		}
		select {
		case <-retry:
			retry, retryAt = nil, time.Time{}
			if ctx.Err() != nil {
				// a start tried again would hold up the stop
				continue
			}
			s.retryFailed()
		case <-ctx.Done():
			s.stop(s.stopReason())
			s.settleDnsmasq()
			return s.stuckError()
		case <-check.C:
			if s.current != nil {
				s.learnLine()
				s.allowBridged()
				s.bitTorrent.tick(s.current)
				s.keepDataplane()
				s.keepProxies()
			}
		case <-s.checkDue:
			if ctx.Err() == nil {
				s.finish(true)
				s.keepDataplane()
				s.keepForwarding()
			}
		case now := <-subscriptionTicker.C:
			s.downloadDue(now, "")
			s.subscriptions.applyTaken()
			s.communityDue(now)
		case result := <-s.community.results:
			s.takeCommunity(result)
		case result := <-s.subscriptions.downloads:
			s.takeList(result)
		case request := <-s.subscriptions.requests:
			s.askDownload(request)
		case <-reload:
			s.Apply()
		case reply := <-s.requests:
			reply <- s.Apply()
		case reply := <-s.updates:
			s.updateLists(reply)
		case request := <-s.probes:
			s.answerProbe(request)
		case reply := <-s.statuses:
			reply <- s.listStatus()
		case <-s.restoreDue:
			// a start tried again would hold up the stop
			s.restoreAsked(ctx.Err() != nil)
		case <-s.derive:
			now := time.Now()
			if merge == nil {
				mergeFirst = now
			}
			if now.Sub(mergeFirst) < deriveMergeLimit {
				merge = time.After(deriveMerge)
			}
		case <-merge:
			merge = nil
			s.refreshFirewall()
		}
	}
	return s.stuckError()
}

// how long the refill of the firewall sets waits for more rule sets to load, after the
// last load and after the first at the most
const (
	deriveMerge      = 500 * time.Millisecond
	deriveMergeLimit = 5 * time.Second
)

// checkInterval is how often a running backend looks at what other programs may change under
// it: whether one has let bridged packets through the IP firewall hooks again (dockerd does at
// its start), whether the users of the router's torrent clients changed (bitTorrentRuntime.
// tick), whether the firewall table, the routing or the take-over of the DNS of the LAN went
// (keepDataplane), and whether the port of a mixed proxy left out for another program is free
// (keepProxies). One schedule for all. What goes is gone for 15 s on average:
// a check every 30 s is 0.02-0.09% of the emulated MIPS 24Kc, the slow end of the routers,
// where podkop alone takes 0.25-2.9% with nothing asked of it (notes/2026-12-09-dataplane-
// check.md); the script include of fw4 asks at once after each start of the firewall, the
// cause seen most (CheckDataplane).
const checkInterval = 30 * time.Second

// allowBridged keeps bridged packets out of the IP firewall hooks (System.
// AllowBridgedTraffic) and logs each switch that had to be turned off: another program
// turned it on, and it breaks the transparent proxy for the devices behind the LAN bridge.
// It tells whether anything was turned off.
func (s *Supervisor) allowBridged() bool {
	changed := s.options.System.AllowBridgedTraffic()
	for _, name := range changed {
		s.log("warn", name, " was 1 (br_netfilter): set to 0")
	}
	return len(changed) > 0
}

// stuckError is what ends Run when sing-box did not close: nil when it did.
func (s *Supervisor) stuckError() error {
	if s.stuck {
		return engine.ErrStuck
	}
	return nil
}

// listKey is a local list as its check knows it: its format and the hash of its content.
type listKey struct {
	format string
	sum    [sha256.Size]byte
}

type listCheck struct {
	skipped int
	first   string
	err     error
}

// checkList is plan.Options.CheckList with what the checks found remembered: a list is
// read once an apply however many times the plan is built, and not at all when it is as
// it was. The lists of this apply are noted in used.
func (s *Supervisor) checkList(used map[listKey]bool) func(format string, content []byte) (int, string, error) {
	return func(format string, content []byte) (int, string, error) {
		key := listKey{format, sha256.Sum256(content)}
		used[key] = true
		if found, known := s.listChecks[key]; known {
			return found.skipped, found.first, found.err
		}
		skipped, first, err := engine.CheckRuleSet(format, content)
		s.listChecks[key] = listCheck{skipped, first, err}
		return skipped, first, err
	}
}

func sameKeys(left map[listKey]bool, right map[listKey]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for key := range left {
		if !right[key] {
			return false
		}
	}
	return true
}

// candidate is settings that were read and checked, not yet running.
type candidate struct {
	settings *model.Config
	result   *plan.Result
	// hot is set when sing-box can take the configuration while it runs (hotPlan)
	hot *hotSwap
	// without tells that a server was found out by the check of this configuration, and left out of
	// it: what is left may be one sing-box can take while it runs after all
	without bool
}

// prepare reads the settings and makes the configuration and the files of them. The
// configuration is built by sing-box with its files in a place of their own: settings
// that cannot run are found out here, with nothing of the running state touched.
// faultWhileReading lets a test fault where the settings are read.
var faultWhileReading func()

// writeStaged writes a file of the check of a configuration, writeRuleSet one of the configuration that
// runs (the tests make them fail).
var writeStaged, writeRuleSet = render.WriteFile, render.WriteFile

// onRAM tells whether a path is in RAM; a variable for the tests
var onRAM = dataplane.OnRAM

// unwritten is a configuration that was not checked because a file of the check could not be
// written: of the router, not of the settings. On a full /tmp, or a file system that fails
// (ENOSPC, EIO), the settings are not judged by it: the start failed, and is tried again as
// one that failed is (F106: it was taken for settings that cannot be used, and never tried
// again after the space came back).
type unwritten struct{ error }

func (u *unwritten) Unwrap() error { return u.error }

// notChecked tells whether settings were not checked for want of the space or of a file system
// to write in (unwritten).
func notChecked(err error) bool {
	var failed *unwritten
	return errors.As(err, &failed) && (errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EDQUOT))
}

func (s *Supervisor) prepare(checked bool) (next *candidate, err error) {
	// A fault while the settings are read (the UCI file, a link, a list) must not end the
	// process: procd would start it again, the same settings would fault again, and the
	// DNS of the LAN would point at a backend that is never there. The settings are
	// refused instead, as unusable ones are.
	defer func() {
		if fault := recover(); fault != nil {
			os.Stderr.Write(debug.Stack())
			next, err = nil, E.New("a fault of the backend while the settings were read: ", fault)
		}
	}()
	s.keepConfig(RejectedConfig, nil)
	s.notices, s.settingsRead = nil, nil
	// settings of an older format (a backup of 0.8 restored) are converted as the install
	// converts them: the old file is kept beside them
	notes, err := migrate.File(s.options.SettingsPath)
	if err != nil {
		return nil, E.Cause(err, "convert the settings to the format of this version")
	}
	for _, note := range notes {
		s.log("warn", note)
	}
	content, err := os.ReadFile(s.options.SettingsPath)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	if faultWhileReading != nil {
		faultWhileReading()
	}
	parsed, err := uci.Parse(content)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	settings, err := model.Load(parsed)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	s.refusals.begin(content, settings.Settings.KeepsHellos())
	// a configuration checked after a swap sing-box refused is built again: its warnings were told
	s.clashKey(settings, !checked)
	s.syncSubscriptions(settings, !checked)
	s.settingsRead = settings
	if !settings.Routes() {
		return nil, errNothingToRoute
	}
	servers := s.servers()
	facts := plan.Facts{LANAddress: s.options.System.LANAddress(), Devices: s.options.System.Devices(plan.InterfaceNames(settings)), NTPServerNames: s.options.System.NTPServerNames(),
		UserIDs: userIDs(settings.Settings.BitTorrentRouterUsers), IPv6: settings.Settings.IPv6Routing == model.IPv6Podkop && s.options.System.IPv6(),
		DNSAtRouter: s.options.System.DNSAtRouter(), NoAES: !engine.AESHardware()}
	if facts.Devices == nil && s.current != nil {
		// netifd did not answer: the devices the names stood for so far, not the names
		facts.Devices = s.current.result.Facts.Devices
	}
	if forwarding, known := s.options.System.Forwarding(); known {
		facts.Forwarding = forwarding
	} else if s.current != nil {
		facts.Forwarding = s.current.result.Facts.Forwarding
	}
	if s.listChecks == nil {
		s.listChecks = make(map[listKey]listCheck)
	}
	used := make(map[listKey]bool)
	noExternalUI := s.noDashboard(settings, !checked)
	var around []notice.Notice
	around = append(around, migrate.Changes(s.options.SettingsPath, parsed)...)
	if noExternalUI {
		around = append(around, notice.Notice{Code: notice.YACDMissing, Section: notice.SectionSettings, Field: "enable_yacd"})
		if !checked {
			s.log("warn", "there is no dashboard YACD to serve: the Clash API runs without it")
		}
	}
	build := func(ruleSetDir string) (*plan.Result, error) {
		options := plan.Options{RuleSetDir: ruleSetDir, DecodeLink: engine.DecodeLink, CheckList: s.checkList(used), DownloadURL: s.options.DownloadURL,
			ExternalUI: s.options.YACDServedDir, NoExternalUI: noExternalUI, Servers: servers, CommunityLists: s.community.names(), GoneCommunityLists: s.community.gone(),
			CheckOutbound: func(outbound []byte) error {
				_, err := engine.CheckOutbound(outbound, settings.Settings.TorUnrestricted)
				return err
			},
			TorRestricted: engine.TorRestricted,
			// sing-box runs in this process: a program it starts is found on this PATH
			LookPath: exec.LookPath,
			// a port another program has keeps one proxy from being made, not all of sing-box
			PortTaken: s.options.System.PortTaken,
			Refused:   s.refusals.of}
		if s.options.Watcher != nil {
			options.CheckNames = plan.CheckNames{Suffix: probe.Suffix, DeadEndAddress: probe.DeadEndAddress, DeadEndPort: probe.DeadEndPort}
		}
		return plan.Build(settings, facts, options)
	}
	for without := false; ; without = true {
		anew := checked || without
		result, err := build(s.options.RuleSetDir)
		if err != nil {
			return nil, err
		}
		// the treatments stored by 0.8.28 and before are taken by the identities of now from here on
		settings.RenameCures(result.Tags.RenamedServers())
		s.built = &running{settings: settings, result: &plan.Result{Config: result.Config, Tags: result.Tags}}
		// the lists no release the backend keeps has: a release asked for later may bring them
		// (takeCommunity)
		s.community.missing = result.MissingCommunityLists
		s.notices = append(around[:len(around):len(around)], result.Notices...)
		// what was left out or cannot be honoured is told on every apply: who made a typo
		// looks at the log after the change
		s.tellWarnings(result.Warnings, anew)
		// The configuration that runs, with the same local lists, was built by sing-box
		// already: it is not built again, a big list read again for it
		// and the memory of a second copy beside the one that runs. A local list that
		// changed is checked by sing-box as before, with what it holds against the DNS rules.
		if s.current != nil && bytes.Equal(result.Config, s.current.result.Config) && sameKeys(used, s.checkedLists) {
			s.forgetLists(used)
			s.refusals.forget()
			return &candidate{settings: settings, result: result}, nil
		}
		// Nor is a configuration whose only change are servers of the groups, which sing-box takes
		// while it runs: it built each server when the list was taken (subscription.Check). With
		// checked it is: it is to start anew.
		if s.current != nil && sameKeys(used, s.checkedLists) && !checked {
			hot, why := hotPlan(s.current.result, result)
			if hot != nil {
				s.forgetLists(used)
				s.refusals.forget()
				return &candidate{settings: settings, result: result, hot: hot}, nil
			}
			if !anew && strings.HasPrefix(why, "outbound ") {
				s.log("info", "the outbounds change in a way sing-box does not take while it runs (", why, "): a new sing-box is needed")
			}
		}
		err = s.checkStaged(build)
		var refused *render.Refused
		if errors.As(err, &refused) && s.refusals.learn(refused, settings) {
			// the servers sing-box refuses are left out, and the rest runs
			continue
		}
		s.forgetLists(used)
		s.refusals.forget()
		if err != nil {
			var failed *unwritten
			if !errors.As(err, &failed) {
				// kept as it would have run: the same but for where the rule-set files are
				s.keepConfig(RejectedConfig, result.Config)
			}
			return nil, err
		}
		s.checkedLists = used
		return &candidate{settings: settings, result: result, without: without}, nil
	}
}

// checkStaged has sing-box build a configuration as it will run, with its files in a place of their
// own.
func (s *Supervisor) checkStaged(build func(ruleSetDir string) (*plan.Result, error)) error {
	staged, err := build(filepath.Join(s.options.StagingDir, "rulesets"))
	if err != nil {
		return err
	}
	// the files of the check are not needed after it, and they are in RAM
	defer os.RemoveAll(s.options.StagingDir)
	for _, path := range staged.FileOrder {
		err = writeStaged(path, staged.Files[path])
		if err != nil {
			return &unwritten{E.Cause(err, "write a rule-set file to check")}
		}
	}
	err = s.options.Engine.Check(staged.Config, staged.Links)
	s.tellNotes()
	// what the check built is given back before an instance reads the lists again
	debug.FreeOSMemory()
	return err
}

// noDashboard puts the dashboard YACD of the package in place for settings that turn it on
// (yacd.Ensure): sing-box serves what is there, and downloads one within its start into an
// empty directory. It tells whether there is none to serve.
func (s *Supervisor) noDashboard(settings *model.Config, tell bool) bool {
	if !settings.Settings.EnableYACD || s.options.YACDServedDir == "" {
		return false
	}
	served, err := yacd.Ensure(s.options.YACDBuiltinDir, s.options.YACDServedDir)
	if err != nil && tell {
		s.log("warn", "put the dashboard YACD in place: ", err)
	}
	return !served
}

// forgetLists keeps what the checks found only of the lists of this apply.
func (s *Supervisor) forgetLists(used map[listKey]bool) {
	for key := range s.listChecks {
		if !used[key] {
			delete(s.listChecks, key)
		}
	}
}

// writeFiles stores the rule-set files of a configuration that differ from what was written last
// (Supervisor.written), and those that are gone: something else cleaned /tmp, and without its file no
// sing-box starts. One that cannot be written keeps what it held, and the others are written all the
// same: the first failure is told.
func (s *Supervisor) writeFiles(result *plan.Result) error {
	var failed error
	written := make(map[string][]byte, len(result.Files))
	for _, path := range result.FileOrder {
		held, known := s.written[path]
		if known {
			_, err := os.Stat(path)
			known = !errors.Is(err, os.ErrNotExist)
		}
		if !known || !bytes.Equal(held, result.Files[path]) {
			err := writeRuleSet(path, result.Files[path])
			if err != nil {
				// (it names the copy written beside the file, another one at each try)
				var copied *os.PathError
				if errors.As(err, &copied) {
					err = copied.Err
				}
				if failed == nil {
					failed = E.Cause(err, "write the rule-set file ", path)
				}
				if known {
					written[path] = held
				}
				continue
			}
		}
		written[path] = result.Files[path]
	}
	s.written = written
	return failed
}

// ruleSetDirGone tells that something else took away the directory of the rule-set files written for
// the sing-box that runs.
func (s *Supervisor) ruleSetDirGone() bool {
	for path := range s.written {
		_, err := os.Stat(filepath.Dir(path))
		return errors.Is(err, os.ErrNotExist)
	}
	return false
}

// start builds and starts sing-box of a candidate and waits until it answers.
func (s *Supervisor) start(next *candidate, previous *plan.Result) (Instance, error) {
	err := s.writeFiles(next.result)
	if err != nil && len(s.written) < len(next.result.Files) {
		// one is not there at all. One that is there and holds what it held before the change does not keep
		// sing-box from running, which is worse than a list as it was: it is told and written again once
		// this runs (nowRunning)
		return nil, err
	}
	// sing-box opens the cache file but does not make its directory, and after a reboot
	// settings whose lists are all downloaded or local write no rule-set file that would
	// have made it
	if path := next.settings.Settings.CachePath; path != "" {
		err = os.MkdirAll(filepath.Dir(path), 0o755)
		if err != nil {
			s.log("warn", "make the directory of the cache file: ", err)
		}
	}
	// what the instance before and the check left is given back before this one reads its
	// lists
	debug.FreeOSMemory()
	var hooks []engine.ConnectionHook
	if s.options.Watcher != nil {
		hooks = append(hooks, s.options.Watcher.Note)
	}
	// before the start: the rule sets download while it starts
	s.excludeDownloads(next.settings, next.result)
	instance, err := s.options.Engine.Build(next.result.Config, s.options.EngineLog, hooks...)
	if err != nil {
		return nil, E.Cause(err, "build sing-box")
	}
	// a rule set that sing-box loads refills the firewall sets: told from before the
	// start, so that a load during the start or right after it is not missed, and once an
	// instance, so that applies with the same configuration do not add more callbacks
	tags := make([]string, len(next.result.RuleSets))
	sources := make(map[string]string, len(next.result.RuleSets))
	for index, ruleSet := range next.result.RuleSets {
		tags[index] = ruleSet.Tag
		sources[ruleSet.Tag] = ruleSet.URL
		if ruleSet.URL == "" {
			sources[ruleSet.Tag] = "file " + ruleSet.Path
		}
	}
	instance.OnRuleSetUpdate(tags, func(tag string) {
		// counted before the firewall is told: a refill that reads the count after this
		// reads the content of this load
		s.loads.add(instance, tag)
		s.log("info", "list ", tag, " updated (", sources[tag], ")")
		select {
		case s.derive <- struct{}{}:
		default:
		}
	})
	err = instance.Start()
	if err != nil {
		s.loads.forget(instance)
		if taken := takenBy(err); taken != "" {
			s.log("error", taken)
		}
		if errors.Is(err, engine.ErrStuck) {
			// what it holds is let go only by the end of the process, as in close
			s.log("error", "sing-box does not close after its start failed: giving the router back; the process has to end")
			s.current = nil
			s.release()
			s.stuck = true
		}
		return nil, E.Cause(err, "start sing-box")
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.options.ReadyTimeout)
	defer cancel()
	err = s.options.Engine.Ready(ctx)
	if err != nil {
		s.close(instance)
		return nil, err
	}
	// the choices of the dashboard kept under the tags of a renamed rule, or of v0.8.10; and none
	// of the only server of a rule whose URL test checks it with the rule's own URLs
	instance.AdoptSelections(plan.Adoptions(next.result, previous))
	if unpinned := plan.Unpinned(next.result, previous); len(unpinned) > 0 {
		instance.Select(unpinned)
	}
	s.tellNotes()
	s.storeConfig(next)
	s.tellConfig(next, true)
	for _, tag := range tags {
		s.log("info", "list ", tag, ": ", sources[tag])
	}
	return instance, nil
}

// tellNotes logs what sing-box noted as deprecated and the log does not have yet: each
// note once in the life of the process, those of the start included.
func (s *Supervisor) tellNotes() {
	for _, note := range s.options.Engine.Notes() {
		s.log("warn", note)
	}
}

// storeConfig keeps the configuration that runs in ConfigDir, which the user interface
// shows. sing-box here is given the configuration in memory; nothing is written anywhere
// else (no file of a sing-box package).
func (s *Supervisor) storeConfig(running *candidate) {
	s.keepConfig(RunningConfig, running.result.Config)
}

// retireConfig keeps the configuration that ran, if one did, as the last one: it is
// shown while nothing runs, until the next one runs or a reboot (ConfigDir is in RAM).
func (s *Supervisor) retireConfig() {
	if s.options.ConfigDir == "" {
		return
	}
	_ = os.Rename(filepath.Join(s.options.ConfigDir, RunningConfig), filepath.Join(s.options.ConfigDir, LastConfig))
}

// keepConfig writes a file of ConfigDir, or removes it when content is nil.
func (s *Supervisor) keepConfig(name string, content []byte) {
	if s.options.ConfigDir == "" {
		return
	}
	path := filepath.Join(s.options.ConfigDir, name)
	if content == nil {
		_ = os.Remove(path)
		return
	}
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, content) {
		return
	}
	err = render.WriteFile(path, content)
	if err != nil {
		s.log("warn", "keep the configuration at ", path, ": ", err)
	}
}

// close stops an instance. One that does not stop leaves the process no way to go on:
// its sockets are still bound. What the router was given is taken back, and the
// supervisor is stuck: Run returns engine.ErrStuck, and the process that runs it ends,
// so that the service manager starts another. It tells whether the instance closed.
func (s *Supervisor) close(instance Instance) bool {
	// what reads the instance that runs learns first: a probe the close cuts must not take what the
	// cut did for a finding (diagnoseServer), nor the next probe of its queue start on the way out
	s.statusAccess.Lock()
	if s.live == instance {
		s.live, s.liveLinks, s.liveServers = nil, nil, nil
		s.liveEpoch++
	}
	s.statusAccess.Unlock()
	// sing-box sets the memory limit of Go for the process while it runs and lifts it when
	// it closes; the next one sets it again only when it starts. The limit it had stays
	// meanwhile: the build of the next one reads its local lists, the biggest allocation
	// of an apply. A negative value only reads the limit.
	limit := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(limit)
	defer s.loads.forget(instance)
	err := instance.Close(engine.StopTimeout)
	if err == engine.ErrStuck {
		s.log("error", "sing-box does not close: giving the router back; the process has to end")
		s.current = nil
		s.release()
		s.stuck = true
		return false
	}
	if err != nil {
		s.log("warn", "sing-box closed with an error: ", err)
	}
	return true
}

// Boot brings the router up from the settings. When that cannot be done the router is
// left as it is without the backend, with its own DNS working, and the supervisor stays
// to try again when the settings change.
func (s *Supervisor) Boot() Result {
	started := time.Now()
	s.writeState(stateBooting)
	// what a backend before this one kept is what ran last, not what runs
	s.retireConfig()
	next, err := s.prepare(false)
	if errors.Is(err, errNothingToRoute) {
		return s.idle(nil)
	}
	if notChecked(err) {
		s.log("error", "the settings could not be checked: ", err, "; the start is tried again")
		s.release()
		s.startFailed()
		return s.done(api.OutcomeRetrying, false, "the settings could not be checked: ", err)
	}
	if err != nil {
		s.log("error", "the settings cannot be used: ", err)
		s.failed, s.failures = false, 0
		s.release()
		return s.done(api.OutcomeRefused, false, "the settings cannot be used: ", err)
	}
	instance, err := s.start(next, nil)
	if err != nil {
		s.log("error", err)
		s.keepConfig(RejectedConfig, next.result.Config)
		s.release()
		s.startFailed()
		return s.done(s.notStarted(), false, err)
	}
	s.current = &running{settings: next.settings, result: next.result, instance: instance}
	err = s.surround(nil)
	if err != nil {
		s.log("error", err)
		s.Stop()
		s.startFailed()
		return s.done(s.notStarted(), false, err)
	}
	s.log("info", "running, ", time.Since(started).Milliseconds(), " ms after the start")
	s.kickClock()
	return s.done(api.OutcomeStarted, true, "started in ", time.Since(started).Milliseconds(), " ms")
}

// kickDnsmasq asks the watch of dnsmasq to look after a while (Options.Dnsmasq).
func (s *Supervisor) kickDnsmasq(after time.Duration) {
	if s.options.Dnsmasq != nil {
		s.options.Dnsmasq.Kick(after)
	}
}

// settleDnsmasq waits, at the stop, until dnsmasq runs with its file (Options.Dnsmasq).
func (s *Supervisor) settleDnsmasq() {
	if s.options.Dnsmasq != nil {
		s.options.Dnsmasq.Settle(dnsmasqAtStop)
	}
}

// kickClock asks the help of the router's NTP service to look at the clock (Options.Clock).
func (s *Supervisor) kickClock() {
	if s.options.Clock != nil {
		s.options.Clock.Kick()
	}
}

// notStarted is the outcome of a start that failed: it is tried again, but not by this process when
// its sing-box does not close.
func (s *Supervisor) notStarted() api.Outcome {
	if s.stuck {
		return api.OutcomeStuck
	}
	return api.OutcomeRetrying
}

// startFailed records a start of sing-box, or of the settings around it, that failed: the
// router is given back, and the start is tried again (restoreRouting).
func (s *Supervisor) startFailed() {
	s.failed = true
	s.failures++
	s.failedAt = time.Now()
}

// retryPause is how long after the last of the starts that failed in a row the next try
// waits: the first few at once (an address that comes back with the network: a restart
// of the network brings several events), then a minute, doubled each time up to an hour
// (a port another program holds for good). The events of the network ask as they come, the
// clock when one is due (retryDue); a start that is not due is not tried.
func retryPause(failures int) time.Duration {
	if failures <= retriesAtOnce {
		return 0
	}
	return min(time.Minute<<min(failures-retriesAtOnce-1, 6), time.Hour)
}

// retriesAtOnce are the failures in a row tried again at once (retryPause).
const retriesAtOnce = 3

// surround does what a running sing-box needs around it, in the order that never leaves
// the LAN asking a resolver that is not there: the routing and the firewall first, the
// DNS of the LAN last.
func (s *Supervisor) surround(previousFirewall *firewall.Plan) error {
	current := s.current
	s.allowBridged()
	err := s.options.System.ApplyRouting(current.ipv6())
	if err != nil && current.ipv6() {
		// what fails of IPv6 alone (a kernel without rules of IPv6, a module of nftables
		// missing) does not take IPv4 with it: IPv6 goes past podkop
		s.log("warn", "the routing of IPv6 failed (", err, "): IPv6 goes past podkop")
		current.noIPv6 = true
		err = s.options.System.ApplyRouting(false)
	}
	if err != nil {
		return E.Cause(err, "set up the routing")
	}
	s.routeUplinks()
	// the plan is kept once the kernel has it: one that failed leaves none, and the next
	// update sets the whole table up
	plan := s.firewallPlan(current)
	err = s.updateFirewall(previousFirewall, plan)
	if err != nil && plan.IPv6 {
		s.log("warn", "the firewall of IPv6 failed (", err, "): IPv6 goes past podkop")
		current.noIPv6 = true
		if routingErr := s.options.System.ApplyRouting(false); routingErr != nil {
			s.log("error", "remove the routing of IPv6: ", routingErr)
		}
		plan = s.firewallPlan(current)
		err = s.updateFirewall(previousFirewall, plan)
	}
	if err != nil {
		// (nor the plan of before, which finish may find here: a set may be half filled)
		current.firewall = nil
		return E.Cause(err, "set up the firewall")
	}
	current.firewall = plan
	s.tellFirewall(plan)
	s.arrived()
	if current.result.Dataplane.TakeDNS {
		changed, err := s.options.System.TakeOverDNS()
		if err != nil {
			return E.Cause(err, "point the DNS of the LAN at the backend")
		}
		s.dnsTaken.Store(true)
		if changed {
			s.log("info", "the DNS of the LAN asks the backend now")
			s.kickDnsmasq(dnsmasqAfterChange)
		}
	} else {
		// dont_touch_dhcp turned on while the backend had dnsmasq: it is given back now,
		// not at the stop; a dnsmasq set by hand is not touched (dnsmasq.Restore)
		s.dnsTaken.Store(false)
		changed, err := s.options.System.RestoreDNS(false)
		if err != nil {
			s.log("error", "give the DNS of the LAN back: ", err)
		}
		if changed {
			s.log("info", "the DNS of the LAN is as it was before the backend: dont_touch_dhcp is on")
			s.kickDnsmasq(dnsmasqAfterChange)
		}
	}
	return nil
}

// firewallPlan makes the firewall table of a state: the rules from the settings (the intent of
// the plan, with IPv6 off once it failed: running.ipv6), the sets from what the rule sets hold
// now.
func (s *Supervisor) firewallPlan(current *running) *firewall.Plan {
	result := &firewall.Plan{Intent: current.result.Dataplane}
	result.IPv6 = current.ipv6()
	s.bitTorrent.planned(current)
	var sources []keyedSource
	known := make(map[string]knownSource, len(current.result.RuleSets))
	for _, ruleSet := range current.result.RuleSets {
		// a rule set without a rule of addresses gives the firewall nothing: its content,
		// often the biggest list of names, is not read
		if has, told := current.instance.RuleSetHasAddresses(ruleSet.Tag); told && !has {
			continue
		}
		source, stamp, found := s.ruleSetSource(current.instance, ruleSet, result.IPv6)
		if before, seen := s.known[ruleSet.Tag]; !found && seen && ruleSet.Path != "" && before.path == ruleSet.Path && before.key.format == ruleSet.Format {
			// its file is gone or cannot be read: sing-box goes on with what it loaded of it, and so does
			// the firewall, or the subnets of the list would go directly
			if _, kept := s.read[before.key]; kept {
				source, stamp, found = keyedSource{lists.Source{Tag: ruleSet.Tag, Format: ruleSet.Format}, before.key}, before, true
			}
		}
		if found {
			sources = append(sources, source)
			known[ruleSet.Tag] = stamp
		}
	}
	s.known = known
	destinations, problems := s.deriveSets(sources)
	for _, problem := range problems {
		s.log("warn", "firewall sets: ", problem)
	}
	result.Subnets, result.Groups = destinations.Subnets, destinations.Groups
	if result.IPv6 {
		result.Subnets6 = destinations.Subnets6
	}
	return result
}

// ruleSetLoads counts the loads of rule sets sing-box reported, by instance and tag. The
// counts are added from sing-box's goroutines; the firewall reads a list again only when
// it was loaded after it was read last.
type ruleSetLoads struct {
	access sync.Mutex
	counts map[ruleSetLoad]uint64
}

type ruleSetLoad struct {
	instance Instance
	tag      string
}

func (l *ruleSetLoads) add(instance Instance, tag string) {
	l.access.Lock()
	defer l.access.Unlock()
	if l.counts == nil {
		l.counts = make(map[ruleSetLoad]uint64)
	}
	l.counts[ruleSetLoad{instance, tag}]++
}

func (l *ruleSetLoads) count(instance Instance, tag string) uint64 {
	l.access.Lock()
	defer l.access.Unlock()
	return l.counts[ruleSetLoad{instance, tag}]
}

// forget drops the counts of an instance that closed.
func (l *ruleSetLoads) forget(instance Instance) {
	l.access.Lock()
	defer l.access.Unlock()
	for key := range l.counts {
		if key.instance == instance {
			delete(l.counts, key)
		}
	}
}

// derivation is what the firewall sets were made of: the rule sets by tag, format and
// content, and what came of them.
type derivation struct {
	keys         []derivationKey
	destinations *lists.Destinations
	problems     []error
}

type derivationKey struct {
	tag    string
	format string
	sum    [sha256.Size]byte
	// ipv6: its IPv6 ranges read too (engine.RuleSetAddressesOf)
	ipv6 bool
}

type readRules struct {
	rules []engine.AddressRule
	err   error
}

// keyedSource is a rule set for the firewall with the key of its content. Content is nil
// when what was read of that content is kept (Supervisor.read).
type keyedSource struct {
	lists.Source
	key derivationKey
}

// knownSource is the key of what a rule set held when the firewall read it last, and what
// tells that it has not changed since: the instance and its count of loads of the rule set
// for one sing-box downloads (it tells every load), the size and time of the file for a
// local one.
type knownSource struct {
	instance Instance
	loads    uint64
	path     string
	size     int64
	modified time.Time
	key      derivationKey
}

func (k knownSource) same(other knownSource) bool {
	return k.instance == other.instance && k.loads == other.loads && k.path == other.path && k.size == other.size && k.modified.Equal(other.modified)
}

// ruleSetSource is a rule set as the firewall reads it: its content is read only when it
// may have changed since the last read, or when what was read of it is not kept. A big
// list that did not change is not copied from the cache file and hashed at every refill.
func (s *Supervisor) ruleSetSource(instance Instance, ruleSet plan.RuleSet, ipv6 bool) (keyedSource, knownSource, bool) {
	source := lists.Source{Tag: ruleSet.Tag, Format: ruleSet.Format}
	var stamp knownSource
	if ruleSet.Path != "" {
		info, err := os.Stat(ruleSet.Path)
		if err != nil {
			return keyedSource{}, knownSource{}, false
		}
		stamp = knownSource{path: ruleSet.Path, size: info.Size(), modified: info.ModTime()}
	} else {
		// taken before the content: a load meanwhile has the content read again
		stamp = knownSource{instance: instance, loads: s.loads.count(instance, ruleSet.Tag)}
	}
	if previous, seen := s.known[ruleSet.Tag]; seen && previous.same(stamp) && previous.key.format == ruleSet.Format && previous.key.ipv6 == ipv6 {
		if _, kept := s.read[previous.key]; kept {
			return keyedSource{source, previous.key}, previous, true
		}
	}
	if ruleSet.Path != "" {
		content, err := os.ReadFile(ruleSet.Path)
		if err != nil {
			return keyedSource{}, knownSource{}, false
		}
		source.Content = content
	} else {
		content, found := instance.RuleSetContent(ruleSet.Tag)
		if !found {
			return keyedSource{}, knownSource{}, false
		}
		source.Content = content
	}
	stamp.key = derivationKey{ruleSet.Tag, ruleSet.Format, sha256.Sum256(source.Content), ipv6}
	return keyedSource{source, stamp.key}, stamp, true
}

// deriveSets is lists.Derive of rule sets with what was read of each kept: the sets of the
// firewall are made at every apply and at every load of a rule set, and a big list read
// for them again is a big list read once more. Only a rule set whose
// content changed is read; when none did, the sets are those made last.
func (s *Supervisor) deriveSets(sources []keyedSource) (*lists.Destinations, []error) {
	keys := make([]derivationKey, len(sources))
	plain := make([]lists.Source, len(sources))
	for index, source := range sources {
		keys[index], plain[index] = source.key, source.Source
	}
	if s.derived != nil && slices.Equal(keys, s.derived.keys) {
		return s.derived.destinations, s.derived.problems
	}
	if s.read == nil {
		s.read = make(map[derivationKey]readRules)
	}
	// the tags of the rule sets of a configuration are its own each
	keyOf := make(map[string]derivationKey, len(keys))
	for _, key := range keys {
		keyOf[key.tag] = key
	}
	used := make(map[derivationKey]bool, len(keys))
	destinations, problems := lists.DeriveWith(plain, func(source lists.Source) ([]engine.AddressRule, error) {
		key := keyOf[source.Tag]
		used[key] = true
		if found, known := s.read[key]; known {
			return found.rules, found.err
		}
		rules, err := engine.RuleSetAddressesOf(source.Format, source.Content, key.ipv6)
		s.read[key] = readRules{rules, err}
		return rules, err
	})
	for key := range s.read {
		if !used[key] {
			delete(s.read, key)
		}
	}
	s.derived = &derivation{keys: keys, destinations: destinations, problems: problems}
	return destinations, problems
}

// updateFirewall brings the firewall table from previous to next (System.UpdateFirewall). Once the
// kernel has next, the connections of BitTorrent past podkop that a change of the mode of its
// detector takes another way are ended, and its traffic is read (bitTorrentRuntime.updated).
func (s *Supervisor) updateFirewall(previous, next *firewall.Plan) error {
	err := s.options.System.UpdateFirewall(previous, next)
	if err != nil {
		// a table half set up is no measure of what goes later: only the table is looked at
		s.firewallSeen = firewall.Fingerprint{}
		return err
	}
	s.bitTorrent.updated(next.BitTorrent)
	// the regular check holds the table to what the kernel counts of it now (keepDataplane)
	seen, err := s.options.System.FirewallCount()
	if err != nil {
		s.log("warn", "count the firewall table: ", err)
	}
	s.firewallSeen = seen
	return nil
}

// refreshFirewall brings the firewall to what the rule sets hold now.
func (s *Supervisor) refreshFirewall() {
	current := s.current
	if current == nil {
		return
	}
	if current.unfinished != nil {
		// with the plan of now
		s.finish(true)
		return
	}
	next := s.firewallPlan(current)
	err := s.updateFirewall(current.firewall, next)
	if err != nil {
		// a set may be half filled: the next try sets the whole table up
		current.firewall = nil
		s.notFinished(current, E.Cause(err, "update the firewall sets"))
		return
	}
	current.firewall = next
	s.tellFirewall(next)
}

// Apply brings the router to the settings as they are now. Settings that cannot be used
// change nothing: what runs keeps running. A configuration that is the same leaves
// sing-box alone. Another configuration replaces it, and when the new one does not come
// up the previous one is started again.
func (s *Supervisor) Apply() Result {
	// the settings may have changed: a start that failed is tried at once, and a change of
	// the network they did not take for is tried again
	s.failures, s.unapplied = 0, ""
	return s.apply(false)
}

// apply is Apply; with force a configuration that is the same replaces sing-box too, as
// one that is not: the instance that runs has lost a socket it listened on. Then settings
// that cannot be used start the configuration that runs again.
func (s *Supervisor) apply(force bool) Result {
	if s.current == nil {
		return s.Boot()
	}
	started := time.Now()
	s.writeState(stateApplying)
	current := s.current
	// sing-box watches the directory of the rule-set files: with it gone, what is written there anew it
	// does not see, so it is started anew
	unwatched := s.ruleSetDirGone()
	next, err := s.prepare(false)
	if errors.Is(err, errNothingToRoute) {
		return s.idle(current)
	}
	if err == nil && next.hot != nil && (force || unwatched) {
		// not to be taken while sing-box runs: checked as any configuration that starts
		next, err = s.prepare(true)
	}
	if err != nil {
		if !force {
			s.log("error", "the settings cannot be used, nothing is changed: ", err)
			return s.done(api.OutcomeRefused, false, "the settings cannot be used, nothing is changed: ", err)
		}
		s.log("error", "the settings cannot be used: ", err, "; the configuration that runs is started again for the socket it lost")
		next = &candidate{settings: current.settings, result: current.result}
	}
	if !force && !unwatched && bytes.Equal(next.result.Config, current.result.Config) {
		return s.unchanged(current, next, started)
	}
	if !force && !unwatched && next.hot != nil {
		result, swapped := s.swap(current, next, started)
		if swapped {
			return result
		}
		// sing-box did not take it: the configuration is checked before it replaces the one
		// that runs, as any other, and settings that cannot be used change nothing
		next, err = s.prepare(true)
		if err != nil {
			s.log("error", "the settings cannot be used, nothing is changed: ", err)
			return s.done(api.OutcomeRefused, false, "the settings cannot be used, nothing is changed: ", err)
		}
		// a server it refuses may be all that was new: without it the configuration is the one that
		// runs, or one it takes while it runs
		if bytes.Equal(next.result.Config, current.result.Config) {
			return s.unchanged(current, next, started)
		}
		if next.without {
			if next.hot, _ = hotPlan(current.result, next.result); next.hot != nil {
				if result, swapped = s.swap(current, next, started); swapped {
					return result
				}
			}
		}
	}
	// another configuration. The cache file belongs to one instance at a time, so the
	// running one is closed before the next is started; what the dashboard chose goes with
	// the servers renamed.
	carried := current.instance.CarrySelections(next.result.Config)
	closing := time.Now()
	if !s.close(current.instance) {
		return s.done(api.OutcomeStuck, false, "sing-box does not close: the router is given back, the process has to end")
	}
	closed := time.Since(closing)
	instance, err := s.start(next, current.result)
	if err == nil {
		s.nowRunning(current, next, instance)
		s.log("info", "the settings are applied in ", time.Since(started).Milliseconds(), " ms, sing-box runs the new configuration (it did not answer for ",
			time.Since(closing).Milliseconds(), " ms, of which the previous one took ", closed.Milliseconds(), " ms to close)")
		return s.done(api.OutcomeApplied, true, "applied in ", time.Since(started).Milliseconds(), " ms, sing-box runs the new configuration")
	}
	if s.stuck {
		return s.done(api.OutcomeStuck, false, "the new configuration does not come up, and sing-box does not close: the router is given back, the process has to end")
	}
	s.log("error", "the new configuration does not come up, going back to the previous one: ", err)
	s.keepConfig(RejectedConfig, next.result.Config)
	failure := err
	instance, err = s.start(&candidate{settings: current.settings, result: current.result}, next.result)
	if err != nil {
		s.log("error", "the previous configuration does not come up either: ", err)
		s.current = nil
		s.release()
		s.startFailed()
		return s.done(s.notStarted(), false, "the new configuration does not come up: ", failure, "; the previous one does not either: ", err)
	}
	// what the dashboard chose, carried for the new configuration, as it was
	instance.Select(carried)
	s.nowRunning(current, &candidate{settings: current.settings, result: current.result}, instance)
	return s.done(api.OutcomeReturned, true, "the new configuration does not come up, the previous one runs again: ", failure)
}

// unchanged ends an apply whose configuration is the one that runs.
func (s *Supervisor) unchanged(current *running, next *candidate, started time.Time) Result {
	s.nowRunning(current, next, current.instance)
	took := time.Since(started).Milliseconds()
	s.log("info", "the settings are applied in ", took, " ms, sing-box keeps running")
	return s.done(api.OutcomeApplied, false, "applied in ", took, " ms, sing-box keeps running")
}

// nowRunning makes next the configuration that runs, on instance, in place of current, and brings
// what is around sing-box to it: the tail of each way an apply has to change what runs (the same
// configuration, a swap, a new sing-box, the previous one started again). What fails of it leaves
// the configuration running: it is told (done) and tried again (finish).
//
// The rule-set files that differ are written here, a new instance had them at its start. With the
// instance that ran (the same configuration, a swap) the configuration the page shows is written too. The
// engine is told the sources of next to keep off the downloads unless it was told them already
// (excludeDownloads: before a swap, at a start): they are not in the configuration, and the same
// configuration may have other ones (the review of 2026-11-14, finding 1).
func (s *Supervisor) nowRunning(current *running, next *candidate, instance Instance) {
	previousFirewall := current.firewall
	notWritten := s.writeFiles(next.result)
	if notWritten != nil {
		s.log("error", notWritten)
	}
	if instance == current.instance {
		// the path of the export may be what changed
		s.storeConfig(next)
	}
	s.current = &running{settings: next.settings, result: next.result, instance: instance, notWritten: notWritten}
	if s.excluded != next.result {
		s.excludeDownloads(next.settings, next.result)
	}
	s.finishFailures, s.finishAt = 0, time.Time{}
	err := s.surround(previousFirewall)
	if err != nil {
		s.log("error", err)
		s.current.unfinished = err
	}
}

// errNothingToRoute: no rule that is on names a filled source, direct or block.
var errNothingToRoute = E.New("no rule has a server yet")

// idle leaves the router alone while no rule goes anywhere (errNothingToRoute): what ran is
// closed and the router given back, as settings that cannot be used leave it at a boot, but
// nothing has failed: the page asks for a source.
func (s *Supervisor) idle(current *running) Result {
	s.current = nil
	s.failed, s.failures = false, 0
	s.release()
	if current != nil && !s.close(current.instance) {
		return s.done(api.OutcomeStuck, false, "sing-box does not close: the router is given back, the process has to end")
	}
	s.log("info", errNothingToRoute, ": the router is left alone until a source is filled")
	return s.done(api.OutcomeEmpty, false, errNothingToRoute, ": the router is left alone until a source is filled")
}

// Stop takes everything back. The DNS of the LAN first: whatever happens after, the
// devices ask a resolver that answers.
func (s *Supervisor) Stop() { s.stop(stopForGood) }

// stop is Stop, for a reason of the init script (releaseFor).
func (s *Supervisor) stop(reason string) {
	current := s.current
	s.current = nil
	s.failed = false
	s.releaseFor(reason)
	if current != nil {
		s.close(current.instance)
	}
	s.removeFiles()
	s.keepConfig(RejectedConfig, nil)
	s.statusAccess.Lock()
	s.status.Running = false
	s.facts = api.Facts{}
	s.live = nil
	s.liveServers = nil
	s.liveEpoch++
	s.statusAccess.Unlock()
	s.writeState(stateStopped)
}

// compat: rule-set-files
// removeFiles deletes the rule-set files. The shell backend, which may run after this
// one, takes a rule-set file that is there for one it has already put into its
// configuration, and writes a configuration without the lists.
func (s *Supervisor) removeFiles() {
	entries, err := os.ReadDir(s.options.RuleSetDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			_ = os.Remove(filepath.Join(s.options.RuleSetDir, entry.Name()))
		}
	}
}

// Release gives the router back what a backend that is gone left taken: one that was
// killed, or one that ended before it could clean up. Nothing must run while it is
// called. What is not there is no error. In a restart the DNS stays, as in the stop before it.
func (s *Supervisor) Release() {
	s.releaseFor(s.stopReason())
	s.settleDnsmasq()
	s.removeFiles()
	s.keepConfig(RejectedConfig, nil)
}

// What a stop is for (stopReason).
const (
	stopForGood    = ""
	stopForRestart = "restart"
	// stopForUpdate is the stop of an update by opkg: podkop is started again some seconds later
	stopForUpdate = "update"
)

// stopReason is what the stop is for, as the init script tells it in Options.StopReasonPath
// (stop_for in /etc/init.d/podkop): its word, and the PID of the process that gives the DNS of the
// LAN back itself when no backend has come in time. A file that process
// does not stand behind any more, or not yet, is none: the DNS is given back here then.
func (s *Supervisor) stopReason() string {
	content, err := os.ReadFile(s.options.StopReasonPath)
	if err != nil {
		return stopForGood
	}
	fields := strings.Fields(string(content))
	if len(fields) != 2 || fields[0] != stopForRestart && fields[0] != stopForUpdate {
		return stopForGood
	}
	pid, err := strconv.Atoi(fields[1])
	if err != nil || pid <= 0 {
		return stopForGood
	}
	if _, err = os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		return stopForGood
	}
	return fields[0]
}

// arrived tells the init script that this backend has the DNS of the LAN from here on, to take it or
// to give it back: nobody has to do it in its place (stopReason). Only one that was waited for tells
// it: a backend that is about to be stopped leaves the file to the next one.
func (s *Supervisor) arrived() {
	if s.awaited {
		s.awaited = false
		_ = os.Remove(s.options.StopReasonPath)
	}
}

// release gives the router back what the backend took: the DNS of the LAN, the firewall
// table, the routing. Each is no error when it is not there. Nothing runs after it.
func (s *Supervisor) release() { s.releaseFor(stopForGood) }

// releaseFor is release for a reason of the init script (stopReason). Before a restart dnsmasq goes
// on asking the address of the backend, where the next one answers in a moment: given back for that
// moment, it handed out the real addresses of the sites of the rules, which devices keep for minutes
// and go past podkop with (15 of 15 restarts, for 0.3 s each; lab/runs/2026-12-24-cores/G.md).
// Before an update by opkg, which is longer, it is given back with a short life of those addresses.
func (s *Supervisor) releaseFor(reason string) {
	s.retireConfig()
	// what was read of the lists for the firewall goes with the firewall table: with
	// nothing running it would hold the addresses of every list until the next start
	s.derived, s.read, s.known = nil, nil, nil
	// so does the configuration the engine was told the sources of to keep off the downloads
	// (its rule-set files with it): the next start tells it again
	s.excluded = nil
	s.written = nil
	hadDNS := s.dnsTaken.Swap(false)
	if reason == stopForRestart {
		s.handOverDNS(hadDNS)
	} else {
		s.arrived()
		s.restoreDNS(reason == stopForUpdate)
	}
	s.dnsSeen = ""
	err := s.options.System.RemoveFirewall()
	if err != nil {
		s.log("error", "remove the firewall table: ", err)
	}
	s.firewallSeen = firewall.Fingerprint{}
	s.bitTorrent.released(err == nil)
	err = s.options.System.RemoveRouting()
	if err != nil {
		s.log("error", "remove the routing: ", err)
	}
}

// restoreDNS gives the DNS of the LAN back (release).
func (s *Supervisor) restoreDNS(update bool) {
	changed, err := s.options.System.RestoreDNS(update)
	if err != nil {
		// also when it was given back until the next boot only (dnsmasq.FileKept): changed
		s.log("error", "give the DNS of the LAN back: ", err)
	}
	if changed {
		s.log("info", "the DNS of the LAN is as it was before the backend")
		s.kickDnsmasq(dnsmasqAfterChange)
	}
}

// handOverDNS leaves the DNS of the LAN to the next backend (releaseFor); told is whether the log
// says so: the release command after the stop has nothing to add.
func (s *Supervisor) handOverDNS(told bool) {
	givenBack, err := s.options.System.HandOverDNS()
	if err != nil {
		s.log("error", "leave the DNS of the LAN to the next backend: ", err)
	}
	if givenBack {
		s.log("info", "the DNS of the LAN is as it was before the backend")
		s.kickDnsmasq(dnsmasqAfterChange)
	} else if told {
		s.log("info", "a restart: the DNS of the LAN goes on asking podkop, where the next backend answers")
	}
}

// clashKey gives the Clash API a key when the settings have none: without one any device
// of the LAN reads the connections and switches the outbounds. The key
// is written into the settings, where the page reads it to send as its token. Settings
// saved without it (the page drops the field while WAN access to YACD is off) get back
// the key they had last, the one written before this process started included: the key
// changes only when someone sets another. A key is made only when the settings had none
// since the process started.
func (s *Supervisor) clashKey(settings *model.Config, tell bool) {
	if settings.Settings.YACDSecretKey != "" {
		s.clashSecret = settings.Settings.YACDSecretKey
		return
	}
	made := false
	if s.clashSecret == "" {
		var random [16]byte
		_, _ = rand.Read(random[:])
		s.clashSecret = hex.EncodeToString(random[:])
		made = true
	}
	settings.Settings.YACDSecretKey = s.clashSecret
	err := s.options.System.SetClashSecret(s.clashSecret)
	if err != nil {
		if tell {
			s.log("warn", "write the key of the Clash API into the settings: ", err)
		}
		return
	}
	if made {
		s.log("info", "the Clash API has a key now (podkop.settings.yacd_secret_key): a device of the LAN without it is refused")
	}
}

// survive, deferred by a goroutine of a worker, turns a fault of it into a line of the log
// (the stack goes to the standard error) and answers for it with answer: the backend
// and the router stay up.
func (s *Supervisor) survive(what string, answer func()) {
	fault := recover()
	if fault == nil {
		return
	}
	os.Stderr.Write(debug.Stack())
	s.log("error", "a fault of the backend in ", what, ": ", fault)
	if answer != nil {
		answer()
	}
}

// excludeDownloads gives the engine the servers the downloads of the lists and the subscriptions
// must not go through for a configuration (plan.NoDownloads).
func (s *Supervisor) excludeDownloads(settings *model.Config, result *plan.Result) {
	if settings == nil || result == nil {
		return
	}
	s.options.Engine.ExcludeDownloads(plan.NoDownloads(settings, result.Tags))
	s.excluded = result
}
