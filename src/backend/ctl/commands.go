package ctl

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/btstats"
	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/diag"
	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	"github.com/podkop-net/podkop-experimental/src/backend/yacd"
)

// Environment is what the commands need to know of where they run.
type Environment struct {
	// Version is the version of the backend (podkop.Version), SingBoxVersion the one of
	// sing-box, Engine what the sing-box inside is, for a person (podkop.Engine).
	Version        string
	SingBoxVersion string
	Engine         string
	// Features are the names get_sing_box_features gives the user interface: PageFeatures.
	Features []string
	// Socket is the socket of the running backend.
	Socket string
	Paths  diag.Paths
	// ConfigDir is where the backend keeps the configuration that runs and the last one
	// refused (supervisor.Options.ConfigDir).
	ConfigDir string
	// AutostartPath is the link the service manager starts the backend by at boot.
	AutostartPath string
	// ServicePath is the script of the service.
	ServicePath string
	// CheckLink tells why the engine of this build cannot use a proxy link, as the
	// configuration would refuse it (engine.CheckLink), keepsHello being whether the settings
	// keep its fingerprint; nil returns are links it can use.
	CheckLink func(link string, keepsHello bool) error
	// CheckJSON tells the same of the outbound JSON of a source, with the setting tor_unrestricted
	// (engine.CheckJSON).
	CheckJSON func(outbound []byte, torUnrestricted bool) error
	// IPv6 tells whether the router has IPv6, the address ::1 the inbound of IPv6 listens on
	// (netcfg.IPv6Loopback when nil): podkop device builds the route rules with it, as the
	// backend does.
	IPv6 func() bool
	// CommunityListsPath is the file the backend keeps the names of the community lists of the
	// latest release of allow-domains in (supervisor.Options.CommunityListsPath); none: the
	// built-in names only.
	CommunityListsPath string
}

// LinkCheck is what check_links tells of a link, or of the outbound JSON of a source: whether the
// engine takes it, and why not. The settings can be saved with one that is not taken: its server is
// left out, and the rest runs (plan, leftout.go).
type LinkCheck struct {
	OK bool `json:"ok"`
	// Error is why, in English.
	Error string `json:"error,omitempty"`
	// Code is the same for a page, with its arguments, as the notice of the last result has them:
	// server_not_in_build (nothing is wrong with the link), server_refused, wireguard_file,
	// amnezia_key, outbound_unreadable.
	Code notice.Code `json:"code,omitempty"`
	Args []string    `json:"args,omitempty"`
	// Name is what the link calls its server: a link is named by it, never by its text.
	Name string `json:"name,omitempty"`
}

// PageFeatures are the names get_sing_box_features gives: those the user interface of
// podkop 0.7.24 asks for before it shows an option (fallbacks and the download test of a
// urltest group). The backend writes these options itself, so the names are its own, not
// those of the Features line of "sing-box version", which may change without the page changing.
// "tls.utls-fallback" is there no more: the setting utls_fallback is gone (0.8.29), and a page
// that asks for the name does not show it.
// compat: page-features
var PageFeatures = []string{"urltest.fallbacks", "urltest.download_url", "urltest.modes"}

// FeatureCipherOrder is the name get_sing_box_features adds on a router whose CPU has no AES
// instructions: there the engine puts ChaCha20 first in the connections to the servers, and the
// page shows the setting that asks for AES (tls_cipher_order).
const FeatureCipherOrder = "tls.cipher-order"

// FeatureFullOutbounds is the name get_sing_box_features adds in the build of podkop-exp-full
// (podkop.Build full, and all): its engine has the outbounds podkop does not write itself, so
// the protocol field of a rule offers vmess, hysteria and anytls too.
const FeatureFullOutbounds = "outbounds.full"

// FeatureNaiveOutbound is the name get_sing_box_features adds where the engine has the naive
// outbound (podkop.Naive: podkop-exp-full on the architectures with cronet): the protocol field
// offers naive too.
const FeatureNaiveOutbound = "outbounds.naive"

// serviceActionVariable marks the script of the service run by start, stop and restart.
const serviceActionVariable = "PODKOP_SERVICE_ACTION"

const singBoxAutostartPath = "/etc/rc.d/S99sing-box"

// Run runs a command and returns its exit status. As with the shell backend, the user
// interface takes an empty output for a failure and anything else for an answer.
func Run(env Environment, arguments []string, output io.Writer, errorOutput io.Writer) int {
	if len(arguments) == 0 {
		return usage(Methods, errorOutput)
	}
	return execute(&Call{
		Name: arguments[0], Arguments: arguments[1:], Context: context.Background(), Output: output, Errors: errorOutput,
		methods: Methods, env: env, client: api.Client{Path: env.Socket},
	})
}

// Call is a call of a method: of a command with its arguments and where its text goes, or of a
// method of the bus.
type Call struct {
	// Name is the name the method is called by.
	Name string
	// Arguments are what follows the name of a command.
	Arguments []string
	// Context is that of the call on the bus; a command has none to end it.
	Context context.Context
	Output  io.Writer
	Errors  io.Writer
	methods []Method
	env     Environment
	client  daemon
	loading sync.Once
	loaded  *model.Config
}

// daemon is the running backend as the commands ask it: api.Client through its socket, from a
// program of their own, and api.Direct inside the backend itself.
type daemon interface {
	Status() (*api.Status, error)
	Facts() (*api.Facts, error)
	ProviderDNS() ([]string, error)
	Logs(since uint64) (*api.LogPage, error)
	Apply() (*api.Result, error)
	UpdateLists() (*api.ListsUpdate, error)
	RestoreRouting() (string, error)
	CheckDataplane() (string, error)
	Lists() ([]api.ListState, error)
	Probe(label string, wait time.Duration) (*api.ProbeResult, error)
	ProbeSelf() (*api.ProbeResult, error)
	BitTorrent() (map[string]int64, error)
	BitTorrentStats() (btstats.Report, error)
	ResetBitTorrentStats() (btstats.Report, error)
	Subscriptions() ([]api.SubscriptionState, error)
	StartSubscriptionUpdate(name string) ([]api.SubscriptionState, error)
	UpdateSubscriptions(name string) ([]api.SubscriptionState, error)
	StartLoad(address string, request api.ListRequest) (*api.LoadJob, error)
	LoadState(id string) (*api.LoadJob, error)
	CancelLoad(id string) (*api.LoadJob, error)
	CheckGroup(check api.GroupCheck, wait time.Duration) (*api.GroupPreview, error)
	// The outbounds of the sing-box that runs (api.OutboundBackend): how long a test may take, then
	// how long its answer is waited for.
	Outbounds(patience time.Duration) (json.RawMessage, error)
	ServerStates() (map[string]api.ServerState, error)
	TestServer(tag string, wait time.Duration, patience time.Duration) (*api.ServerTest, error)
	TestOutbound(tag string, link string, wait time.Duration, patience time.Duration) (*api.OutboundTest, error)
	TestGroup(tag string, wait time.Duration, patience time.Duration) (*api.GroupTest, error)
	Choose(selector string, member string) (*api.Choice, error)
	// Rules is the state of the rules (api.RulesState).
	Rules() (*api.RulesState, error)
	// Run asks the backend for a command it answers itself (api.Runner).
	Run(command string, params []string, timeout time.Duration) (*api.RunResult, error)
}

// errUsage ends a command whose arguments are not those of its help: the help is printed.
// errSilent ends one that fails with nothing to tell.
var (
	errUsage  = errors.New("not the arguments of the command")
	errSilent = errors.New("no answer")
)

// argument is an argument by its place, "" when there is none.
func (c *Call) argument(index int) string {
	if index < len(c.Arguments) {
		return c.Arguments[index]
	}
	return ""
}

// write prints a value as JSON as the shell backend prints it: text as it is, with no escapes
// for HTML.
func (c *Call) write(value any, form Form) int {
	encoder := json.NewEncoder(c.Output)
	encoder.SetEscapeHTML(false)
	if form == Pretty {
		encoder.SetIndent("", "  ")
	}
	if encoder.Encode(value) != nil {
		return 1
	}
	return 0
}

// print prints a text.
func (c *Call) print(text string) int {
	io.WriteString(c.Output, text)
	return 0
}

// fail tells why the command failed.
func (c *Call) fail(text string) int {
	io.WriteString(c.Errors, text+"\n")
	return 1
}

// down tells that no backend answered.
func (c *Call) down(err error) int {
	return c.fail("the backend does not run: " + err.Error())
}

// running tells whether the backend answers that sing-box runs.
func (c *Call) running() bool {
	status, err := c.client.Status()
	return err == nil && status.Running
}

// config are the settings as the backend reads them, with its defaults.
func (c *Call) config() *model.Config {
	c.loading.Do(func() {
		c.loaded = new(model.Config)
		if loaded, err := model.Load(readUCI(c.env.Paths.Settings)); err == nil {
			c.loaded = loaded
		}
	})
	return c.loaded
}

// links are the check URLs the delay tests take (oneOffURLs), read by those only; caller tells
// the tags of the configuration that runs.
func (c *Call) links(caller *engineCaller) []string {
	return oneOffURLs(checkURLs(c.env.ConfigDir, c.config().Settings.Check, ownCheckURLs(c.config()), caller.tags()))
}

func (c *Call) getStatus() (any, error) {
	status, err := c.client.Status()
	if err != nil {
		status = nil
	}
	return answerStatus(executable(c.env.AutostartPath), status), nil
}

// rulesAnswer is the answer of rules: the state of the rules, and that of the backend as get_status
// tells it, so that the page asks once. Without a backend that answers there is its status alone.
type rulesAnswer struct {
	Status statusAnswer `json:"status"`
	*api.RulesState
}

func (c *Call) rules() (any, error) {
	// the state first: a status read before it could tell of the configuration before
	state, err := c.client.Rules()
	if err != nil {
		state = nil
	}
	status, err := c.client.Status()
	if err != nil {
		status, state = nil, nil
	}
	return rulesAnswer{Status: answerStatus(executable(c.env.AutostartPath), status), RulesState: state}, nil
}

func (c *Call) getSingBoxStatus() (any, error) {
	// "enabled" is the autostart of a sing-box service of its own, which the shell
	// backend switches off and this backend does not have: sing-box starts with it
	isRunning, enabled := c.running(), executable(singBoxAutostartPath)
	status := words(isRunning, "running", "stopped") + words(isRunning == enabled, " & ", " but ") + words(enabled, "enabled", "disabled")
	return struct {
		Running       int    `json:"running"`
		Enabled       int    `json:"enabled"`
		Status        string `json:"status"`
		DNSConfigured int    `json:"dns_configured"`
	}{asNumber(isRunning), asNumber(enabled), status, asNumber(diag.DNSOfLAN(readDHCP(c.env.Paths.DHCP)))}, nil
}

func (c *Call) getSystemInfo() (any, error) {
	return answerSystem(diag.SystemInfo(c.Context, c.env.Version, c.env.SingBoxVersion, false), c.env.Engine), nil
}

func (c *Call) getSingBoxFeatures() (any, error) {
	features := c.env.Features
	if features == nil {
		features = []string{}
	}
	return features, nil
}

func (c *Call) checkLinks() (any, error) {
	// the page asks before it saves the settings: what is wrong with a link, by the field it is
	// in, and not in the log after the apply
	results := make([]LinkCheck, 0, len(c.Arguments))
	// one file of WireGuard comes as its words, when it was pasted where links are parted by spaces
	file := model.IsWireGuardFile(strings.Join(c.Arguments, " "))
	for _, link := range c.Arguments {
		results = append(results, c.checkLink(link, file))
	}
	return results, nil
}

// checkLink is what check_links tells of one text; file tells that the texts are those of a
// WireGuard file, and this one a word of it unless it is a link.
func (c *Call) checkLink(link string, file bool) LinkCheck {
	if c.env.CheckLink == nil {
		return LinkCheck{Error: "links are not checked by this program"}
	}
	refused := func(code notice.Code) LinkCheck {
		return LinkCheck{Code: code, Error: notice.Item{Code: code}.Text()}
	}
	text := strings.TrimSpace(strings.TrimPrefix(link, "\ufeff"))
	switch {
	case model.IsWireGuardFile(text), file && !strings.Contains(text, "://"):
		return refused(notice.WireGuardFile)
	case plan.IsAmneziaKey(text):
		return refused(notice.AmneziaKey)
	}
	keepsHello := c.config().Settings.KeepsHellos()
	check := func(link string) error { return c.env.CheckLink(link, keepsHello) }
	var name string
	if strings.HasPrefix(text, "{") && c.env.CheckJSON != nil {
		if !json.Valid([]byte(text)) {
			return refused(notice.OutboundUnreadable)
		}
		check = func(text string) error {
			return c.env.CheckJSON(asConnected([]byte(text), keepsHello), c.config().Settings.TorUnrestricted)
		}
	} else {
		name = notice.Name(model.LinkName(text))
	}
	err := check(link)
	if err == nil {
		return LinkCheck{OK: true, Name: name}
	}
	// worded for podkop by engine.CheckLink: an outbound the build leaves out names
	// podkop-exp-full, not the engine's own packages
	result := LinkCheck{Error: err.Error(), Name: name, Code: notice.ServerRefused}
	var restricted *engine.TorNotPermitted
	if errors.As(err, &restricted) {
		result.Code, result.Args = notice.TorRestricted, []string{notice.Reason(restricted.Why)}
		return result
	}
	why := refusal(err)
	if why.Protocol != "" {
		result.Code = notice.ServerNotInBuild
	}
	for _, arg := range why.Args() {
		result.Args = append(result.Args, notice.Reason(arg))
	}
	return result
}

func (c *Call) loadSubscription() (any, error) {
	request, read := listRequest(c.Arguments)
	if len(c.Arguments) == 0 || !read {
		return nil, errUsage
	}
	return loadAndWait(c.client, c.Arguments[0], request), nil
}

func (c *Call) startLoad() (any, error) {
	return c.loadJob(func(address string, request api.ListRequest) (*api.LoadJob, error) {
		return c.client.StartLoad(address, request)
	})
}

func (c *Call) loadState() (any, error) {
	return c.loadJob(func(id string, _ api.ListRequest) (*api.LoadJob, error) { return c.client.LoadState(id) })
}

func (c *Call) cancelLoad() (any, error) {
	return c.loadJob(func(id string, _ api.ListRequest) (*api.LoadJob, error) { return c.client.CancelLoad(id) })
}

// loadJob asks for a download of a list: it starts one, or tells of it or stops it by its id.
func (c *Call) loadJob(ask func(of string, request api.ListRequest) (*api.LoadJob, error)) (any, error) {
	request, read := listRequest(c.Arguments)
	if len(c.Arguments) == 0 || !read {
		return nil, errUsage
	}
	job, err := ask(c.Arguments[0], request)
	if err != nil {
		job = &api.LoadJob{State: "failed", Attempts: []api.Attempt{}, Preview: notRunning()}
		if _, down := c.client.Status(); down == nil {
			// the backend runs: the job ended long ago, or the backend started anew
			job.Preview = &api.SubscriptionPreview{Servers: []api.PreviewServer{}, Error: "the download is not known to podkop: it ended long ago, or podkop restarted", ErrorCode: "nojob"}
		}
	}
	return job, nil
}

func (c *Call) checkGroup() (any, error) {
	var check api.GroupCheck
	if len(c.Arguments) == 0 || json.Unmarshal([]byte(c.Arguments[0]), &check) != nil {
		return nil, errUsage
	}
	preview, err := c.client.CheckGroup(check, 19*time.Second)
	if err != nil {
		return nil, errSilent
	}
	return preview, nil
}

func (c *Call) subscriptionStatus() (any, error) {
	states, err := c.client.Subscriptions()
	if err != nil {
		states = []api.SubscriptionState{}
	}
	return states, nil
}

func (c *Call) startSubscriptionUpdate() (any, error) {
	states, err := c.client.StartSubscriptionUpdate(c.argument(0))
	if err != nil {
		states = []api.SubscriptionState{}
	}
	return states, nil
}

func (c *Call) updateSubscriptions() int {
	names := c.config().Names()
	states, err := c.client.UpdateSubscriptions(c.argument(0))
	if err != nil {
		if _, down := c.client.Status(); down == nil {
			return c.fail("podkop runs, its downloads go on: the wait for them ended (" + err.Error() + ")")
		}
		return c.fail("podkop does not run: " + err.Error())
	}
	return c.print(strings.Join(subscriptionLines(states, names, time.Now()), "\n") + "\n")
}

func (c *Call) showHWID() int {
	device := subscription.ReadDevice("/")
	return c.print("source: " + device.Source + "\nhwid: " + device.HWID[:min(8, len(device.HWID))] + "…\n")
}

func (c *Call) checkDNS() (any, error) {
	settings := &c.config().Settings
	status, err := c.client.Status()
	if err != nil {
		status = nil
	}
	found := diag.CheckDNS(c.Context, c.dnsSettings(status), readDHCP(c.env.Paths.DHCP))
	// with dont_touch_dhcp podkop keeps nothing of its own in dhcp for them to write
	if !settings.DontTouchDHCP {
		found.DHCPWriters = diag.DHCPWriters(c.env.Paths.Root)
	}
	return AnswerDNS(found), nil
}

func (c *Call) checkSingBox() (any, error) {
	status, err := c.client.Status()
	answer := answerSingBox(diag.CheckSingBox(err == nil && status.Running))
	answer.Idle = asNumber(err == nil && !status.Running)
	return answer, nil
}

func (c *Call) checkFirewall() (any, error) {
	// with the label of a check name the device that asks has opened a connection to
	var awaitDevice func(context.Context)
	if label := c.argument(0); probe.ValidLabel(label) {
		awaitDevice = func(context.Context) { _, _ = c.client.Probe(label, 0) }
	}
	return answerFirewall(diag.CheckFirewall(c.Context, awaitDevice)), nil
}

func (c *Call) checkFakeIP() (any, error) {
	// the answer of the shell backend came from a server outside and had the flag
	// "fakeip"; the flag stays, and what it is made of is shown beside it
	result, err := c.client.ProbeSelf()
	if err != nil {
		return nil, errSilent
	}
	return struct {
		FakeIP     bool `json:"fakeip"`
		DNS        bool `json:"dns"`
		Connection bool `json:"connection"`
	}{result.DNS && result.Connection, result.DNS, result.Connection}, nil
}

func (c *Call) checkFakeIPOfClient() (any, error) {
	if !probe.ValidLabel(c.argument(0)) {
		return nil, errors.New("check_fakeip_client <label> [ms]: the label is 8 to 40 lower-case letters and digits")
	}
	var wait time.Duration
	if len(c.Arguments) > 1 {
		milliseconds, _ := strconv.Atoi(c.Arguments[1])
		wait = time.Duration(milliseconds) * time.Millisecond
	}
	result, err := c.client.Probe(c.Arguments[0], wait)
	if err != nil {
		return nil, errSilent
	}
	return result, nil
}

// checkBrowserDNS tells why the DNS question of the browser did not come to podkop (browserAnswer). It is
// a program of its own, as the global check is: it traces the packets of the browser.
func (c *Call) checkBrowserDNS() (any, error) {
	device := askingDevice(c)
	if device == nil {
		return nil, errors.New("check_browser_dns <label> <port>: the label is 8 to 40 lower-case letters and digits")
	}
	switch status, err := c.client.Status(); {
	case err != nil:
		return browserAnswer{Reason: browserStopped}, nil
	case !status.Running:
		return browserAnswer{Reason: browserIdle}, nil
	}
	return device.listen().browser(), nil
}

func (c *Call) bitTorrentStats() (any, error) {
	report, err := c.client.BitTorrentStats()
	if err != nil {
		return nil, errSilent
	}
	return report, nil
}

func (c *Call) resetBitTorrentStats() (any, error) {
	report, err := c.client.ResetBitTorrentStats()
	if err != nil {
		return nil, errSilent
	}
	return report, nil
}

func (c *Call) recordBitTorrent() int {
	return bitTorrentRecord(c.env, c.client, c.Arguments, c.Output, c.Errors)
}

func (c *Call) bitTorrentCounters() (any, error) {
	counters, err := c.client.BitTorrent()
	if err != nil {
		return nil, errSilent
	}
	if counters == nil {
		counters = map[string]int64{}
	}
	return counters, nil
}

func (c *Call) globalCheck() int {
	config := c.config()
	// with the label of a check name and a port: the device that asks opens
	// connections to them while the report is made
	device := askingDevice(c)
	// the deadline is counted from the start of the program: its own start is part of the 19 s
	// the page waits (checkDeadline); PODKOP_CHECK_TIMES prints when each part has ended, counted
	// from there, on the error output
	started := processStarted()
	deadline := started.Add(checkDeadline)
	var marks func(stage string)
	if os.Getenv("PODKOP_CHECK_TIMES") != "" {
		marks = func(stage string) {
			fmt.Fprintf(c.Errors, "%s %.2f s\n", stage, time.Since(started).Seconds())
		}
		marks("start")
	}
	status, statusErr := c.client.Status()
	running := statusErr == nil && status.Running
	var cache *api.Cache
	if running {
		cache = status.Cache
	} else if path := config.Settings.CachePath; dataplane.OnRAM(path) {
		// a choice of the settings, told also while nothing runs
		cache = &api.Cache{RAM: path}
	}
	var left []string
	if statusErr == nil {
		left = leftOutLines(status.Last, config)
	}
	report := globalCheck(c.Context, deadline, marks, c.env.Paths, config, c.env.Version, c.env.SingBoxVersion, c.env.Engine, running, func() diag.DNSSettings { return c.dnsSettings(status) }, cache, left, func() (bool, bool) {
		result, err := c.client.ProbeSelf()
		return err == nil && result.DNS && result.Connection, err == nil
	}, func() []string {
		lines := c.outboundsBy(config, deadline)
		// after the tests: the engine chose by them
		if state, err := c.client.Rules(); err == nil {
			lines = append(lines, udpLines(state)...)
		}
		return lines
	},
		func() []string { return choiceLinesBy(&engineCaller{client: c.client}, config, deadline) }, func() []string {
			states, err := c.client.Subscriptions()
			if err != nil {
				return nil
			}
			return subscriptionLines(states, config.Names(), time.Now())
		}, func() []string {
			report, err := c.client.BitTorrentStats()
			if err != nil {
				return []string{"❌ What BitTorrent's traffic came to was not read: " + err.Error()}
			}
			return btstats.Lines(report)
		}, device)
	code := c.print(report)
	if marks != nil {
		marks("written")
	}
	return code
}

func (c *Call) showDevice() int {
	if len(c.Arguments) == 0 {
		return c.fail("the address of the device is missing: podkop device <address>")
	}
	lines, ok := deviceReport(c.config(), routerFacts(c.env), c.Arguments[0])
	c.print(strings.Join(lines, "\n") + "\n")
	if !ok {
		return 1
	}
	return 0
}

func (c *Call) checkLogs() int {
	if len(c.Arguments) > 1 && c.Arguments[0] == "--since" {
		return c.write(logsSince(c.client, c.Arguments[1]), Compact)
	}
	return logs(c.client, c.Output)
}

func (c *Call) showSingBoxConfig() int {
	return showConfig(c.env, c.argument(0) == "--rejected", c.Output, c.Errors)
}

func (c *Call) showSettings() int {
	content, err := os.ReadFile(c.env.Paths.Settings)
	if err != nil {
		return 1
	}
	return c.print(diag.MaskSettings(content))
}

func (c *Call) showVersion() int {
	return c.print(c.env.Version + "\n")
}

func (c *Call) showSingBoxVersion() int {
	return c.print(c.env.SingBoxVersion + "\n")
}

func (c *Call) showSystemInfo() int {
	release, model := diag.Device()
	return c.print("=== OpenWrt Version ===\n" + release + "\n\n=== Device Model ===\n" + model + "\n")
}

func (c *Call) checkNft() int {
	return printTable(c.Output)
}

func (c *Call) restoreYACD() int {
	err := yacd.Restore(yacd.BuiltinDir, yacd.ServedDir)
	if err != nil {
		c.print(`{"success":false,"message":` + jsonString(err.Error()) + "}\n")
		return 1
	}
	return c.print(`{"success":true}` + "\n")
}

func (c *Call) restoreRouting() int {
	result, err := c.client.RestoreRouting()
	if err != nil {
		return c.down(err)
	}
	return c.print(result + "\n")
}

func (c *Call) checkDataplane() int {
	result, err := c.client.CheckDataplane()
	if err != nil {
		return c.down(err)
	}
	return c.print(result + "\n")
}

func (c *Call) listStatus() (any, error) {
	states, err := c.client.Lists()
	if err != nil {
		return nil, errors.New("the backend does not run: " + err.Error())
	}
	return states, nil
}

// communityListsAnswer is what community_lists answers: the names a rule can take, those built
// in first in their order and then the new ones of the release, sorted; the release they came
// from and when it was asked (none before the first asking that answered); the names built in and
// those of the release; and the lists earlier releases had that it lacks, which a rule that names
// one takes as the last release with it had it (lists.Gone).
type communityListsAnswer struct {
	Lists    []string     `json:"lists"`
	Release  string       `json:"release,omitempty"`
	Fetched  *time.Time   `json:"fetched,omitempty"`
	BuiltIn  []string     `json:"built_in"`
	Released []string     `json:"released"`
	Gone     []lists.Gone `json:"gone"`
}

func (c *Call) communityLists() (any, error) {
	builtIn := plan.CommunityLists()
	answer := communityListsAnswer{Lists: slices.Clone(builtIn), BuiltIn: builtIn, Released: []string{}, Gone: []lists.Gone{}}
	if c.env.CommunityListsPath == "" {
		return answer, nil
	}
	kept := lists.ReadCommunity(c.env.CommunityListsPath)
	if kept == nil {
		return answer, nil
	}
	answer.Release, answer.Fetched, answer.Released = kept.Release, &kept.Fetched, kept.Lists
	if kept.Gone != nil {
		answer.Gone = kept.Gone
	}
	for _, name := range kept.Lists {
		if !slices.Contains(answer.Lists, name) {
			answer.Lists = append(answer.Lists, name)
		}
	}
	return answer, nil
}

func (c *Call) updateLists() int {
	c.print("🔄 Starting lists update...\n")
	result, err := c.client.UpdateLists()
	if err != nil {
		return c.down(err)
	}
	for _, line := range result.Lines {
		c.print(line + "\n")
	}
	if !result.OK {
		c.print("❌ Lists update failed\n")
		return 1
	}
	return c.print("✅ Lists update completed successfully\n")
}

func (c *Call) serviceAction() int {
	// the shell backend did these itself; here they are the actions of the service.
	// A script of the service that calls these back is not the script of this package
	// (the shell backend's, kept by apk as an edited file, with this package's beside
	// it as .apk-new): the two would call each other until the memory runs out.
	if os.Getenv(serviceActionVariable) != "" {
		return c.fail("the script " + c.env.ServicePath + " calls podkop back: it is not the script of this backend (" +
			"compare it with " + c.env.ServicePath + ".apk-new); " + c.Name + " is not done")
	}
	command := exec.Command(c.env.ServicePath, c.Name)
	command.Env = append(os.Environ(), serviceActionVariable+"="+c.Name)
	command.Stdout, command.Stderr = c.Output, c.Errors
	if command.Run() != nil {
		return 1
	}
	return 0
}

func (c *Call) reload() int {
	result, err := c.client.Apply()
	if err != nil {
		return c.down(err)
	}
	c.print(result.Message + "\n")
	if !result.OK {
		return 1
	}
	return 0
}

// printTable prints the firewall table of the backend as the nft program shows it. The
// backend itself needs no nft program: this command is for the eyes, and nft is what
// people read. As with the shell backend, the words around the table are for a terminal
// only: a program that reads the output gets the table and the exit status.
func printTable(output io.Writer) int {
	say := func(string) {}
	if file, isFile := output.(*os.File); isFile {
		if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			say = func(text string) { io.WriteString(output, text+"\n") }
		}
	}
	program, err := exec.LookPath("nft")
	if err != nil {
		say("nft is not installed")
		return 1
	}
	say("Checking " + dataplane.FirewallTable + " rules...")
	table, err := exec.Command(program, "list", "table", "inet", dataplane.FirewallTable).Output()
	if err != nil {
		say("❌ " + dataplane.FirewallTable + " not found")
		return 1
	}
	say("Sets configuration:")
	output.Write(table)
	say("NFT check completed")
	return 0
}

func asNumber(value bool) int {
	if value {
		return 1
	}
	return 0
}

func words(value bool, yes string, no string) string {
	if value {
		return yes
	}
	return no
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode()&0o111 != 0
}

// readUCI reads a settings file; a file that cannot be read is one without sections.
func readUCI(path string) *uci.Package {
	if parsed, err := uci.ReadFile(path); err == nil {
		return parsed
	}
	return new(uci.Package)
}

// readDHCP reads the settings of dnsmasq as dnsmasq gets them: the take-over of the backend is
// staged, not in the file (dnsmasq.Read).
func readDHCP(path string) *uci.Package {
	if content, err := dnsmasq.Read(path); err == nil {
		if parsed, err := uci.Parse(content); err == nil {
			return parsed
		}
	}
	return new(uci.Package)
}

// logAnswerLimit is the most of the log one answer carries. rpcd refuses to pass on the
// output of a command larger than about 256 KiB ("Operation not supported"), and the user
// interface then has no log at all: the newest lines are given, up to this size.
const logAnswerLimit = 192 << 10

// newest keeps the last lines that fit in the limit.
func newest(lines []string) []string {
	size := 0
	for index := len(lines) - 1; index >= 0; index-- {
		size += len(lines[index]) + 1
		if size > logAnswerLimit {
			return lines[index+1:]
		}
	}
	return lines
}

// systemLog is what the system log has of the backend: the last words of one that died.
// sing-box's own lines there carry what clients tried in failed logins of a mixed proxy:
// masked here as in the backend's log (engine.MaskLogin).
func systemLog() []string {
	system, err := exec.Command("logread", "-e", "podkop").Output()
	if err != nil || len(system) == 0 {
		return nil
	}
	all := strings.Split(strings.TrimRight(string(system), "\n"), "\n")
	if len(all) > 100 {
		all = all[len(all)-100:]
	}
	return maskSystemLog(all)
}

// systemHead is the head of a line of logread: the date, the facility and level, and the
// process ("Sat Nov 21 02:07:21 2026 daemon.err podkop[4525]: ").
var systemHead = regexp.MustCompile(`^.*? \S+\[\d+\]: `)

// messageStart is how a message of the backend's process begins: sing-box's "ERROR[0042] ",
// the backend's own "[warn] ", a command's "error: ". A line that continues a message cut at
// a line break has none of them.
var messageStart = regexp.MustCompile(`^([A-Z]+\[\d+\] |\[[a-z]+\] |error: )`)

// maskSystemLog masks the logins in lines of the system log, as engine.MaskLogin does, and the
// lines that continue a masked one: procd cuts sing-box's output at its line breaks, so what a
// client sent after a line break of a failed login comes as lines of their own, of the same
// process at the same second (the same head), which do not begin as a message does.
func maskSystemLog(lines []string) []string {
	after := ""
	for index, line := range lines {
		head := systemHead.FindString(line)
		masked := engine.MaskLogin(line)
		switch {
		case masked != line:
			lines[index] = masked
			after = head
		case after != "" && head == after && !messageStart.MatchString(line[len(head):]):
			lines[index] = head + "MASKED"
		default:
			after = ""
		}
	}
	return lines
}

// logs prints the log of this run of the backend. When no backend answers, what the
// system log has of it is printed instead.
func logs(client daemon, output io.Writer) int {
	page, err := client.Logs(0)
	if err != nil {
		lines := systemLog()
		if len(lines) == 0 {
			return 1
		}
		io.WriteString(output, strings.Join(lines, "\n")+"\n")
		return 0
	}
	if len(page.Lines) == 0 {
		return 1
	}
	io.WriteString(output, strings.Join(newest(page.Lines), "\n")+"\n")
	return 0
}

// logsSince prints, as JSON, the lines a reader has not seen: those after the number of
// "run:number" when the backend still runs that run, else all of the run it runs now; and
// where to go on from. The notices of the user interface ask with it, and so raise each
// line once, however long the log and however often the page is opened. With no backend
// the run is "system" and the lines are those of the system log.
func logsSince(client daemon, cursor string) *api.LogPage {
	run, number, _ := strings.Cut(cursor, ":")
	since, _ := strconv.ParseUint(number, 10, 64)
	page, err := client.Logs(since)
	if err == nil && page.Run != run && since != 0 {
		page, err = client.Logs(0)
	}
	if err != nil {
		page = &api.LogPage{Run: "system", Lines: systemLog()}
	}
	page.Lines = newest(page.Lines)
	if page.Lines == nil {
		page.Lines = []string{}
	}
	return page
}

// showConfig prints a sing-box configuration, masked: the one that runs, or with rejected
// the last one sing-box refused. When nothing runs, the refused one is printed if there is
// one, else the one that ran last; the terminal is told which (the user interface reads
// the output alone, as JSON).
func showConfig(env Environment, rejected bool, output io.Writer, errorOutput io.Writer) int {
	type source struct {
		path string
		note string
	}
	if env.ConfigDir == "" {
		return 1
	}
	sources := []source{
		{filepath.Join(env.ConfigDir, api.RunningConfig), ""},
		{filepath.Join(env.ConfigDir, api.RejectedConfig), "nothing runs; this is the configuration sing-box refused last"},
		{filepath.Join(env.ConfigDir, api.LastConfig), "nothing runs; this is the configuration that ran last"},
	}
	if rejected {
		sources = []source{{sources[1].path, ""}}
	}
	for _, from := range sources {
		content, err := os.ReadFile(from.path)
		if err != nil {
			continue
		}
		masked, err := diag.MaskConfig(content)
		if err != nil {
			return 1
		}
		if from.note != "" {
			io.WriteString(errorOutput, from.note+"\n")
		}
		output.Write(masked)
		return 0
	}
	if rejected {
		io.WriteString(errorOutput, "no configuration was refused since the backend started\n")
	}
	return 1
}

// clashAction is an action of clash_api.
type clashAction struct {
	name string
	// help is what the help tells of it after its name.
	help string
	run  func(c *Call, caller *engineCaller) int
}

// clashActions are the actions of clash_api, in the order of the help.
var clashActions = []clashAction{
	{"get_proxies", "", (*Call).clashProxies},
	{"get_proxy_latency", "<tag> [ms] (the server check of a server; of a selector: of the server its connections go to; direct-out: all the server check URLs at once, the median)", (*Call).clashProxyLatency},
	{"get_group_latency", "<tag> [ms] (a selector with a URL test: a round of it; one without: each server as get_proxy_latency, 0 for no answer)", (*Call).clashGroupLatency},
	{"set_group_proxy", "<group> <proxy>", (*Call).clashSetProxy},
	{"upgrade_ui", "(the dashboard YACD of GitHub in place of the one served)", (*Call).clashUpgrade},
}

// clashHelp is what the help tells of clash_api.
func clashHelp() string {
	var actions []string
	for _, action := range clashActions {
		actions = append(actions, strings.TrimSpace(action.name+" "+action.help))
	}
	return strings.Join(actions, " | ")
}

// clashAPI tells the dashboard of the user interface the outbounds, their delays and the choice of
// a group, printed as the shell backend prints them, which asked the Clash API of sing-box for
// them: the backend that runs answers them itself (api.OutboundBackend), but for the update of the
// dashboard YACD. The delays are tested with the check URLs (links), read only by the actions that
// test.
func (c *Call) clashAPI() int {
	var names []string
	for _, action := range clashActions {
		if action.name == c.argument(0) {
			return action.run(c, &engineCaller{client: c.client})
		}
		names = append(names, action.name)
	}
	c.printJSON(`{"error":"unknown action","available":` + jsonString(names) + `}`)
	return 1
}

// printJSON prints a text of JSON as the shell backend printed it, one that is not JSON not at all.
func (c *Call) printJSON(text string) {
	if content, err := plan.Pretty([]byte(text)); err == nil {
		c.Output.Write(content)
	}
}

// jsonString is a value as JSON.
func jsonString(value any) string {
	content, _ := json.Marshal(value)
	return string(content)
}

// clashWait is the wait of the command line, the argument after the tag, or its default.
func (c *Call) clashWait(defaultMilliseconds int) time.Duration {
	milliseconds, err := strconv.Atoi(c.argument(2))
	if err != nil || milliseconds <= 0 {
		milliseconds = defaultMilliseconds
	}
	return time.Duration(milliseconds) * time.Millisecond
}

func (c *Call) clashProxies(caller *engineCaller) int {
	caller.ask()
	content := caller.list(10 * time.Second)
	if len(content) == 0 {
		return 1
	}
	parts := map[string]json.RawMessage{"podkop_tags": caller.facts.Tags}
	if states, err := caller.client.ServerStates(); err == nil && states != nil {
		parts["podkop_tests"] = jsonText(states)
	}
	c.printJSON(string(withParts(content, parts)))
	return 0
}

func (c *Call) clashProxyLatency(caller *engineCaller) int {
	// within oneOffBudget, which the page's cut of its call leaves room for; each URL of direct-out
	// waits the time of the command line
	tag := c.argument(1)
	if tag == "" {
		c.printJSON(`{"error":"proxy_tag required"}`)
		return 1
	}
	var links []string
	if tag == directTag {
		links = c.links(caller)
	}
	result := outboundDelay(caller, tag, links, c.clashWait(2000), time.Now().Add(oneOffBudget))
	if !result.answered {
		return 1
	}
	c.printJSON(string(jsonText(result)))
	return 0
}

func (c *Call) clashGroupLatency(caller *engineCaller) int {
	tag := c.argument(1)
	if tag == "" {
		c.printJSON(`{"error":"group_tag required"}`)
		return 1
	}
	content := groupLatency(caller, tag, c.clashWait(5000))
	if len(bytes.TrimSpace(content)) == 0 {
		return 1
	}
	c.printJSON(string(content))
	return 0
}

func (c *Call) clashUpgrade(caller *engineCaller) int {
	status, content := caller.upgradeDashboard()
	if status == http.StatusOK {
		c.printJSON(`{"success":true}`)
		return 0
	}
	message := "the Clash API did not answer (YACD off, or podkop not running)"
	if status != 0 {
		var answer struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(content, &answer)
		message = cmp.Or(answer.Message, http.StatusText(status))
	}
	c.printJSON(`{"success":false,"http_code":` + strconv.Itoa(status) + `,"message":` + jsonString(message) + `}`)
	return 1
}

func (c *Call) clashSetProxy(caller *engineCaller) int {
	group, proxy := c.argument(1), c.argument(2)
	if group == "" || proxy == "" {
		c.printJSON(`{"error":"group_tag and proxy_tag required"}`)
		return 1
	}
	choice, err := caller.client.Choose(group, proxy)
	if err != nil {
		c.printJSON(`{"success":false,"http_code":0}`)
		return 1
	}
	switch choice.Error {
	case "":
		c.printJSON(`{"success":true,"group":` + jsonString(group) + `,"proxy":` + jsonString(proxy) + `}`)
		return 0
	case api.ChoiceNoGroup:
		c.printJSON(`{"success":false,"error":"group_not_found","message":` + jsonString(group+" does not exist") + `}`)
	case api.ChoiceNoMember:
		c.printJSON(`{"success":false,"error":"proxy_not_found","message":` + jsonString(proxy+" not found in group "+group) + `}`)
	default:
		c.printJSON(`{"success":false,"error":"bad_request","message":"Invalid request"}`)
	}
	return 1
}

// withParts is the list of the outbounds with what podkop tells beside it: under "podkop_tags" what
// their tags are (plan.Tags), as the page cannot take them apart, which are made of the names of the
// rules and the sources; under "podkop_tests" what the last test of each server came to and how old that
// is (api.ServerState). A part that is empty is left out. An answer that is no JSON object stays as it
// is.
func withParts(content []byte, parts map[string]json.RawMessage) []byte {
	var answer map[string]json.RawMessage
	if json.Unmarshal(content, &answer) != nil || answer == nil {
		return content
	}
	for name, part := range parts {
		if len(part) > 0 {
			answer[name] = part
		}
	}
	joined, err := json.Marshal(answer)
	if err != nil {
		return content
	}
	return joined
}
