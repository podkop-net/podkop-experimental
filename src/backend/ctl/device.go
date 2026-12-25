package ctl

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/diag"
	"github.com/podkop-net/podkop-experimental/src/backend/firewall"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
)

// deviceCheck is the check of the device that asks for global_check or check_browser_dns (the
// browser of the page): the label of a check name and the port it opens connections to while
// it is waited for.
type deviceCheck struct {
	label string
	port  uint16
	probe func(label string, wait time.Duration) (*api.ProbeResult, error)
	// sources are the interfaces podkop takes traffic from (source_network_interfaces)
	sources []string
}

// deviceWait is how long a connection of the device is waited for: the page opens one about every
// 400 ms until the answer comes, the first two seconds after it asked.
const deviceWait = 5 * time.Second

// askingDevice is the check of a device by the arguments of a command, "<label> <port>"; nil without
// them, or with others.
func askingDevice(c *Call) *deviceCheck {
	if len(c.Arguments) < 2 || !probe.ValidLabel(c.Arguments[0]) {
		return nil
	}
	port, err := strconv.ParseUint(c.Arguments[1], 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	return &deviceCheck{label: c.Arguments[0], port: uint16(port), probe: c.client.Probe, sources: c.config().Settings.SourceNetworkInterfaces}
}

// deviceFacts is what came of a check of a device: what the backend saw of it, or why it did not
// tell (err); the packets the kernel traced meanwhile with the hooks of the chains they passed, or
// why they could not be traced (traceErr).
type deviceFacts struct {
	result   *api.ProbeResult
	err      error
	traced   []string
	hooks    map[string]string
	traceErr error
	// router are the addresses of the router
	router []netip.Addr
}

// listen traces the packets of the check while it waits for a connection of the device.
func (d *deviceCheck) listen() deviceFacts {
	var facts deviceFacts
	trace, err := diag.StartTrace(d.port, d.label)
	facts.traceErr = err
	facts.result, facts.err = d.probe(d.label, deviceWait)
	if trace != nil {
		facts.traced = trace.Stop()
	}
	if facts.err == nil && facts.traceErr == nil {
		facts.hooks, _ = firewall.ChainHooks()
	}
	facts.router = routerAddresses()
	return facts
}

func routerAddresses() []netip.Addr {
	var router []netip.Addr
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			router = append(router, prefix.Addr().Unmap())
		}
	}
	return router
}

// browserAnswer is the answer of check_browser_dns: whether the DNS question of the browser for the
// check name and its connection came to podkop, and why the question did not, as a word the page has a
// sentence for: "stopped" (podkop does not run), "idle" (it runs, and sing-box does not:
// singBoxAnswer.Idle), "unknown" (its packets could not be traced), or a diag.QuestionFate. With it come
// the device that asked, which is not that of the browser when a DNS filter of the home asks for it, the
// DNS server it asked when that is not this router, and the rule of the firewall that took its questions
// (dropped, redirected).
type browserAnswer struct {
	DNS        bool   `json:"dns"`
	Connection bool   `json:"connection"`
	Reason     string `json:"reason,omitempty"`
	Device     string `json:"device,omitempty"`
	Server     string `json:"server,omitempty"`
	Rule       string `json:"rule,omitempty"`
}

// The reasons of browserAnswer beside those of diag.QuestionFate.
const (
	browserStopped = "stopped"
	browserIdle    = "idle"
	browserUnknown = "unknown"
)

func (f deviceFacts) browser() browserAnswer {
	switch {
	case f.err != nil:
		return browserAnswer{Reason: browserUnknown}
	case f.result.DNS:
		return browserAnswer{DNS: true, Connection: f.result.Connection}
	case f.traceErr != nil:
		return browserAnswer{Reason: browserUnknown}
	}
	questions := diag.TraceQuestions(f.traced, f.hooks)
	answer := browserAnswer{Reason: string(questions.Fate), Rule: questions.Rule}
	if questions.Device.IsValid() {
		answer.Device = questions.Device.String()
	}
	if questions.Server.IsValid() && !slices.Contains(f.router, questions.Server.Unmap()) {
		answer.Server = questions.Server.String()
	}
	return answer
}

// run tells for the report what came: the DNS question of the device, its connection, and when either
// did not come, what the kernel did to its DNS questions or to the packets of its connections. It
// returns the address of the device: the one its connection came from, or its traced packets did.
func (d *deviceCheck) run() ([]string, netip.Addr) {
	return d.report(d.listen())
}

func (d *deviceCheck) report(facts deviceFacts) ([]string, netip.Addr) {
	if facts.err != nil {
		return []string{"❌ The backend did not answer: " + facts.err.Error()}, netip.Addr{}
	}
	// told tells why the packets of one kind did not come to podkop, in a sentence, and
	// then what the kernel did to them, a line a fate; none is the whole line of packets that
	// did not pass the router at all
	told := func(questions bool, head string, none string) []string {
		if facts.traceErr != nil {
			return []string{"❌ " + head + ": they could not be traced (" + facts.traceErr.Error() + ")"}
		}
		stories := diag.TraceStories(facts.traced, facts.hooks, questions)
		if len(stories) == 0 {
			return []string{none}
		}
		lines := []string{"❌ " + head + ": " + diag.TraceVerdict(facts.traced, facts.hooks, questions, d.sources) + ". What the kernel did to them:"}
		for _, story := range stories {
			lines = append(lines, "   "+story)
		}
		return lines
	}
	name := probe.Name(d.label)
	if !facts.result.DNS {
		head := "The DNS question of this device for " + name + " did not come to podkop"
		// a warning: the page may have been opened from outside, where nothing of the LAN is wrong
		return told(true, head, "⚠️ "+head+": none of its DNS questions passed the router while the check ran. Either the device has a secure DNS of its own (a setting of the browser, Private DNS on Android), or it asks a DNS server of the home network (AdGuard Home, Pi-hole) that does not ask this router, and then the sites of the lists open past podkop on it; or the page was opened from outside, over Tailscale or another VPN, and then this says nothing about the devices at home"),
			diag.TraceSource(facts.traced, facts.hooks)
	}
	lines := []string{"✅ The DNS question of this device came to podkop: " + name + " is " + facts.result.Address + " (FakeIP)"}
	if facts.result.Connection {
		client, _ := netip.ParseAddr(facts.result.Client)
		return append(lines, "✅ Its connection came to podkop through the transparent proxy, from "+facts.result.Client), client
	}
	head := "Its connections to " + facts.result.Address + ":" + strconv.Itoa(int(d.port)) + " did not come to podkop"
	lines = append(lines, told(false, head, "❌ "+head+": none of them came to the router while the check ran: the device does not send them through this router")...)
	return lines, diag.TraceSource(facts.traced, facts.hooks)
}
