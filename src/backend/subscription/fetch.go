package subscription

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Route is a way to the provider.
type Route struct {
	// Name is "direct", or the name of the outbound the request goes through.
	Name string
	// Direct tells that no proxy is on the way: only such a route takes an address of plain
	// HTTP, whose token a proxy would read.
	Direct bool
	Dial   func(ctx context.Context, network string, address string) (net.Conn, error)
	// Tag is the tag of the outbound of the way, for the caller; "" when it has none
	Tag string
}

// Answer is a list as the provider sent it.
type Answer struct {
	Body   []byte
	Header http.Header
	// Route is the name of the route it came by.
	Route string
}

// MaxBody is the most a list may have: thousands of links.
const MaxBody = 4 << 20

// infoHeaders are what a provider tells about the subscription, kept with the list.
var infoHeaders = []string{"subscription-userinfo", "profile-update-interval", "profile-title", "announce", "support-url", "profile-web-page-url", "subscription-refill-date"}

// Info returns what an answer tells about the subscription: its headers, or the lines some
// providers put at the top of the list in their place (bodyInfo).
func (a *Answer) Info() map[string]string {
	info := bodyInfo(a.Body)
	if info == nil {
		info = make(map[string]string)
	}
	for _, name := range infoHeaders {
		if value := a.Header.Get(name); value != "" {
			info[name] = value
		}
	}
	return info
}

// roots are the certificates the server of a provider is checked against: those of the
// system, but in a test.
var roots *x509.CertPool

// Failure is why a download, or one try of it, came to nothing: a code the page translates,
// its arguments, and the English text of the log and the command line. A failure names
// neither the address nor the host of the provider.
type Failure struct {
	Code string
	Args []string
	Text string
	// final tells an answer of the provider itself: another way would get the same
	final bool
}

func (f *Failure) Error() string {
	return f.Text
}

// Final tells an answer of the provider itself: another way would get the same, and the way it
// came by is not at fault.
func (f *Failure) Final() bool {
	return f.final
}

func fail(code string, final bool, text string, args ...string) *Failure {
	return &Failure{Code: code, Args: args, Text: text, final: final}
}

// Plan is how the ways to the provider are started. The first way starts at once; the next
// one starts beside those under way when a try fails, when no try showed progress for Wait
// (none has the headers yet) or Body (one gets the body), and when the youngest try is Total
// old (a plan without Total has no such limit). A try under way is not stopped for it: the
// first to bring the list wins. The waits come from the downloads of the subscription before
// (the supervisor keeps them): a slow provider is waited for, and a broken way is left soon.
type Plan struct {
	Wait  time.Duration
	Body  time.Duration
	Total time.Duration
	// Stall is how long the body of a way has paused, when another way brings the list first,
	// for the pause to be a fault of its way (stalled), Body at least: Body starts the next way,
	// Stall blames the first
	Stall time.Duration
	// Together starts the second way beside the first: the first brought no list the last
	// time
	Together bool
	// PageIsAnswer takes a web page for an answer of the provider, as a status is: one more way,
	// then it is the answer, and the ways it came by are not at fault. It is for a request with
	// the User-Agent of another app to an address of HTTPS: some providers show their page to a
	// name they do not give the list to, and over TLS no ISP put the page on the way.
	PageIsAnswer bool
}

// DefaultPlan is the plan of an address with no downloads before (a subscription after the
// start of the backend, every mask list): the plan of the engine's downloader of the lists,
// from the delays of real ways (1200 tries a client on a Filogic 820, an MT7621 and an x86
// server; directly and through REALITY, Trojan, Shadowsocks 2022 and hysteria2 servers near
// and far): Wait 4 s, the slowest answer of a way that worked (its headers after 3.78 s)
// rounded up; Body 1 s, the longest pause in a body (0.94 s) rounded up; no Total, it never
// decided. A provider builds its answer where those were files: one slower than Wait gets
// the next way beside it (the first to bring the list wins), and its own downloads give the
// waits of the next one. Stall 3 s, the pause the engine's downloader allows a body past 1 MiB
// (LargeBody): a way whose body paused for less, when another one came first, is not held to
// be at fault for it.
var DefaultPlan = Plan{Wait: 4 * time.Second, Body: time.Second, Stall: 3 * time.Second}

// The hard limits of a try, past which its way failed: the connection (sing-box's own limit
// of direct-out), the TLS handshake (sing-box's TCP timeout), and a time with no progress
// (that of the rule sets of the engine). A try has no limit of its own beyond these; the
// whole download has the budget of its context.
const (
	connectLimit = 5 * time.Second
	tlsLimit     = 15 * time.Second
	stallLimit   = 30 * time.Second
	// at most this many ways are tried at once: bursts of TLS hellos to one name are what
	// the DPI of some ISPs penalises
	mostTries  = 3
	watchEvery = 100 * time.Millisecond
)

// The phases of a try.
const (
	PhaseConnect  = "connect"
	PhaseTLS      = "tls"
	PhaseWait     = "wait"
	PhaseBody     = "body"
	PhaseDone     = "done"
	PhaseFailed   = "failed"
	PhaseCanceled = "canceled"
)

// Try is a try of a download by one way, as the page shows it.
type Try struct {
	Route   string
	Phase   string
	Started time.Time
	Took    time.Duration
	// FirstByte is the time from the start to the first byte of the answer; Pause the longest
	// time with no byte of the body.
	FirstByte time.Duration
	Pause     time.Duration
	Bytes     int64
	// Failure is why it failed; none when it brought the list or is under way.
	Failure *Failure
	// Cut tells a try the end of the download's context stopped (its deadline, or a caller
	// that gave up), not a limit of its own nor another way: it says nothing of its way.
	Cut bool
}

var (
	errConnect       = errors.New("no connection in time")
	errStall         = errors.New("no progress in time")
	errSuperseded    = errors.New("another way brought the list")
	errPlainRedirect = errors.New("a redirect to plain HTTP")
)

// Download asks the provider at the address, with the headers, by the routes as the plan
// starts them (Plan), and returns the first list that comes. A route that does not reach the
// provider, or gets a web page (the page of an ISP for a blocked site, as a rule), is
// followed by the next one; an answer of the provider itself (a code of no account, the
// marks of a refused device) ends the download; a status that may come from a CDN or a
// firewall on the way (403, 429, 5xx) is tried by one more way, and so is a web page when the
// plan takes it for an answer (Plan.PageIsAnswer). A redirect gets the headers of the settings
// only on the host of the address (redirected). ctx bounds the download. report, when given, is
// called with the tries as they go.
func Download(ctx context.Context, address string, header http.Header, routes []Route, plan Plan, report func([]Try)) (*Answer, []Try, error) {
	target, err := url.Parse(address)
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Host == "" {
		return nil, nil, fail("address", true, "the address of the subscription is not an address of HTTP or HTTPS")
	}
	var ways []Route
	for _, route := range routes {
		if target.Scheme == "http" && !route.Direct {
			// the token would go through a proxy as it is
			continue
		}
		ways = append(ways, route)
	}
	if len(ways) == 0 {
		return nil, nil, fail("noway", true, "there was no way to the provider to try")
	}
	d := &download{target: target, header: header, ways: ways, plan: plan, done: make(chan *try, len(ways))}
	return d.run(ctx, report)
}

// download is the state of one Download.
type download struct {
	target  *url.URL
	header  http.Header
	ways    []Route
	plan    Plan
	tries   []*try
	next    int
	running int
	done    chan *try
}

func (d *download) run(ctx context.Context, report func([]Try)) (*Answer, []Try, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(errSuperseded)
	d.start(ctx)
	if d.plan.Together {
		d.start(ctx)
	}
	watch := time.NewTicker(watchEvery)
	defer watch.Stop()
	var status *Failure
	statuses, pages := 0, 0
	for {
		select {
		case finished := <-d.done:
			d.running--
			if finished.answer != nil {
				cancel(errSuperseded)
				return finished.answer, d.ended(report, d.superseded, false), nil
			}
			failure := finished.result()
			if failure.Code == "page" && d.plan.PageIsAnswer {
				// the page of the provider to the User-Agent of the settings: one more way, then
				// it is the answer
				pages++
				if pages >= 2 {
					cancel(errSuperseded)
					return nil, d.ended(report, d.superseded, false), fail("page", true, "two ways got a web page instead of the list")
				}
			} else if failure.final {
				cancel(errSuperseded)
				return nil, d.ended(report, d.superseded, false), failure
			}
			if failure.Code == "status" {
				// a status of the provider: one more way, then it is the answer
				statuses++
				status = providerStatus(failure)
				if statuses >= 2 {
					cancel(errSuperseded)
					return nil, d.ended(report, d.superseded, false), status
				}
			}
			if d.next < len(d.ways) {
				d.start(ctx)
			} else if d.running == 0 {
				tries := d.snapshot(report)
				if status != nil {
					return nil, tries, d.statusOf(status, tries)
				}
				return nil, tries, noList(tries, pages)
			}
			d.snapshot(report)
		case <-watch.C:
			d.watch(ctx)
			d.snapshot(report)
		case <-ctx.Done():
			// the budget of the download, or its caller gave up
			for _, item := range d.tries {
				item.stop(context.Cause(ctx))
			}
			tries := d.ended(report, expired, true)
			if status != nil {
				return nil, tries, d.statusOf(status, tries)
			}
			return nil, tries, noList(tries, pages)
		}
	}
}

// start starts the next way. Nothing more begins once the time of the download is over: the ways
// under way end by it too, and the end of one can be seen before that of the download.
func (d *download) start(ctx context.Context) {
	if d.next >= len(d.ways) || len(d.tries) > 0 && ctx.Err() != nil {
		return
	}
	route := d.ways[d.next]
	d.next++
	ctx, cancel := context.WithCancelCause(ctx)
	now := time.Now()
	item := &try{route: route, started: now, last: now, phase: PhaseConnect, cancel: cancel, pageIsAnswer: d.plan.PageIsAnswer}
	d.tries = append(d.tries, item)
	d.running++
	go func() {
		item.run(ctx, d.target, d.header)
		d.done <- item
	}()
}

// watch stops the tries past their hard limits and starts the next way as the plan says.
func (d *download) watch(ctx context.Context) {
	now := time.Now()
	idle, youngest := time.Duration(-1), time.Duration(-1)
	body := false
	for _, item := range d.tries {
		item.access.Lock()
		running, last, started, phase := item.finished == 0, item.last, item.started, item.phase
		item.access.Unlock()
		if !running {
			continue
		}
		if now.Sub(last) > stallLimit {
			item.stop(errStall)
			continue
		}
		if idle < 0 || now.Sub(last) < idle {
			idle = now.Sub(last)
		}
		if youngest < 0 || now.Sub(started) < youngest {
			youngest = now.Sub(started)
		}
		body = body || phase == PhaseBody
	}
	if idle < 0 || d.running >= mostTries || d.next >= len(d.ways) {
		return
	}
	wait := d.plan.Wait
	if body {
		wait = d.plan.Body
	}
	if idle >= wait || (d.plan.Total > 0 && youngest >= d.plan.Total) {
		d.start(ctx)
	}
}

// ended is the tries when the download ends: those still under way are told as they end
// now (stopping is theirs to finish in their goroutines), and report is told them. cut tells
// the end of the download's context ended it: those tries are Cut.
func (d *download) ended(report func([]Try), as func(item *try, view Try) *Failure, cut bool) []Try {
	tries := make([]Try, 0, len(d.tries))
	for _, item := range d.tries {
		view := item.view()
		switch view.Phase {
		case PhaseDone, PhaseFailed, PhaseCanceled:
		default:
			view.Failure = as(item, view)
			view.Phase = PhaseFailed
			if view.Failure.Code == "canceled" {
				view.Phase = PhaseCanceled
			}
			view.Cut = cut
		}
		tries = append(tries, view)
	}
	if report != nil {
		report(tries)
	}
	return tries
}

// superseded is why a try under way did not bring the list another way brought: a body that
// stopped for longer than the plan's Stall (Body at least) is a fault of its way; a try still
// waiting for the provider is only slower (a slow provider is slow on every way).
func (d *download) superseded(item *try, view Try) *Failure {
	item.access.Lock()
	idle := time.Since(item.last)
	item.access.Unlock()
	if view.Phase == PhaseBody && idle >= max(d.plan.Body, d.plan.Stall) {
		kib := strconv.FormatInt((view.Bytes+512)/1024, 10)
		return fail("stalled", false, "the transfer stopped at "+kib+" KB", kib)
	}
	return fail("canceled", false, "another way brought the list first")
}

func expired(_ *try, view Try) *Failure {
	return timedOut(view.Took)
}

// snapshot is the tries as they are; report is told them.
func (d *download) snapshot(report func([]Try)) []Try {
	tries := make([]Try, 0, len(d.tries))
	for _, item := range d.tries {
		tries = append(tries, item.view())
	}
	if report != nil {
		report(tries)
	}
	return tries
}

// noList is the failure of a download whose ways ran out with no list and no status. A web page
// is the provider's answer when the plan takes it for one (Plan.PageIsAnswer: pages ways got
// one), the other ways not reaching the provider, as a status of one way is (statusOf); without
// such a page no way reached the provider (unreachable).
func noList(tries []Try, pages int) *Failure {
	if pages == 0 {
		return unreachable(tries)
	}
	way := ""
	var reasons []string
	for _, item := range tries {
		switch {
		case item.Failure == nil || item.Failure.Code == "canceled":
		case item.Failure.Code == "page":
			if way == "" {
				way = item.Route
			}
		default:
			reasons = append(reasons, item.Route+": "+item.Failure.Text)
		}
	}
	if len(reasons) == 0 {
		// the only way, or every way, got the page
		return unreachable(tries)
	}
	return fail("page", true, "a web page came instead of the list by one way only ("+way+"); the other ways did not reach the provider ("+strings.Join(reasons, "; ")+")")
}

// unreachable is the failure of a download no way of which brought the list.
func unreachable(tries []Try) *Failure {
	pages, failed := 0, 0
	for _, item := range tries {
		if item.Failure == nil || item.Failure.Code == "canceled" {
			continue
		}
		failed++
		if item.Failure.Code == "page" {
			pages++
		}
	}
	if pages > 0 && pages == len(tries) {
		return fail("page", true, "every way got a web page instead of the list: it may be the address of the provider's site, not of the subscription, or a page of the ISP")
	}
	return fail("unreachable", false, "the subscription server does not answer ("+strconv.Itoa(failed)+" "+ways(failed)+": "+Reasons(tries)+")")
}

// Reasons tells why the tries failed, each reason once with the number of ways it stopped
// when there are several, the most frequent first: "no connection in 10 s ×7, the connection is
// reset ×2". The tries another way made needless are left out.
func Reasons(tries []Try) string {
	var order []string
	counts := make(map[string]int)
	for _, item := range tries {
		if item.Failure == nil || item.Failure.Code == "canceled" {
			continue
		}
		if counts[item.Failure.Text] == 0 {
			order = append(order, item.Failure.Text)
		}
		counts[item.Failure.Text]++
	}
	slices.SortStableFunc(order, func(left string, right string) int { return counts[right] - counts[left] })
	told := make([]string, 0, len(order))
	for _, reason := range order {
		if counts[reason] > 1 {
			reason += " ×" + strconv.Itoa(counts[reason])
		}
		told = append(told, reason)
	}
	return strings.Join(told, ", ")
}

// ways is the word for a number of ways.
func ways(count int) string {
	if count == 1 {
		return "way"
	}
	return "ways"
}

// statusOf is the failure of a download that ended with one status of the provider: its
// answer when it was the only way, else a status of one way only, the other ways not reaching
// the provider (it may be the answer of a CDN to the address of that way).
func (d *download) statusOf(status *Failure, tries []Try) *Failure {
	if len(d.ways) == 1 {
		return status
	}
	way := ""
	var reasons []string
	for _, item := range tries {
		switch {
		case item.Failure == nil:
		case item.Failure.Code == "status" && way == "":
			way = item.Route
		default:
			reasons = append(reasons, item.Route+": "+item.Failure.Text)
		}
	}
	code := status.Args[0]
	return fail("status-one", false, "HTTP "+code+" came by one way only ("+way+"); the other ways did not reach the provider ("+strings.Join(reasons, "; ")+")", code, way)
}

// providerStatus is the failure of a download whose provider answered a status that is no
// list.
func providerStatus(failure *Failure) *Failure {
	code := failure.Args[0]
	switch number, _ := strconv.Atoi(code); {
	case number == http.StatusTooManyRequests:
		return fail("wait", true, "the provider asks to wait (HTTP 429): the router tries again later", code)
	case number >= 500:
		return fail("server", true, "the provider's server failed (HTTP "+code+"): the router tries again later", code)
	default:
		return fail("refused", true, "the provider refused the address (HTTP "+code+"): it is wrong or out of date, or the subscription is blocked", code)
	}
}

func timedOut(took time.Duration) *Failure {
	seconds := strconv.Itoa(int((took + time.Second/2) / time.Second))
	return fail("timeout", false, "no answer in "+seconds+" s", seconds)
}

// try is one way of a download, under way or done.
type try struct {
	route   Route
	started time.Time
	cancel  context.CancelCauseFunc
	// pageIsAnswer: a web page is an answer of the provider, not a fault of the way (Plan)
	pageIsAnswer bool

	access    sync.Mutex
	phase     string
	last      time.Time
	firstByte time.Duration
	pause     time.Duration
	bytes     int64
	finished  time.Duration
	answer    *Answer
	failure   *Failure
	cut       bool
}

func (t *try) stop(cause error) {
	t.cancel(cause)
}

func (t *try) moved(phase string) {
	t.access.Lock()
	defer t.access.Unlock()
	t.phase, t.last = phase, time.Now()
}

func (t *try) received(count int) {
	t.access.Lock()
	defer t.access.Unlock()
	now := time.Now()
	if gap := now.Sub(t.last); t.phase == PhaseBody && gap > t.pause {
		t.pause = gap
	}
	t.bytes += int64(count)
	t.last = now
}

func (t *try) result() *Failure {
	t.access.Lock()
	defer t.access.Unlock()
	return t.failure
}

func (t *try) view() Try {
	t.access.Lock()
	defer t.access.Unlock()
	took := t.finished
	if took == 0 {
		took = time.Since(t.started)
	}
	return Try{Route: t.route.Name, Phase: t.phase, Started: t.started, Took: took, FirstByte: t.firstByte, Pause: t.pause, Bytes: t.bytes, Failure: t.failure, Cut: t.cut}
}

// end records what the try came to; cut tells it was stopped by the end of the download's
// context.
func (t *try) end(answer *Answer, failure *Failure, cut bool) {
	t.access.Lock()
	defer t.access.Unlock()
	t.finished = time.Since(t.started)
	t.answer, t.failure, t.cut = answer, failure, cut
	switch {
	case answer != nil:
		t.phase = PhaseDone
	case failure.Code == "canceled":
		t.phase = PhaseCanceled
	default:
		t.phase = PhaseFailed
	}
}

func (t *try) run(ctx context.Context, target *url.URL, header http.Header) {
	answer, failure := t.ask(ctx, target, header)
	cut := false
	if failure != nil && ctx.Err() != nil {
		failure = t.stopped(ctx, failure)
		cut = byCaller(ctx)
	}
	t.end(answer, failure, cut)
}

// byCaller tells a try stopped by the end of the download's context (its deadline, or a caller
// that gave up), not by a limit of its own (errConnect, errStall) nor by another way that
// brought the list (errSuperseded).
func byCaller(ctx context.Context) bool {
	cause := context.Cause(ctx)
	return !errors.Is(cause, errConnect) && !errors.Is(cause, errStall) && !errors.Is(cause, errSuperseded)
}

func (t *try) ask(ctx context.Context, target *url.URL, header http.Header) (*Answer, *Failure) {
	var dialed sync.Once
	dial := func(dialContext context.Context, network string, address string) (net.Conn, error) {
		limit := time.AfterFunc(connectLimit, func() { t.stop(errConnect) })
		conn, err := t.route.Dial(dialContext, network, address)
		limit.Stop()
		if err == nil {
			dialed.Do(func() {
				if target.Scheme == "https" {
					t.moved(PhaseTLS)
				} else {
					t.moved(PhaseWait)
				}
			})
		}
		return conn, err
	}
	transport := &http.Transport{
		DialContext:         dial,
		TLSClientConfig:     &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: tlsLimit,
	}
	defer transport.CloseIdleConnections()
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				t.moved(PhaseWait)
			}
		},
		GotFirstResponseByte: func() {
			t.access.Lock()
			t.firstByte, t.last = time.Since(t.started), time.Now()
			t.access.Unlock()
		},
	}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fail("address", true, "the address of the subscription cannot be asked")
	}
	request.Header = header.Clone()
	client := &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		switch {
		case len(via) >= 10:
			return errors.New("stopped after 10 redirects")
		case next.URL.Scheme != "https" && !t.route.Direct:
			return errPlainRedirect
		}
		redirected(next, via[0])
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return nil, t.reason(err, target)
	}
	defer response.Body.Close()
	if failure := answered(response); failure != nil {
		return nil, failure
	}
	t.moved(PhaseBody)
	var body bytes.Buffer
	chunk := make([]byte, 32<<10)
	for {
		count, err := response.Body.Read(chunk)
		if count > 0 {
			body.Write(chunk[:count])
			t.received(count)
			if body.Len() > MaxBody {
				return nil, fail("toobig", true, "the list is larger than "+strconv.Itoa(MaxBody>>20)+" MiB", strconv.Itoa(MaxBody>>20))
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, fail("cut", false, "the list broke off")
			}
			return nil, fail("cut", false, "the list broke off: "+plain(err, target))
		}
	}
	if response.StatusCode == http.StatusOK && isPage(body.Bytes()) {
		// final when the plan takes a page for the provider's answer: the way is not at fault
		return nil, fail("page", t.pageIsAnswer, "a web page instead of the list")
	}
	return &Answer{Body: body.Bytes(), Header: response.Header, Route: t.route.Name}, nil
}

// ownHeaders are the headers of podkop itself, which follow a redirect wherever it goes, as they
// did before the settings had headers: the name of the client (the User-Agent of the settings
// too: the name of an app is no secret) and the device.
var ownHeaders = []string{"User-Agent", "Accept", "X-Hwid", "X-Device-Os", "X-Ver-Os", "X-Device-Model"}

// redirected takes out of the request of a redirect what must not go to its target. Go copies
// the headers of the first request to it, and sets a Referer of the address before, before it
// asks CheckRedirect. podkop sends no Referer: the address before holds the token, which is the
// account (a Referer of the settings is for the first request only). The headers of the settings
// stay with the host of the subscription, and over TLS: another host, or plain HTTP after HTTPS,
// gets podkop's own only.
func redirected(next *http.Request, first *http.Request) {
	if sameHost(first.URL, next.URL) && (first.URL.Scheme != "https" || next.URL.Scheme == "https") {
		// the host of the address: the headers of the first request, Authorization and Cookie
		// too, which Go leaves out for a name it does not take for the same (in another case)
		for name, values := range first.Header {
			next.Header[name] = values
		}
	} else {
		for name := range next.Header {
			if !slices.Contains(ownHeaders, http.CanonicalHeaderKey(name)) {
				delete(next.Header, name)
			}
		}
		next.Header.Set("Accept", "*/*")
	}
	next.Header.Del("Referer")
}

// sameHost tells whether two addresses are of the same host: the name in any case and the port,
// the one of the scheme when none is written. HTTP that goes on to HTTPS of the same name, on the
// ports of the schemes, is the same host made secure.
func sameHost(first *url.URL, next *url.URL) bool {
	if !strings.EqualFold(first.Hostname(), next.Hostname()) {
		return false
	}
	port := func(address *url.URL) string {
		switch {
		case address.Port() != "":
			return address.Port()
		case address.Scheme == "https":
			return "443"
		}
		return "80"
	}
	if first.Scheme == "http" && next.Scheme == "https" {
		return port(first) == "80" && port(next) == "443"
	}
	return port(first) == port(next)
}

// answered is what the headers of an answer tell before its body: the marks of a device
// the provider refused, or a status that is no list.
func answered(response *http.Response) *Failure {
	if failure := refusedDevice(response.Header); failure != nil {
		return failure
	}
	code := strconv.Itoa(response.StatusCode)
	switch status := response.StatusCode; {
	case status == http.StatusOK:
		return nil
	case status == http.StatusNoContent:
		return fail("nocontent", true, "the provider sent nothing (HTTP 204): the address is wrong, or the subscription was removed")
	case status == http.StatusUnauthorized || status == http.StatusProxyAuthRequired:
		return fail("refused", true, "the provider refused the address (HTTP "+code+"): it is wrong or out of date, or the subscription is blocked", code)
	case status == http.StatusNotFound || status == http.StatusGone:
		return fail("notfound", true, "the provider has no subscription at this address (HTTP "+code+"): the address is wrong, or the subscription was removed", code)
	case status == http.StatusUnavailableForLegalReasons:
		return fail("blocked", false, "blocked on the way (HTTP 451)")
	case status == http.StatusForbidden || status == http.StatusTooManyRequests || status >= 500:
		// may come from a CDN or a firewall that judges the address of the client
		return fail("status", false, "HTTP "+code, code)
	default:
		return fail("http", true, "the provider answered HTTP "+code+" instead of the list", code)
	}
}

// stopped is why a try stopped by its context failed: its hard limits, another way that
// brought the list, or the end of the download.
func (t *try) stopped(ctx context.Context, failure *Failure) *Failure {
	t.access.Lock()
	phase, bytes, took := t.phase, t.bytes, time.Since(t.started)
	t.access.Unlock()
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errSuperseded):
		return fail("canceled", false, "another way brought the list first")
	case errors.Is(cause, errConnect):
		return fail("connect-timeout", false, "no connection in "+strconv.Itoa(int(connectLimit/time.Second))+" s", strconv.Itoa(int(connectLimit/time.Second)))
	case errors.Is(cause, errStall) && phase == PhaseBody:
		kib := strconv.FormatInt((bytes+512)/1024, 10)
		return fail("stalled", false, "the transfer stopped at "+kib+" KB", kib)
	case errors.Is(cause, errStall), errors.Is(cause, context.DeadlineExceeded):
		return timedOut(took)
	}
	return failure
}

// reason is why a request of a try failed, by the error of the request.
func (t *try) reason(err error, target *url.URL) *Failure {
	t.access.Lock()
	phase := t.phase
	t.access.Unlock()
	message := plain(err, target)
	var dnsError *net.DNSError
	var certificate x509.CertificateInvalidError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, errPlainRedirect):
		return fail("plain-redirect", false, "the provider redirects to plain HTTP, which goes directly only")
	case errors.As(err, &dnsError):
		return fail("dns", false, "the name of the provider is not found")
	case errors.Is(err, syscall.ECONNREFUSED):
		return fail("refused-connection", false, "the connection is refused")
	case errors.As(err, &certificate) && (certificate.Reason == x509.Expired):
		return fail("cert", false, "the certificate is not valid by the router's clock: check the clock")
	case strings.Contains(message, "TLS handshake timeout"):
		seconds := strconv.Itoa(int(tlsLimit / time.Second))
		return fail("tls-timeout", false, "no secure connection in "+seconds+" s", seconds)
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		phase == PhaseTLS && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)):
		return fail("reset", false, "the connection is reset")
	case errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &record), strings.Contains(message, "tls: "):
		return fail("tls", false, "the secure connection failed")
	}
	return fail("other", false, message)
}

// isPage tells a web page by its first byte, whatever its type: providers serve lists as
// text/html too (F36: a list of links in base64 as text/html was taken for a page, 0 servers),
// and a page, of the provider or of an ISP, begins with "<".
func isPage(body []byte) bool {
	text := strings.TrimSpace(strings.TrimPrefix(string(body[:min(len(body), 512)]), "\ufeff"))
	return strings.HasPrefix(text, "<")
}

// refusedDevice is why a provider of Remnawave did not take the device: its headers mark
// an answer whose list is a placeholder, with the text of the provider (announce).
func refusedDevice(header http.Header) *Failure {
	isSet := func(name string) bool { return strings.EqualFold(header.Get(name), "true") }
	announce := decodedText(header.Get("announce"))
	said := ""
	if announce != "" {
		said = ": " + announce
	}
	switch {
	case isSet("x-hwid-max-devices-reached"):
		return fail("devices", true, "the provider's limit of devices is reached: delete an old device in the provider's bot or account, then check again"+said, announce)
	case isSet("x-hwid-not-supported"), isSet("x-hwid-limit"):
		return fail("hwid", true, "the provider did not take the identifier of this device (HWID)"+said, announce)
	}
	return nil
}

// decodedText is a header value a provider may write in base64 with the prefix "base64:".
func decodedText(value string) string {
	if rest, found := strings.CutPrefix(value, "base64:"); found {
		if decoded, err := base64.StdEncoding.DecodeString(rest); err == nil {
			value = string(decoded)
		}
	}
	return strings.Join(strings.Fields(value), " ")
}

// plain is the message of a failed request without the address and the host.
func plain(err error, target *url.URL) string {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		err = urlError.Err
	}
	message := err.Error()
	if errors.Is(err, context.DeadlineExceeded) {
		message = "no answer in time"
	}
	message = strings.ReplaceAll(message, target.String(), "the address")
	if host := target.Hostname(); host != "" {
		message = strings.ReplaceAll(message, host, "the provider")
	}
	return message
}
