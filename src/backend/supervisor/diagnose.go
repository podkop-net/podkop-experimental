package supervisor

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
)

// The block detector of the servers. What the traffic shows is read when asked (report), and a
// probe of a server runs on demand, off the goroutine of Run: it takes up to detect.Budget and
// Run serves the reloads and the stop. One server at a time: its burst may freeze the server for
// the real connections, and probes side by side would measure each other.

const (
	// DiagnoseMinInterval is how long a destination is left alone after a probe: the freeze a
	// burst may bring lasts up to 2 minutes, and a probe within it measures the one before.
	DiagnoseMinInterval = 3 * time.Minute
	// a verdict of a probe stands over what the traffic shows for so long, a weak one for
	// DiagnoseMinInterval (holds)
	activeVerdictTTL = 30 * time.Minute
	// what the traffic shows is read at most so often: a bbolt view per server
	passiveCacheFor = 5 * time.Second
	// how many servers may wait for a probe
	diagnoseQueueLimit = 64
)

// activeVerdict is what a probe found of a server, and of which outbound.
type activeVerdict struct {
	verdict detect.Verdict
	at      time.Time
	hash    string
}

// weak tells a verdict that does not name what is wrong with the server: the probe found nothing
// clear, something of the state of the router or of its own hello, or a silence that may end any
// minute.
func (a activeVerdict) weak() bool {
	return slices.ContainsFunc(a.verdict.Notes, func(note string) bool {
		switch note {
		case detect.NoteInconclusive, detect.NoteTargetFailed, detect.NoteUplinkDown, detect.NoteDNSFailed, detect.NoteClockSuspect, detect.NoteProbeHelloRefused, detect.NoteServerSilent:
			return true
		}
		return false
	})
}

// holds tells that a verdict of a probe stands over what the traffic shows of the server. A strong
// one stands for activeVerdictTTL. A weak one is the answer to a press of the button, so it lives as
// long as the next press has to wait, and stands over everything but the passive verdicts that say
// more than it does: a limit, a throttle, a hello drop and failed handshakes. A wrongparams stands over failed
// handshakes too: those are its symptom and it is their cause.
func (a activeVerdict) holds(passive detect.Verdict, now time.Time) bool {
	age := now.Sub(a.at)
	if !a.weak() {
		return age < activeVerdictTTL
	}
	if age >= DiagnoseMinInterval {
		return false
	}
	if passive.Block == detect.BlockLimit || passive.Block == detect.BlockThrottle || passive.Block == detect.BlockHelloDrop {
		return false
	}
	return a.verdict.Block == detect.BlockWrongParams || !slices.Contains(passive.Notes, detect.NoteHandshakeFailed)
}

// saysDown tells a verdict that the server does not work at all: a URL test it passes later says that it
// does (answeredSince). Not one of a block on the way, whose treatment is still of use to a server that
// passes the tests, and not a check that failed itself.
func (a activeVerdict) saysDown() bool {
	switch a.verdict.Block {
	case detect.BlockDead, detect.BlockUnreachable, detect.BlockRejected, detect.BlockWrongParams:
		return true
	}
	return slices.Contains(a.verdict.Notes, detect.NoteServerSilent)
}

// answeredSince are the servers of the verdicts which say that it is down, and which have passed a URL
// test after the probe: the verdict is over. It stood for its 30 minutes beside the new delay before, "no
// answer" and "62 ms" on one tile. The test right after a probe (testAfterProbe) is older than its
// verdict: that contradiction the verdict tells itself.
func answeredSince(instance Instance, active map[string]activeVerdict) map[string]bool {
	var down []string
	for tag, found := range active {
		if found.saysDown() {
			down = append(down, tag)
		}
	}
	if len(down) == 0 {
		return nil
	}
	states, err := instance.OutboundStates(down)
	if err != nil {
		return nil
	}
	answered := make(map[string]bool)
	for tag, state := range states {
		answered[tag] = state.Passed.After(active[tag].at)
	}
	return answered
}

// diagnosis is the state of the probes, under its own lock: a read of the status does not wait
// for it, nor it for a read of the status (the two are never held together).
type diagnosis struct {
	access sync.Mutex
	active map[string]activeVerdict
	// lastByDestination is when a probe of a destination started
	lastByDestination map[string]time.Time
	// quiet are the destinations whose last probe sent no burst: nothing of it is left for a probe
	// to measure, so a recheck after a treatment need not wait for the interval (recheck)
	quiet map[string]bool
	// rechecks are the servers of the queue asked for by recheck
	rechecks map[string]bool
	// current is the server a probe runs on, while a worker runs; queue those after it
	current string
	queue   []string
	// passive is what Classify last found, of the configuration of passiveEpoch
	passive      map[string]detect.Verdict
	passiveAt    time.Time
	passiveEpoch uint64
}

// detectorRuntime is the block detector and the treatments of the servers while the backend runs:
// the probes and what they found (this file), the treatments stored and the search for a mask
// (cure.go, masklist.go). It is a part of the supervisor, which has one and hands on to it what is
// asked from outside (the methods of Supervisor at the end of this file).
//
// Nothing of it runs on the goroutine of Run. What is asked is answered in the goroutine of the
// caller, with what runs read at once (detectSnapshot); a treatment stored is applied as any change
// of the settings, by Run, and waited for (Request). Its own goroutines: the worker of the probes,
// one at a time (diagnosis.current), and the search for a mask, one at a time (suggestScan), with
// that of its names and one a public list of them.
//
// The locks: that of the probes (diagnosis.access) and suggestAccess, within which the search
// reserves the destination with the lock of the probes; none is held with the lock of the status.
// The settings file has a lock of its own (uci.Edit).
type detectorRuntime struct {
	options *Options
	host    detectorHost
	// diag is the state of the probes
	diag diagnosis
	// suggestAccess guards the one on-demand white-SNI scan (cure.go)
	suggestAccess sync.Mutex
	suggest       *suggestScan
}

// detectorHost is what the detector uses of the supervisor, from any goroutine.
type detectorHost interface {
	log(level string, message ...any)
	// survive is deferred by the worker of the probes
	survive(what string, answer func())
	// routes are the ways to the host of a public list of names
	routes(proxies int, first string, host string) ([]subscription.Route, Instance, bool)
	detectSnapshot() detectSnapshot
	// Request applies the settings a treatment was written into
	Request(ctx context.Context) Result
}

func newDetectorRuntime(options *Options, host detectorHost) *detectorRuntime {
	return &detectorRuntime{options: options, host: host}
}

// detectSnapshot is what the detector reads of what runs.
type detectSnapshot struct {
	instance Instance
	servers  []detect.Server
	epoch    uint64
	// stable is the identity, way and cure of each server by tag, for the report
	stable map[string]detect.Identity
	// built is the same of the configuration built last while nothing runs (clear_cure)
	built map[string]detect.Identity
	// staleCures counts the stored treatments that name no live server
	staleCures int
	// maskLists are the public lists of names a mask search downloads, none when off
	maskLists []string
	// checkLinks are the check URLs of the settings (ruleSet.links)
	checkLinks []string
}

// serversOf are the proxies of the configuration that runs, and the stable identity, the way and
// the cure of each by its tag, from the plan's tags and the cure store; the identity is set on the
// servers too, so a probe carries it.
func serversOf(current *running) ([]detect.Server, map[string]detect.Identity) {
	servers := engine.ServersOf(current.result.Config)
	stable := make(map[string]detect.Identity, len(servers))
	// the live tag of a server reached directly, by its stable identity: the relay of a detour
	direct := make(map[string]string, len(servers))
	for index := range servers {
		tagOf := current.result.Tags.Outbounds[servers[index].Tag]
		if tagOf.Via == "" && tagOf.StableHash != "" {
			direct[tagOf.StableHash] = servers[index].Tag
		}
	}
	for index := range servers {
		tagOf := current.result.Tags.Outbounds[servers[index].Tag]
		servers[index].StableHash = tagOf.StableHash
		identity := detect.Identity{Hash: tagOf.StableHash, Before: tagOf.BeforeHash, Via: tagOf.Via, Source: tagOf.Source}
		if source := current.settings.Source(tagOf.Via); source != nil && source.Type == "interface" {
			// an interface gives the server its own socket: a mask works through it
			identity.ViaInterface = true
		}
		if cure := current.settings.Cure(tagOf.StableHash, tagOf.Via); cure != nil {
			identity.Cure = &detect.Cure{Kind: cure.Kind, SNI: cure.SNI, Through: cure.Through}
			if cure.Relay != "" {
				identity.Cure.Relay = direct[cure.Relay]
			}
		}
		stable[servers[index].Tag] = identity
	}
	return servers, stable
}

func findServer(servers []detect.Server, tag string) (detect.Server, bool) {
	index := slices.IndexFunc(servers, func(server detect.Server) bool { return server.Tag == tag })
	if index < 0 {
		return detect.Server{}, false
	}
	return servers[index], true
}

// report tells what the block detector knows of the servers of the running sing-box: what the
// traffic shows, a recent probe over it, read in process. It may be called from any goroutine. A
// server with nothing to say has no entry.
func (r *detectorRuntime) report() detect.Report {
	report := detect.Report{Verdicts: map[string]detect.Verdict{}, Servers: map[string]detect.Identity{}, Queued: []string{}, NoProbe: []string{}}
	snapshot := r.host.detectSnapshot()
	if snapshot.instance == nil {
		return report
	}
	// every live server's stable id, way and cure: the page joins a tag to its id here and shows a
	// treatment badge even for a server with no verdict
	for tag, identity := range snapshot.stable {
		report.Servers[tag] = identity
	}
	report.StaleCures = snapshot.staleCures
	passive := r.passiveVerdicts(snapshot)
	now := time.Now()
	d := &r.diag
	d.access.Lock()
	report.Probing = d.current
	report.Queued = append(report.Queued, d.queue...)
	active := make(map[string]activeVerdict, len(d.active))
	for tag, found := range d.active {
		active[tag] = found
	}
	d.access.Unlock()
	answered := answeredSince(snapshot.instance, active)
	for _, server := range snapshot.servers {
		if server.Kind == detect.KindNone {
			report.NoProbe = append(report.NoProbe, server.Tag)
		}
		verdict, known := passive[server.Tag]
		if found, has := active[server.Tag]; has && found.hash == server.Hash && found.holds(verdict, now) && !answered[server.Tag] {
			verdict, known = found.verdict, true
			verdict.Age = int64(now.Sub(found.at) / time.Second)
			if verdict.Block == detect.BlockFreeze {
				// the engine may have gone over to another hello since, or back to that of the link
				verdict.Notes = detect.FreezeNotes(verdict.Notes, detect.HelloOf(server, snapshot.instance.DetectOutcome))
			}
		}
		if known && (verdict.Block != detect.BlockUnknown || len(verdict.Notes) > 0) {
			report.Verdicts[server.Tag] = verdict
		}
	}
	return report
}

// passiveVerdicts is what the traffic shows of the servers, read at most every few seconds. The
// map is shared: not to be changed.
func (r *detectorRuntime) passiveVerdicts(snapshot detectSnapshot) map[string]detect.Verdict {
	now := time.Now()
	d := &r.diag
	d.access.Lock()
	cached, fresh := d.passive, d.passive != nil && d.passiveEpoch == snapshot.epoch && now.Sub(d.passiveAt) < passiveCacheFor
	d.access.Unlock()
	if fresh {
		return cached
	}
	flows, err := snapshot.instance.DetectFlows()
	if err != nil {
		return nil
	}
	open, err := snapshot.instance.Connections()
	if err != nil {
		return nil
	}
	tags := make([]string, len(snapshot.servers))
	for index, server := range snapshot.servers {
		tags[index] = server.Tag
	}
	verdicts := detect.Classify(snapshot.servers, detect.Signals{
		Flows:    flows,
		Open:     open,
		Outcome:  snapshot.instance.DetectOutcome,
		Failure:  r.options.Engine.URLTestFailure,
		Download: r.options.Engine.DownloadResult,
		Delays:   r.options.Engine.Delays(tags),
		Started:  snapshot.instance.StartedAt(),
		Now:      now,
	}, detect.DefaultPolicy)
	d.access.Lock()
	d.passive, d.passiveAt, d.passiveEpoch = verdicts, now, snapshot.epoch
	d.access.Unlock()
	return verdicts
}

// testEnded is told of a test somebody asked for: the next report reads anew what the traffic shows,
// whose verdicts go by the results of the tests. The page asks for the report right after the test.
func (r *detectorRuntime) testEnded() {
	r.diag.access.Lock()
	r.diag.passiveAt = time.Time{}
	r.diag.access.Unlock()
}

// force asks for a probe of a server: it starts now or waits its turn, and its verdict comes in a
// later report. cancel empties the queue instead, the probe that runs goes on: its burst is
// out already. It answers at once and may be called from any goroutine.
func (r *detectorRuntime) force(tag string, cancel bool) detect.ForceAnswer {
	return r.forceWith(tag, cancel, false)
}

// recheckDelay is how long a recheck waits past the interval of its destination, for the probe
// that holds the interval to have ended (detect.Budget bounds it; the interval is longer).
const recheckDelay = time.Second

// recheck asks for a probe of a server whose treatment was just set or removed (setCure,
// clearCure): the verdict the page shows is of the outbound it had, whose hash is gone, and
// without a probe it stands until traffic through the server tells otherwise (the passive
// verdict), which may never come for a server a selector does not use. After a probe of its
// destination that sent no burst (a hello drop, a path block, a refusal), there is nothing for this
// one to measure: it runs now. After a burst it waits for the interval, on a timer.
func (r *detectorRuntime) recheck(tag string) detect.ForceAnswer {
	answer := r.forceWith(tag, false, true)
	if answer.State == detect.ForceThrottled && answer.RetryAfter > 0 {
		r.recheckIn(tag, time.Duration(answer.RetryAfter)*time.Second)
	}
	return answer
}

// recheckIn asks for the recheck of a server again after a wait (the rest of an interval).
func (r *detectorRuntime) recheckIn(tag string, wait time.Duration) {
	time.AfterFunc(wait+recheckDelay, func() {
		defer r.host.survive("the recheck of a server", nil)
		r.forceWith(tag, false, true)
	})
}

// forceWith is force; with recheck (recheck), a destination whose last probe sent no burst is not
// held back by the interval, and a server a probe runs on now is queued after it: that probe is
// of the outbound it had.
func (r *detectorRuntime) forceWith(tag string, cancel bool, recheck bool) detect.ForceAnswer {
	d := &r.diag
	if cancel {
		d.access.Lock()
		d.queue = nil
		d.access.Unlock()
		return detect.ForceAnswer{State: detect.ForceCanceled}
	}
	snapshot := r.host.detectSnapshot()
	if snapshot.instance == nil {
		return detect.ForceAnswer{State: detect.ForceNotRunning}
	}
	server, found := findServer(snapshot.servers, tag)
	if !found || server.Kind == detect.KindNone {
		return detect.ForceAnswer{State: detect.ForceUnknown}
	}
	now := time.Now()
	d.access.Lock()
	defer d.access.Unlock()
	switch {
	case d.current == tag && recheck:
		d.markRecheck(tag)
		if !slices.Contains(d.queue, tag) {
			d.queue = append(d.queue, tag)
		}
		return detect.ForceAnswer{State: detect.ForceQueued}
	case d.current == tag:
		return detect.ForceAnswer{State: detect.ForceRunning}
	case slices.Contains(d.queue, tag):
		if recheck {
			d.markRecheck(tag)
		}
		return detect.ForceAnswer{State: detect.ForceQueued}
	}
	if left := d.throttled(server.Destination, now); left > 0 && !(recheck && d.quiet[server.Destination]) {
		return detect.ForceAnswer{State: detect.ForceThrottled, RetryAfter: secondsUp(left)}
	}
	if d.current != "" {
		// of one destination one probe runs in an interval: the other would be passed over in the
		// queue without a word (nextDiagnosis)
		if slices.ContainsFunc(d.queue, func(queued string) bool {
			other, known := findServer(snapshot.servers, queued)
			return known && other.Destination == server.Destination
		}) {
			return detect.ForceAnswer{State: detect.ForceThrottled, RetryAfter: secondsUp(DiagnoseMinInterval)}
		}
		if len(d.queue) >= diagnoseQueueLimit {
			return detect.ForceAnswer{State: detect.ForceThrottled, RetryAfter: secondsUp(DiagnoseMinInterval)}
		}
		if recheck {
			d.markRecheck(tag)
		}
		d.queue = append(d.queue, tag)
		return detect.ForceAnswer{State: detect.ForceQueued}
	}
	d.begin(tag, server.Destination, now)
	go r.diagnoseWorker(tag)
	return detect.ForceAnswer{State: detect.ForceStarted}
}

// markRecheck marks a server of the queue as asked for by a recheck. The caller holds the lock.
func (d *diagnosis) markRecheck(tag string) {
	if d.rechecks == nil {
		d.rechecks = make(map[string]bool)
	}
	d.rechecks[tag] = true
}

// throttled is how long a destination has to wait for its next probe. The caller holds the lock.
func (d *diagnosis) throttled(destination string, now time.Time) time.Duration {
	last, found := d.lastByDestination[destination]
	if !found {
		return 0
	}
	return DiagnoseMinInterval - now.Sub(last)
}

// begin makes a server the one a probe runs on. The caller holds the lock.
func (d *diagnosis) begin(tag string, destination string, now time.Time) {
	d.current = tag
	for known, last := range d.lastByDestination {
		if now.Sub(last) >= DiagnoseMinInterval {
			delete(d.lastByDestination, known)
		}
	}
	if d.lastByDestination == nil {
		d.lastByDestination = make(map[string]time.Time)
	}
	d.lastByDestination[destination] = now
}

func secondsUp(wait time.Duration) int {
	return int((wait + time.Second - 1) / time.Second)
}

// diagnoseWorker probes a server and then those in the queue, one at a time, and ends with the
// queue. A probe holds no lock and nothing of Run's.
func (r *detectorRuntime) diagnoseWorker(tag string) {
	defer r.host.survive("the probe of a server", func() {
		d := &r.diag
		d.access.Lock()
		d.current, d.queue = "", nil
		d.access.Unlock()
	})
	for tag != "" {
		r.diagnoseServer(tag)
		tag = r.nextDiagnosis()
	}
}

// nextDiagnosis takes the next server of the queue that can be probed now; "" ends the worker. A
// destination another server of the queue has just been probed at is passed over: its probe would
// measure the one before. Nothing stays queued when nothing runs.
func (r *detectorRuntime) nextDiagnosis() string {
	snapshot := r.host.detectSnapshot()
	now := time.Now()
	d := &r.diag
	d.access.Lock()
	defer d.access.Unlock()
	d.current = ""
	if snapshot.instance == nil {
		d.queue = nil
		return ""
	}
	for len(d.queue) > 0 {
		tag := d.queue[0]
		d.queue = d.queue[1:]
		recheck := d.rechecks[tag]
		delete(d.rechecks, tag)
		server, found := findServer(snapshot.servers, tag)
		if !found || server.Kind == detect.KindNone {
			continue
		}
		if left := d.throttled(server.Destination, now); left > 0 && !(recheck && d.quiet[server.Destination]) {
			if recheck {
				// after a burst: the recheck comes when the interval is over
				r.recheckIn(tag, left)
			}
			continue
		}
		d.begin(tag, server.Destination, now)
		return tag
	}
	d.queue, d.rechecks = nil, nil
	return ""
}

// diagnoseServer runs the probe of a server, and the test of the engine after it when its delay says
// something else (testAfterProbe): verdict and number are then told together. What it found of an
// instance or an outbound that is no longer there is dropped: a tag may name another server by then.
func (r *detectorRuntime) diagnoseServer(tag string) {
	snapshot := r.host.detectSnapshot()
	server, found := findServer(snapshot.servers, tag)
	if snapshot.instance == nil || !found {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), detect.Budget)
	defer cancel()
	relays, others := r.relaysFor(server, snapshot)
	verdict := detect.Run(ctx, snapshot.instance.Prober(), server, detect.RunOptions{Hello: detect.HelloOf(server, snapshot.instance.DetectOutcome),
		Relays: relays, Others: others, CutMask: model.HelloCutMask})
	d := &r.diag
	d.access.Lock()
	if d.quiet == nil {
		d.quiet = make(map[string]bool)
	}
	d.quiet[server.Destination] = !verdict.Burst
	d.access.Unlock()
	verdict.Test = r.testAfterProbe(snapshot, server, verdict, time.Now())
	latest := r.host.detectSnapshot()
	current, found := findServer(latest.servers, tag)
	if latest.instance != snapshot.instance || !found || current.Hash != server.Hash {
		return
	}
	now := time.Now()
	d.access.Lock()
	for known, old := range d.active {
		if now.Sub(old.at) >= activeVerdictTTL {
			delete(d.active, known)
		}
	}
	if d.active == nil {
		d.active = make(map[string]activeVerdict)
	}
	d.active[tag] = activeVerdict{verdict: verdict, at: now, hash: server.Hash}
	d.access.Unlock()
	r.host.log("info", diagnosisLine(tag, verdict))
}

// diagnosisLine is what the log tells of a finished probe, and of the test after it: a weak verdict may
// stay hidden under what the traffic shows, and this is then the only trace of what it found. Why and
// the notes hold no address (detect.Verdict).
func diagnosisLine(tag string, verdict detect.Verdict) string {
	line := "diagnosis of server " + tag + ": " + string(verdict.Block)
	if len(verdict.Notes) > 0 {
		line += " (" + strings.Join(verdict.Notes, ", ") + ")"
	}
	line += ": " + verdict.Why
	if test := verdict.Test; test != nil {
		line += "; the server check after it: " + strings.ReplaceAll(test.Result, "_", " ")
		if test.Delay > 0 {
			line += ", " + strconv.Itoa(test.Delay) + " ms"
		}
	}
	return line
}

// relaysFor are the servers a probe may ask through: a probe or the traffic found them working, or
// their URL test passed. others are those it may ask whether anything gets out of the router.
func (r *detectorRuntime) relaysFor(server detect.Server, snapshot detectSnapshot) (relays []detect.Server, others []detect.Server) {
	passive := r.passiveVerdicts(snapshot)
	tags := make([]string, len(snapshot.servers))
	for index, candidate := range snapshot.servers {
		tags[index] = candidate.Tag
	}
	delays := r.options.Engine.Delays(tags)
	now := time.Now()
	probed := make(map[string]bool)
	d := &r.diag
	d.access.Lock()
	for tag, found := range d.active {
		probed[tag] = found.verdict.Block == detect.BlockNone && now.Sub(found.at) < activeVerdictTTL
	}
	d.access.Unlock()
	works := func(candidate detect.Server) bool {
		return probed[candidate.Tag] || passive[candidate.Tag].Block == detect.BlockNone || delays[candidate.Tag] > 0
	}
	return detect.RelayCandidates(server, snapshot.servers, works), detect.OtherServers(server, snapshot.servers, works)
}

// The detector as the supervisor has it: what it reads of what runs, then what is asked from any
// goroutine (the page).

func (s *Supervisor) detectSnapshot() detectSnapshot {
	s.statusAccess.Lock()
	defer s.statusAccess.Unlock()
	snapshot := detectSnapshot{instance: s.live, servers: s.liveServers, epoch: s.liveEpoch, stable: s.liveStable, built: s.builtStable,
		staleCures: s.liveStaleCures, maskLists: s.liveMaskLists}
	if s.liveRules != nil {
		snapshot.checkLinks = s.liveRules.links
	}
	return snapshot
}

// Detect tells what the block detector knows of the servers of the running sing-box. It may be
// called from any goroutine.
func (s *Supervisor) Detect() detect.Report {
	return s.detector.report()
}

// ForceDetect asks for a probe of a server, or with cancel empties the queue of those asked for. It
// answers at once and may be called from any goroutine.
func (s *Supervisor) ForceDetect(tag string, cancel bool) detect.ForceAnswer {
	return s.detector.force(tag, cancel)
}

// SetCure stores a treatment for the server a tag names and applies it (detectorRuntime.setCure).
func (s *Supervisor) SetCure(ctx context.Context, tag, kind, sni, wantHash, through string) CureResult {
	return s.detector.setCure(ctx, tag, kind, sni, wantHash, through)
}

// ClearCure removes the treatment of the server a tag names and applies the change.
func (s *Supervisor) ClearCure(ctx context.Context, tag string) CureResult {
	return s.detector.clearCure(ctx, tag)
}

// DropStaleCures removes the stored treatments that name no live server, and applies the change.
func (s *Supervisor) DropStaleCures(ctx context.Context) CureResult {
	return s.detector.dropStaleCures(ctx)
}

// SuggestMask looks for a whitelisted SNI that lifts a limit on a server (detectorRuntime.suggestMask).
func (s *Supervisor) SuggestMask(ctx context.Context, tag string) SuggestResult {
	return s.detector.suggestMask(ctx, tag)
}
