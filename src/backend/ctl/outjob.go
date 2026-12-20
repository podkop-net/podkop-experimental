package ctl

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
)

// The tests of the outbounds of a global check run in the backend, as a job (outbound_check_start,
// outbound_check_state): the program of the check takes what has ended by its deadline and tells
// the rest as not tested in time, and their tests go on in the backend after the program has
// ended, for the page to fill in (and for sing-box's history of delays, which the dashboard shows).

// The waits of a job; variables, so that the tests wait less.
var (
	// backgroundBudget is the most the tests of a job take: what one test waits by its own waits,
	// a round of its URL test with the slack of the answer (groupWaitMax, answerSlack), then the read
	// of what it goes through and that tested with two check URLs (outboundWait each).
	backgroundBudget = groupWaitMax + answerSlack + 3*outboundWait
	// jobKept is how long a job is kept after its start, for a page that asks after the report.
	jobKept = backgroundBudget + 2*time.Minute
	// jobPoll is how often the program of the check asks how the job goes.
	jobPoll = 250 * time.Millisecond
)

// jobsMost bounds the jobs kept.
const jobsMost = 8

// outboundJob is a run of the tests in the backend.
type outboundJob struct {
	run     *outboundRun
	started time.Time
}

var outboundJobs = struct {
	sync.Mutex
	byID map[string]*outboundJob
}{byID: map[string]*outboundJob{}}

// outboundCheck is what outbound_check_start and outbound_check_state answer: the job, how long
// it may still take, and what its tests have come to (outboundState).
type outboundCheck struct {
	ID     string `json:"id"`
	LeftMS int64  `json:"left_ms"`
	outboundState
}

func checkOf(id string, job *outboundJob) outboundCheck {
	return outboundCheck{ID: id, LeftMS: max(time.Until(job.run.deadline).Milliseconds(), 0), outboundState: job.run.state()}
}

// inBackend tells whether the call runs inside the backend, where the jobs are kept: a program
// started from a shell runs a command the backend answers itself in a process of its own.
func (c *Call) inBackend() bool {
	_, direct := c.client.(api.Direct)
	return direct
}

// fromBackend is the answer of the backend to this command, for a program that is not the
// backend (podkop outbound_check_state from a shell).
func (c *Call) fromBackend() (any, error) {
	result, err := c.client.Run(c.Name, c.Arguments, stateWaitOfRun)
	if err != nil {
		return nil, err
	}
	if result.Code != 0 {
		return nil, errors.New(strings.TrimSpace(result.Stderr))
	}
	return json.RawMessage(strings.TrimSpace(result.Stdout)), nil
}

// startOutboundCheck starts the tests of the outbounds of the settings in the backend and
// answers at once.
func (c *Call) startOutboundCheck() (any, error) {
	if !c.inBackend() {
		return c.fromBackend()
	}
	if !c.running() {
		return nil, errors.New("sing-box does not run")
	}
	config := c.config()
	caller := &clashCaller{client: c.client}
	run := startOutbounds(caller, config, c.links(caller), time.Now().Add(backgroundBudget), true)
	var random [6]byte
	_, _ = rand.Read(random[:])
	id := hex.EncodeToString(random[:])
	job := &outboundJob{run: run, started: time.Now()}
	outboundJobs.Lock()
	defer outboundJobs.Unlock()
	for known, kept := range outboundJobs.byID {
		if time.Since(kept.started) > jobKept {
			delete(outboundJobs.byID, known)
		}
	}
	for len(outboundJobs.byID) >= jobsMost {
		var oldest string
		for known, kept := range outboundJobs.byID {
			if oldest == "" || kept.started.Before(outboundJobs.byID[oldest].started) {
				oldest = known
			}
		}
		delete(outboundJobs.byID, oldest)
	}
	outboundJobs.byID[id] = job
	return checkOf(id, job), nil
}

// outboundCheckState tells how the tests started by outbound_check_start go.
func (c *Call) outboundCheckState() (any, error) {
	id := c.argument(0)
	if id == "" {
		return nil, errUsage
	}
	if !c.inBackend() {
		return c.fromBackend()
	}
	outboundJobs.Lock()
	job := outboundJobs.byID[id]
	outboundJobs.Unlock()
	if job == nil {
		return nil, errors.New("no such check (it ended more than " + strconv.Itoa(int(jobKept/time.Minute)) + " minutes ago, or the backend has restarted)")
	}
	return checkOf(id, job), nil
}

// outboundsBy are the lines of the outbounds for the global check, by deadline: the tests run
// as a job of the backend, and those that have not ended by then are told as not tested in time,
// with the line that names the job. Without a backend that runs them (one older than this
// program), the program tests them itself, cut at the deadline (outboundLinesBy).
func (c *Call) outboundsBy(config *model.Config, deadline time.Time) []string {
	ask := func(command string, params ...string) (outboundCheck, bool) {
		var check outboundCheck
		result, err := c.client.Run(command, params, max(min(stateWaitOfRun, time.Until(deadline)), time.Second))
		if err != nil || result.Code != 0 || json.Unmarshal([]byte(result.Stdout), &check) != nil {
			return check, false
		}
		return check, true
	}
	check, started := ask("outbound_check_start")
	if !started {
		caller := &clashCaller{client: c.client}
		return outboundLinesBy(caller, config, c.links(caller), deadline)
	}
	for !check.Done && time.Until(deadline) > 0 {
		time.Sleep(min(jobPoll, time.Until(deadline)))
		if next, asked := ask("outbound_check_state", check.ID); asked {
			check = next
		}
	}
	return outboundReport(check)
}

// stateWaitOfRun is how long the program waits for an answer of the job.
const stateWaitOfRun = 3 * time.Second

// outboundReport are the lines of a job as the report shows them at its deadline.
func outboundReport(check outboundCheck) []string {
	if !check.Planned {
		return []string{"⏳ The outbounds were not tested in time: the Clash API of podkop has not told them yet; their tests go on in the background (podkop outbound_check_state " + check.ID + ")"}
	}
	lines := check.Lines
	if check.Pending > 0 {
		lines = append(lines, "⏳ "+strconv.Itoa(check.Pending)+" of "+strconv.Itoa(len(check.Items))+" not tested in time: their tests go on in the background (podkop outbound_check_state "+check.ID+")")
	}
	return lines
}
