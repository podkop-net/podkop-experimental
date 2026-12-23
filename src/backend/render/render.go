// Package render writes what a start of the backend needs before sing-box runs: the
// sing-box configuration and the rule-set files, made of the backend's UCI file. It has
// no effect besides those files.
package render

import (
	"bytes"
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/plan"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// Request says what to read and where to write.
type Request struct {
	// UCIPath is the settings file, /etc/config/podkop on a router.
	UCIPath string
	// Facts are what is known of the router besides the settings.
	Facts plan.Facts
	// OutputPath is where the configuration goes.
	OutputPath string
	// RuleSetDir is where the rule-set files go; the backend's usual place when empty.
	RuleSetDir string
	// Root is put before every path that is read or written, the settings file excepted:
	// a test and a comparison run keep the files of a case under a directory while the
	// configuration names the paths of a router.
	Root string
	// SkipCheck leaves out the building of the result by sing-box.
	SkipCheck bool
}

// Outcome is what was done.
type Outcome struct {
	// ConfigPath is the configuration file, with Root.
	ConfigPath string
	// Changed tells whether the configuration differs from the one that was there.
	Changed bool
	// Warnings are for the log.
	Warnings []string
}

// Run reads the settings, builds the configuration, stores the rule-set files, checks the
// configuration with sing-box and stores it. A configuration that does not pass the check
// is not stored: the one in place stays.
func Run(request Request) (*Outcome, error) {
	content, err := os.ReadFile(request.UCIPath)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	parsed, err := uci.Parse(content)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	config, err := model.Load(parsed)
	if err != nil {
		return nil, E.Cause(err, "read the settings")
	}
	outputPath := request.OutputPath
	if outputPath == "" {
		return nil, E.New("no path for the configuration")
	}
	rooted := func(path string) string {
		if request.Root == "" {
			return path
		}
		return filepath.Join(request.Root, path)
	}
	result, err := plan.Build(config, request.Facts, plan.Options{
		RuleSetDir:    request.RuleSetDir,
		ReadFile:      func(path string) ([]byte, error) { return os.ReadFile(rooted(path)) },
		CheckList:     engine.CheckRuleSet,
		DecodeLink:    engine.DecodeLink,
		TorRestricted: engine.TorRestricted,
	})
	if err != nil {
		return nil, err
	}
	outcome := &Outcome{ConfigPath: rooted(outputPath), Warnings: result.Warnings}
	for _, path := range result.FileOrder {
		err = WriteFile(rooted(path), result.Files[path])
		if err != nil {
			return nil, E.Cause(err, "write the rule-set")
		}
	}
	if !request.SkipCheck {
		checked := result.Config
		if request.Root != "" {
			// the files of this run are under the root, the configuration names them
			// where a router has them
			again, err := plan.Build(config, request.Facts, plan.Options{
				RuleSetDir:    rooted(cmp.Or(request.RuleSetDir, plan.DefaultRuleSetDir)),
				ReadFile:      func(path string) ([]byte, error) { return os.ReadFile(rooted(path)) },
				CheckList:     engine.CheckRuleSet,
				LocalPath:     rooted,
				DecodeLink:    engine.DecodeLink,
				TorRestricted: engine.TorRestricted,
			})
			if err != nil {
				return nil, err
			}
			checked = again.Config
		}
		notes, err := Check(checked, result.Links)
		if err != nil {
			return nil, err
		}
		for _, note := range notes {
			outcome.Warnings = append(outcome.Warnings, note)
		}
	}
	current, err := os.ReadFile(outcome.ConfigPath)
	if err == nil && bytes.Equal(current, result.Config) {
		return outcome, nil
	}
	err = WriteFile(outcome.ConfigPath, result.Config)
	if err != nil {
		return nil, E.Cause(err, "write the configuration")
	}
	outcome.Changed = true
	return outcome, nil
}

// Refused is the error of a configuration sing-box refuses because of servers in it: without them
// it may take the rest. Its text is that of the first of them.
type Refused struct {
	Servers []RefusedServer
}

// RefusedServer is a server sing-box refuses.
type RefusedServer struct {
	// Use is its outbound in the configuration.
	Use plan.Link
	// Err is why, in the words of sing-box, without what the link or the outbound JSON keeps secret.
	Err error
	// Outbound is the outbound of an outbound JSON as it was checked; nil for a link.
	Outbound []byte
	// Alone tells that sing-box refuses it by itself: in any configuration. Otherwise it is only
	// this one that has no place for it.
	Alone bool
}

func (r *Refused) Error() string {
	first := r.Servers[0]
	if first.Outbound != nil {
		return E.Cause(first.Err, "section ", first.Use.Section, ": cannot use the outbound JSON of ", first.Use.Name).Error()
	}
	return E.Cause(first.Err, "section ", first.Use.Section, ": cannot use the proxy link of ", first.Use.Name).Error()
}

// Check builds a configuration made of the settings as sing-box will run it, the rule-set
// files it names included, and returns what sing-box notes about it (engine.Check). The
// outbounds of the proxy links are built there with the rest, once: only when sing-box refuses
// the configuration are the servers built one by one, to name every one it refuses (Refused), with
// what a link or an outbound JSON keeps secret left out of the message (engine.CheckLink,
// CheckJSON), and with podkop's advice for an outbound the build leaves out, not the engine's about
// its own packages. The links of the subscriptions were built when their lists were taken: they are
// looked at when none of the user's own is refused. The words of sing-box about the whole
// configuration are given when no server is what it refuses.
func Check(config []byte, uses []plan.Link) ([]string, error) {
	notes, err := engine.Check(config)
	if err == nil {
		return notes, nil
	}
	outbounds, torUnrestricted := outboundsOf(config)
	var servers []RefusedServer
	seen := make(map[string]error)
	links := func(ofSubscriptions bool) {
		for _, use := range uses {
			if use.Text == "" || use.Subscription != ofSubscriptions {
				continue
			}
			linkErr, checked := seen[use.Text]
			if !checked {
				linkErr = engine.CheckLink(use.Text, !use.StandIn)
				seen[use.Text] = linkErr
				if linkErr != nil {
					servers = append(servers, RefusedServer{Use: use, Err: linkErr, Alone: true})
				}
			}
		}
	}
	links(false)
	sources := make(map[string]bool)
	for _, use := range uses {
		outbound := outbounds.byTag[use.Tag]
		if use.Text != "" || outbound == nil || sources[use.Source] {
			continue
		}
		if jsonErr := engine.CheckJSON(outbound, torUnrestricted); jsonErr != nil {
			sources[use.Source] = true
			servers = append(servers, RefusedServer{Use: use, Err: jsonErr, Outbound: outbound, Alone: true})
		}
	}
	if len(servers) == 0 {
		links(true)
	}
	if len(servers) == 0 {
		// refused for what is around it: a DNS server its domain_resolver names and that is not there
		if use, reason, found := outbounds.named(err, uses); found {
			refused := RefusedServer{Use: use, Err: reason}
			if use.Text == "" {
				refused.Outbound = outbounds.byTag[use.Tag]
			}
			servers = append(servers, refused)
		}
	}
	if len(servers) == 0 {
		return nil, E.Cause(err, "sing-box does not take the configuration")
	}
	return nil, &Refused{Servers: servers}
}

// outboundList are the outbounds of a configuration: their tags in order, and each by its tag.
type outboundList struct {
	tags  []string
	byTag map[string]json.RawMessage
}

// outboundsOf are those of a configuration, and whether it permits a Tor outbound to start other
// programs (the setting tor_unrestricted): one of them checked alone is checked with it.
func outboundsOf(config []byte) (outboundList, bool) {
	list := outboundList{byTag: make(map[string]json.RawMessage)}
	var document struct {
		Outbounds    []json.RawMessage `json:"outbounds"`
		Experimental struct {
			TorUnrestricted bool `json:"tor_unrestricted"`
		} `json:"experimental"`
	}
	if json.Unmarshal(config, &document) != nil {
		return list, false
	}
	for _, outbound := range document.Outbounds {
		var head struct {
			Tag string `json:"tag"`
		}
		_ = json.Unmarshal(outbound, &head)
		list.tags = append(list.tags, head.Tag)
		list.byTag[head.Tag] = outbound
	}
	return list, document.Experimental.TorUnrestricted
}

// place is how sing-box names an outbound of a configuration it refuses: "outbounds[3].uuid: ..."
// while it reads it, "initialize outbound[3]: ..." while it builds it.
var place = regexp.MustCompile(`^(?:initialize outbound|outbounds)\[(\d+)\](?:: |\.)`)

// named is the server the refusal of a configuration names by its place, and why, without what an
// outbound JSON holds.
func (l outboundList) named(refused error, uses []plan.Link) (plan.Link, error, bool) {
	text := refused.Error()
	match := place.FindStringSubmatchIndex(text)
	if match == nil {
		return plan.Link{}, nil, false
	}
	index, err := strconv.Atoi(text[match[2]:match[3]])
	if err != nil || index >= len(l.tags) {
		return plan.Link{}, nil, false
	}
	tag := l.tags[index]
	for _, use := range uses {
		if use.Tag == tag {
			return use, E.New(engine.Plain(text[match[1]:], engine.Values(l.byTag[tag]))), true
		}
	}
	return plan.Link{}, nil, false
}

// WriteFile puts a file in place whole: written beside it and renamed. A reader, sing-box
// watching a rule-set file among them, sees the old content or the new one.
func WriteFile(path string, content []byte) error {
	err := os.MkdirAll(filepath.Dir(path), 0o755)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = temporary.Write(content)
	if err == nil {
		err = temporary.Chmod(0o600)
	}
	closeErr := temporary.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err != nil {
		os.Remove(temporary.Name())
	}
	return err
}
