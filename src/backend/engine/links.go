package engine

import (
	"strings"

	"github.com/sagernet/sing-box/common/sharelink"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
)

// A proxy link of the settings becomes an outbound the way the command "sing-box tools
// decode-link" makes it: decoded by common/sharelink, and built by sing-box with the
// configuration it goes into. A link this sing-box cannot use is refused with its reason
// before the configuration runs.

// DecodeLink returns the outbound of a link as a JSON object and the warnings about what
// the link asks for and the outbound cannot do. The text is what the settings hold: one
// link, with white space and empty lines around it allowed. The messages do not repeat
// the link, which is a secret.
//
// The outbound is not built here: the check of the whole configuration builds it, one
// build for all the links instead of one a link and a plan, and
// CheckLink names the link of a configuration that sing-box refused.
func DecodeLink(text string) ([]byte, []string, error) {
	_, content, warnings, err := decodeLink(text)
	if err != nil {
		return nil, nil, err
	}
	var lines []string
	for _, warning := range warnings {
		lines = append(lines, sharelink.OneLine(warning))
	}
	return content, lines, nil
}

// CheckLink builds the outbound of a link alone, as the only one of a configuration: the
// error tells why this sing-box cannot use the link, for a person: without what the link keeps
// secret, and with podkop's advice in place of the engine's about its own packages (refusal).
func CheckLink(text string) error {
	outbound, content, _, err := decodeLink(text)
	if err != nil {
		return err
	}
	// never with the setting tor_unrestricted: a link, that of a subscription too, comes from others
	_, err = checkOutbound(content, false)
	if err != nil {
		// the advice is podkop's own words and holds nothing of the link: it is added after the
		// secrets are masked, so that a secret that is also one of its words (a password "full")
		// leaves it whole
		message, advice := refusal(err.Error())
		return E.New(sharelink.PlainMessage(message, append(outbound.Secrets(), outbound.Unplain()...)) + advice)
	}
	return nil
}

// The advice podkop gives for an outbound its build leaves out.
const (
	adviceFull    = ": podkop-exp-full has it"
	adviceNowhere = ": no podkop-exp package has it for this router's architecture"
)

// naiveLeftOut is how sing-box tells that it has no naive outbound, in the slim build (without the
// tag of the build) and in one without cronet (include/podkop_full_stub.go and
// naive_outbound_stub.go of podkop-engine).
const naiveLeftOut = "naive outbound is not included in this build"

// refusal parts the reason sing-box gives for an outbound it cannot build from its advice to
// install its own packages or to build it again, which are not those of podkop, and gives
// podkop's advice in its place: an outbound the package podkop-exp leaves out (the engine's
// advice names podkop-engine-full, its own package with them, and its build tag) is in
// podkop-exp-full, but for naive where that package has no cronet (naiveInFull).
func refusal(text string) (message string, advice string) {
	return refusalOf(text, naiveInFull)
}

// refusalOf is refusal on a router whose podkop-exp-full has naive or not.
func refusalOf(text string, naiveInFull bool) (string, string) {
	message, _, slim := strings.Cut(text, ", install podkop-engine-full")
	if slim {
		message = strings.TrimSuffix(message, " (podkop_slim)")
	} else {
		message, _, _ = strings.Cut(text, ", rebuild with")
	}
	// the message of a whole configuration names the outbound first ("initialize outbound[7]: ")
	naive := message == naiveLeftOut || strings.HasSuffix(message, ": "+naiveLeftOut)
	switch {
	case naive && !naiveInFull:
		return message, adviceNowhere
	case slim:
		return message, adviceFull
	}
	return message, ""
}

// worded is an error of sing-box with podkop's advice in place of the engine's (refusal), the
// error itself when there is no advice to change.
func worded(err error) error {
	if err == nil {
		return nil
	}
	message, advice := refusal(err.Error())
	if message+advice == err.Error() {
		return err
	}
	return E.New(message + advice)
}

func decodeLink(text string) (*sharelink.Outbound, []byte, []string, error) {
	var link string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			continue
		}
		if link != "" {
			return nil, nil, nil, E.New("more than one link")
		}
		link = line
	}
	if link == "" {
		return nil, nil, nil, E.New("no link")
	}
	outbound, warnings, err := sharelink.Decode(link)
	if err != nil {
		return nil, nil, nil, E.New(sharelink.PlainMessage(err.Error(), nil))
	}
	content, err := json.Marshal(outbound)
	if err != nil {
		return nil, nil, nil, E.Cause(err, "encode the outbound")
	}
	return outbound, content, warnings, nil
}
