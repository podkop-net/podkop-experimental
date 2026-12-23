package engine

import (
	"errors"
	"slices"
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
//
// asItIs is the choice of the user that keeps the fingerprints of the servers (tls_cipher_order
// 'aes_first'): without it the link is judged with the one its server connects with on this router
// (HelloInUse).
func CheckLink(text string, asItIs bool) error {
	outbound, content, _, err := decodeLink(text)
	if err != nil {
		return err
	}
	if !asItIs {
		content = HelloInUse(content)
	}
	// never with the setting tor_unrestricted: a link, that of a subscription too, comes from others
	_, err = checkOutbound(content, false)
	if err != nil {
		// the advice is podkop's own words and holds nothing of the link: it is added after the
		// secrets are masked, so that a secret that is also one of its words (a password "full")
		// leaves it whole
		return refused(err, append(outbound.Secrets(), outbound.Unplain()...))
	}
	return nil
}

// refused is a refusal of sing-box for a person: without the secrets, and with podkop's advice.
func refused(err error, secrets []string) error {
	message, advice := refusal(err.Error())
	return notIncluded(message, sharelink.PlainMessage(message, secrets)+advice, advice)
}

// NotIncluded is the refusal of an outbound the build leaves out: nothing is wrong with the server.
type NotIncluded struct {
	// Protocol is the type of the outbound; Full tells that the package podkop-exp-full has it, and
	// otherwise no package of podkop-exp has it for the architecture of this router.
	Protocol string
	Full     bool
	message  string
}

func (e *NotIncluded) Error() string {
	switch {
	case e.message != "":
		return e.message
	case e.Full:
		return e.Protocol + leftOut + adviceFull
	}
	return e.Protocol + leftOut + adviceNowhere
}

// leftOut ends the words of sing-box for an outbound the build leaves out, after its type.
const leftOut = " outbound is not included in this build"

// notIncluded is the error of a message for a person: a NotIncluded when that is what sing-box
// says in its own words (told).
func notIncluded(told string, message string, advice string) error {
	before, found := strings.CutSuffix(told, leftOut)
	if !found {
		return E.New(message)
	}
	// the message of a whole configuration names the outbound first ("initialize outbound[7]: ")
	return &NotIncluded{Protocol: before[strings.LastIndexByte(before, ' ')+1:], Full: advice == adviceFull, message: message}
}

// CheckJSON builds an outbound JSON alone, as CheckLink does a link: without the parts of it that
// name something of the configuration around it (its detour, its DNS server), which is not there,
// with a stand-in for each outbound a group chooses from, and with the values the user wrote left
// out of the message, but for those that are words of sing-box (plainKeys). torUnrestricted is the
// setting tor_unrestricted, as of CheckOutbound: a Tor outbound it permits is no worse for being
// checked alone.
func CheckJSON(outbound []byte, torUnrestricted bool) error {
	var fields map[string]json.RawMessage
	err := json.Unmarshal(outbound, &fields)
	if err != nil {
		return E.New("it is not a JSON object")
	}
	delete(fields, "detour")
	delete(fields, "domain_resolver")
	content, err := json.Marshal(fields)
	if err != nil {
		return E.New("it is not a JSON object")
	}
	_, err = checkOutbound(append(content, standIns(fields)...), torUnrestricted)
	var restricted *TorNotPermitted
	if errors.As(err, &restricted) {
		return restricted
	}
	if err != nil {
		return refused(err, Values(outbound))
	}
	return nil
}

// standIns are direct outbounds by the names of those a group (selector, urltest) chooses from, to
// follow it in a list: sing-box builds no group whose outbounds are not there ("dependency[a] not
// found for outbound[b]"), and that is no fault of the group. Whether the configuration has them is
// for the plan to see (builder.lostWays).
func standIns(group map[string]json.RawMessage) []byte {
	var own string
	_ = json.Unmarshal(group["tag"], &own)
	seen := map[string]bool{"": true, own: true}
	var list []byte
	for _, key := range []string{"outbounds", "fallbacks"} {
		var names []string
		_ = json.Unmarshal(group[key], &names)
		for _, name := range names {
			if seen[name] {
				continue
			}
			seen[name] = true
			if outbound, err := json.Marshal(map[string]string{"type": "direct", "tag": name}); err == nil {
				list = append(append(list, ','), outbound...)
			}
		}
	}
	return list
}

// Plain is a message of sing-box on one line, without the values (Values).
func Plain(message string, values []string) string {
	return sharelink.PlainMessage(message, values)
}

// plainKeys are the keys of an outbound whose values are words of sing-box, which a message has to
// name to be of use ("unknown outbound type: brook").
var plainKeys = map[string]bool{"type": true, "method": true, "network": true, "version": true, "security": true, "flow": true, "fingerprint": true,
	"congestion_control": true, "protocol": true, "alpn": true, "packet_encoding": true, "udp_relay_mode": true, "min_version": true, "max_version": true}

// Values are the texts an outbound JSON holds that a message must not repeat: all but the words of
// sing-box and what is too short to be told from a word. The longest first, so that one that is a
// part of another does not leave the rest of it.
func Values(outbound []byte) []string {
	var parsed any
	if json.Unmarshal(outbound, &parsed) != nil {
		return nil
	}
	var values []string
	var walk func(key string, value any)
	walk = func(key string, value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				walk(key, item)
			}
		case []any:
			for _, item := range value {
				walk(key, item)
			}
		case string:
			if len(value) >= 4 && !plainKeys[key] {
				values = append(values, value)
			}
		}
	}
	walk("", parsed)
	slices.SortFunc(values, func(left, right string) int { return len(right) - len(left) })
	return values
}

// The advice podkop gives for an outbound its build leaves out.
const (
	adviceFull    = ": podkop-exp-full has it"
	adviceNowhere = ": no podkop-exp package has it for this router's architecture"
)

// naiveLeftOut is how sing-box tells that it has no naive outbound, in the slim build (without the
// tag of the build) and in one without cronet (include/podkop_full_stub.go and
// naive_outbound_stub.go of podkop-engine).
const naiveLeftOut = "naive" + leftOut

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
	return notIncluded(message, message+advice, advice)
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
