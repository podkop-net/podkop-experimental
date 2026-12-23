package supervisor

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend/detect"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
)

// The states of a set_cure / clear_cure / drop_stale_cures call, read by the page.
const (
	CureOK        = "ok"
	CureViaDetour = "via_detour"
	CureUnknown   = "unknown"
	CureInvalid   = "invalid"
	// CureNoTLS: a mask or a split of the hello asked of a server whose handshake is no TLS over TCP
	// (no TLS, or QUIC): there is nothing for it to act on
	CureNoTLS      = "no_tls"
	CureNotRunning = "not_running"
	// CureNoSNI: a mask asked of a server whose TLS sends no host name (addressed by IP with no
	// server_name, or with SNI off): there is no name for the mask to replace (model.SpoofRefused)
	CureNoSNI = "no_sni"
)

// The states of a suggest_mask call.
const (
	SuggestFound      = "found"
	SuggestNone       = "none"
	SuggestNotRunning = "not_running"
	SuggestThrottled  = "throttled"
	// the scan of this server goes on: ask again for its result
	SuggestRunning = "running"
	// a scan of another server goes on: one at a time
	SuggestBusy = "busy"
)

// suggestBudget is how long a whole white-SNI scan may take (the hand-over's value: the first hit
// came in about 1 s on the measured operator, 47 names at 6 at once stay within it when most
// fail fast). The names of the public list go in turn with the built-in ones (feedMasks), so a
// hit of either set comes in the first rounds, as it did there.
const suggestBudget = 35 * time.Second

// suggestWait is how long one suggest_mask call waits for the scan before it answers "running"
// and the page asks again: under the 20 s after which LuCI's rpc.js gives a call up
// (L.env.rpctimeout || 20, read on rodeo, OpenWrt 23.05.5), with 5 s for the round trip.
var suggestWait = 15 * time.Second

// suggestKeep is how long a finished scan's result waits for the page to collect it.
const suggestKeep = time.Minute

// CureResult is the answer of set_cure, clear_cure and drop_stale_cures: a state the page maps to
// a message.
type CureResult struct {
	State string `json:"state"`
}

// SuggestResult is the answer of suggest_mask: the state, and on "found" the name and how many were
// tried, on "throttled" the seconds to wait.
type SuggestResult struct {
	State      string `json:"state"`
	SNI        string `json:"sni,omitempty"`
	Tried      int    `json:"tried,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

// suggestScan is the one white-SNI scan that runs or ran last; detectorRuntime.suggestAccess guards it.
type suggestScan struct {
	tag      string
	running  bool
	done     chan struct{}
	result   SuggestResult
	finished time.Time
}

// setCure stores a treatment for the server a tag names and applies it. It refuses with a state
// when the tag is not a live server (unknown), the kind or sni is wrong (invalid: a mask must be a
// host name other than the server's own; a detour goes through another live server, of any
// source, which itself connects directly and has no detour of its own), or a mask or a detour is
// asked of a server reached through a proxy (via_detour: a mask needs the server's own socket, an
// interface gives one; a detoured server already goes another way), or a hello cut of a server
// reached through any other source (via_detour: the cut needs the server's own dialer). through is the tag of the
// server a detour connects through (the one a pathblock answered through); that server is stored
// by its stable identity, with its source. wantHash, when the page sends it, must still name the
// same server (unknown on a mismatch — the config changed under the page).
func (r *detectorRuntime) setCure(ctx context.Context, tag, kind, sni, wantHash, through string) CureResult {
	snapshot := r.host.detectSnapshot()
	if snapshot.instance == nil {
		return CureResult{State: CureNotRunning}
	}
	identity, ok := snapshot.stable[tag]
	if !ok {
		return CureResult{State: CureUnknown}
	}
	if wantHash != "" && wantHash != identity.Hash {
		return CureResult{State: CureUnknown}
	}
	if !model.ValidCureKind(kind) {
		return CureResult{State: CureInvalid}
	}
	sni = strings.ToLower(strings.TrimSpace(sni))
	cure := model.Cure{Hash: identity.Hash, Via: identity.Via, Kind: kind, SNI: sni}
	if kind != model.CureDetour && through != "" {
		return CureResult{State: CureInvalid}
	}
	if kind == model.CureDetour {
		way, found := snapshot.stable[through]
		switch {
		case sni != "" || !found || way.Source == "" || way.Via != "" || way.Hash == "" || way.Hash == identity.Hash:
			return CureResult{State: CureInvalid}
		case way.Cure != nil && way.Cure.Kind == model.CureDetour:
			// a relay that is itself connected through another server would make a chain
			return CureResult{State: CureInvalid}
		case relayOfOthers(snapshot.stable, tag):
			// so would a relay of another server connected through a third: the build would
			// leave the treatment of the other one off
			return CureResult{State: CureInvalid}
		case identity.Via != "":
			return CureResult{State: CureViaDetour}
		}
		cure.Through, cure.Relay = way.Source, way.Hash
	} else if server, found := findServer(snapshot.servers, tag); found && !server.Kind.Maskable() && server.Kind != detect.KindNone {
		// a server detoured by a treatment of its own is a tunnel now, and its next treatment
		// replaces the detour: only a protocol without a TLS handshake over TCP is refused
		return CureResult{State: CureNoTLS}
	}
	if kind == model.CureHelloCut || kind == model.CureRecordFragment {
		if server, found := findServer(snapshot.servers, tag); found && takesWholeHello(server.Content) {
			// the build leaves them off (plan wantsWholeHello)
			return CureResult{State: CureInvalid}
		}
	}
	if kind == model.CureSpoof {
		if !model.ValidMaskName(sni) {
			return CureResult{State: CureInvalid}
		}
		if server, found := findServer(snapshot.servers, tag); found {
			// what the engine refuses would refuse the whole configuration: a mask equal to the
			// server's name, or a server with no host name in its hello
			serverName, address, disableSNI, known := tlsNameOf(server.Content)
			if why := model.SpoofRefused(sni, serverName, address, disableSNI); known && why != "" {
				if strings.EqualFold(sni, serverName) || serverName == "" && strings.EqualFold(sni, address) {
					return CureResult{State: CureInvalid}
				}
				return CureResult{State: CureNoSNI}
			}
		}
		if identity.Via != "" && !identity.ViaInterface {
			return CureResult{State: CureViaDetour}
		}
	} else if sni != "" {
		return CureResult{State: CureInvalid}
	}
	if kind == model.CureHelloCut && identity.Via != "" {
		// the masks are put on by the server's own dialer, which a server reached through another
		// source has none of: an interface is a detour to its direct outbound too
		return CureResult{State: CureViaDetour}
	}
	if err := r.writeCure(cure, identity.Before); err != nil {
		r.host.log("warn", "set the treatment of ", tag, ": ", err)
		return CureResult{State: CureInvalid}
	}
	// the page asks for the verdicts on the answer: the probe is in them as started or queued. One
	// asked before the change runs would probe the outbound it replaces
	if r.host.Request(ctx).Code.Taken() {
		r.recheck(tag)
	}
	return CureResult{State: CureOK}
}

// clearCure removes the treatment of the server a tag names and applies the change; a server with
// no treatment stored is left alone, without a rebuild. While nothing runs, the tag is of the
// configuration built last, which a treatment may keep from starting: the change is applied, and
// the start tried again (F10: clear_cure answered not_running, and the treatment stayed).
func (r *detectorRuntime) clearCure(ctx context.Context, tag string) CureResult {
	snapshot := r.host.detectSnapshot()
	identity, ok := snapshot.stable[tag]
	if snapshot.instance == nil {
		identity, ok = snapshot.built[tag]
		if !ok {
			return CureResult{State: CureNotRunning}
		}
	} else if !ok {
		return CureResult{State: CureUnknown}
	}
	removed, err := r.editCures(func(sections []*uci.Section) []*uci.Section {
		return dropCure(sections, identity.Via, identity.Hash, identity.Before)
	})
	if err != nil {
		r.host.log("warn", "clear the treatment of ", tag, ": ", err)
		return CureResult{State: CureInvalid}
	}
	if removed > 0 && r.host.Request(ctx).Code.Taken() && snapshot.instance != nil {
		r.recheck(tag)
	}
	return CureResult{State: CureOK}
}

// dropStaleCures removes the stored treatments that name no live server (the server changed or
// went away, or its subscription is not downloaded yet; for a detour, its relay server too) and the
// rows this build cannot read. The
// page offers it when the report counts stale treatments; nothing is dropped on its own, as a
// subscription that failed to download looks the same as a server that is gone.
func (r *detectorRuntime) dropStaleCures(ctx context.Context) CureResult {
	snapshot := r.host.detectSnapshot()
	if snapshot.instance == nil {
		return CureResult{State: CureNotRunning}
	}
	live, direct := liveKeys(snapshot.stable)
	// a row of 0.8.28 or before may name a server by the identity it had then
	renamed := make(map[string]string)
	for _, identity := range snapshot.stable {
		if identity.Before != "" {
			renamed[identity.Before] = identity.Hash
		}
	}
	identityOf := func(section *uci.Section, option string) string {
		stored := section.Get(option)
		if now, found := renamed[stored]; found {
			return now
		}
		return stored
	}
	removed, err := r.editCures(func(sections []*uci.Section) []*uci.Section {
		detoured := make(map[string]bool)
		for _, section := range sections {
			if section.Type == "cure" && section.Get("kind") == model.CureDetour && section.Get("via") == "" {
				detoured[identityOf(section, "hash")] = true
			}
		}
		kept := make([]*uci.Section, 0, len(sections))
		for _, section := range sections {
			kind := section.Get("kind")
			cure := model.Cure{Hash: identityOf(section, "hash"), Via: section.Get("via"), Kind: kind, Through: section.Get("through"), Relay: identityOf(section, "relay")}
			if section.Type == "cure" && (!model.ValidCureKind(kind) || (kind == model.CureDetour && cure.Through == "") ||
				staleCure(cure, live, direct, func(hash string) bool { return detoured[hash] })) {
				continue
			}
			kept = append(kept, section)
		}
		return kept
	})
	if err != nil {
		r.host.log("warn", "remove the stale treatments: ", err)
		return CureResult{State: CureInvalid}
	}
	if removed > 0 {
		r.host.log("info", "removed ", removed, " stale treatment(s)")
		r.host.Request(ctx)
	}
	return CureResult{State: CureOK}
}

type cureKey struct{ hash, via string }

// relayKey is a server reached directly, by its stable identity, in a source.
type relayKey struct{ hash, source string }

// staleCures counts the stored treatments that do nothing in the running configuration
// (staleCure), and the rows this build cannot read. The caller holds the state of the running
// configuration.
func staleCures(settings *model.Config, stable map[string]detect.Identity) int {
	live, direct := liveKeys(stable)
	detoured := func(hash string) bool {
		own := settings.Cure(hash, "")
		return own != nil && own.Kind == model.CureDetour
	}
	stale := settings.UnreadCures
	seen := make(map[cureKey]bool)
	for _, cure := range settings.Cures {
		key := cureKey{cure.Hash, cure.Via}
		if staleCure(cure, live, direct, detoured) && !seen[key] {
			stale++
		}
		seen[key] = true
	}
	return stale
}

// liveKeys are the live servers by their stable identity and way, and those reached directly by
// their stable identity and source.
func liveKeys(stable map[string]detect.Identity) (map[cureKey]bool, map[relayKey]bool) {
	live := make(map[cureKey]bool, len(stable))
	direct := make(map[relayKey]bool, len(stable))
	for _, identity := range stable {
		live[cureKey{identity.Hash, identity.Via}] = true
		if identity.Via == "" {
			direct[relayKey{identity.Hash, identity.Source}] = true
		}
	}
	return live, direct
}

// staleCure tells a stored treatment that does nothing in the running configuration: its server
// is not live, or it is a detour through a relay the build does not take (plan's applyRelay): the
// server itself, not live and reached directly in the source the treatment names, or connected
// through another server by a treatment of its own (detoured: a chain). A detour of 0.8.13 names
// no relay: only its own server tells.
func staleCure(cure model.Cure, live map[cureKey]bool, direct map[relayKey]bool, detoured func(hash string) bool) bool {
	if !live[cureKey{cure.Hash, cure.Via}] {
		return true
	}
	if cure.Kind != model.CureDetour || cure.Relay == "" {
		return false
	}
	return cure.Relay == cure.Hash || !direct[relayKey{cure.Relay, cure.Through}] || detoured(cure.Relay)
}

// relayOfOthers tells a live server another one is connected through by its treatment.
func relayOfOthers(stable map[string]detect.Identity, tag string) bool {
	for other, identity := range stable {
		if other != tag && identity.Cure != nil && identity.Cure.Kind == model.CureDetour && identity.Cure.Relay == tag {
			return true
		}
	}
	return false
}

// suggestMask looks for a whitelisted SNI that lifts a limit on a server, on demand. One scan runs
// at a time, in the background with its own budget; a call waits for it up to suggestWait and
// answers "running" when it is not done yet, and the page asks again for the result. The scan is
// throttled per destination together with the detector's probes, so it does not burst a server the
// detector just probed (or the reverse), and sends real traffic to the server only when the page
// asks.
func (r *detectorRuntime) suggestMask(ctx context.Context, tag string) SuggestResult {
	snapshot := r.host.detectSnapshot()
	if snapshot.instance == nil {
		return SuggestResult{State: SuggestNotRunning}
	}
	r.suggestAccess.Lock()
	scan := r.suggest
	switch {
	case scan != nil && scan.running && scan.tag != tag:
		r.suggestAccess.Unlock()
		return SuggestResult{State: SuggestBusy}
	case scan != nil && scan.running:
		// the page asks again for the scan it started
	case scan != nil && scan.tag == tag && time.Since(scan.finished) < suggestKeep:
		// a scan finished since the last call: its result, once
		r.suggest = nil
		r.suggestAccess.Unlock()
		return scan.result
	default:
		server, ok := findServer(snapshot.servers, tag)
		if !ok || !server.Kind.Maskable() {
			r.suggestAccess.Unlock()
			return SuggestResult{State: SuggestNone}
		}
		now := time.Now()
		d := &r.diag
		d.access.Lock()
		if left := d.throttled(server.Destination, now); left > 0 {
			d.access.Unlock()
			r.suggestAccess.Unlock()
			return SuggestResult{State: SuggestThrottled, RetryAfter: secondsUp(left)}
		}
		if d.lastByDestination == nil {
			d.lastByDestination = make(map[string]time.Time)
		}
		d.lastByDestination[server.Destination] = now // reserve the destination for the detector too
		d.access.Unlock()
		scan = &suggestScan{tag: tag, running: true, done: make(chan struct{})}
		r.suggest = scan
		go r.runSuggest(scan, snapshot.instance, server.Content, snapshot.maskLists)
	}
	r.suggestAccess.Unlock()

	timer := time.NewTimer(suggestWait)
	defer timer.Stop()
	select {
	case <-scan.done:
	case <-timer.C:
		return SuggestResult{State: SuggestRunning}
	case <-ctx.Done():
		return SuggestResult{State: SuggestRunning}
	}
	r.suggestAccess.Lock()
	defer r.suggestAccess.Unlock()
	if r.suggest == scan {
		r.suggest = nil
	}
	return scan.result
}

// runSuggest runs one scan to its end and keeps its result for the page. The built-in names go
// first, the names of the public lists at maskLists in turn with them once they come (feedMasks).
func (r *detectorRuntime) runSuggest(scan *suggestScan, instance Instance, content []byte, maskLists []string) {
	ctx, cancel := context.WithTimeout(context.Background(), suggestBudget)
	defer cancel()
	result := SuggestResult{State: SuggestNone}
	// the scan ends whatever happens in it: a panic left it "running" for good, and every later
	// search answered "busy" (and, with no guard, ended the backend)
	defer func() {
		if fault := recover(); fault != nil {
			r.host.log("error", "suggest a mask for ", scan.tag, ": ", fault)
		}
		r.suggestAccess.Lock()
		scan.result, scan.running, scan.finished = result, false, time.Now()
		r.suggestAccess.Unlock()
		close(scan.done)
	}()
	names := make(chan string)
	go r.feedMasks(ctx, names, maskLists)
	sni, tried, err := instance.SuggestMask(ctx, content, names)
	result.Tried = tried
	switch {
	case err != nil:
		r.host.log("warn", "suggest a mask for ", scan.tag, ": ", err)
	case sni != "":
		result = SuggestResult{State: SuggestFound, SNI: sni, Tried: tried}
	}
}

// tlsNameOf is what an outbound's TLS sends as its SNI: its server_name, the address of the
// server, and whether SNI is off (model.SpoofRefused); known is false for an outbound with no TLS
// object (the build leaves a treatment off it).
func tlsNameOf(content []byte) (serverName string, server string, disableSNI bool, known bool) {
	var outbound struct {
		Server string `json:"server"`
		TLS    *struct {
			ServerName string `json:"server_name"`
			DisableSNI bool   `json:"disable_sni"`
		} `json:"tls"`
	}
	if json.Unmarshal(content, &outbound) != nil || outbound.TLS == nil {
		return "", "", false, false
	}
	return outbound.TLS.ServerName, outbound.Server, outbound.TLS.DisableSNI, true
}

// takesWholeHello tells an outbound whose server takes the ClientHello in one TLS record only: ShadowTLS.
func takesWholeHello(content []byte) bool {
	var outbound struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(content, &outbound) == nil && outbound.Type == "shadowtls"
}

// writeCure stores one cure, replacing any with the same {hash, via}, and any stored by the identity
// the server had before ("": the same one).
func (r *detectorRuntime) writeCure(cure model.Cure, before string) error {
	_, err := r.editCures(func(sections []*uci.Section) []*uci.Section {
		kept := dropCure(sections, cure.Via, cure.Hash, before)
		section := uci.NewSection("cure", "", true)
		section.Set("hash", cure.Hash)
		if cure.Via != "" {
			section.Set("via", cure.Via)
		}
		section.Set("kind", cure.Kind)
		switch cure.Kind {
		case model.CureSpoof:
			section.Set("sni", cure.SNI)
		case model.CureDetour:
			section.Set("through", cure.Through)
			if cure.Relay != "" {
				section.Set("relay", cure.Relay)
			}
		}
		return append(kept, section)
	})
	return err
}

// dropCure returns the sections without the `cure` sections of a server reached a given way, the
// others untouched. The server is given by its identities ("": none).
func dropCure(sections []*uci.Section, via string, identities ...string) []*uci.Section {
	kept := make([]*uci.Section, 0, len(sections))
	for _, section := range sections {
		if hash := section.Get("hash"); section.Type == "cure" && hash != "" && slices.Contains(identities, hash) && section.Get("via") == via {
			continue
		}
		kept = append(kept, section)
	}
	return kept
}

// editCures changes the sections of the settings file with edit (uci.Edit). It answers how many
// sections the edit took out.
func (r *detectorRuntime) editCures(edit func([]*uci.Section) []*uci.Section) (int, error) {
	removed := 0
	_, err := uci.Edit(r.options.SettingsPath, func(parsed *uci.Package) error {
		removed = 0
		before := parsed.Sections
		parsed.Sections = edit(before)
		kept := make(map[*uci.Section]bool)
		for _, section := range parsed.Sections {
			kept[section] = true
		}
		for _, section := range before {
			if !kept[section] {
				removed++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}
