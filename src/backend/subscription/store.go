package subscription

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// Saved is the list of a subscription as it was last taken.
type Saved struct {
	// Address is the hash of the address the list came from (AddressKey): a list of an
	// address the settings no longer have is not used.
	Address string `json:"address"`
	// Changed is when the list was taken.
	Changed time.Time `json:"changed"`
	// Route is the way it came: "direct" or the tag of an outbound.
	Route   string   `json:"route,omitempty"`
	Servers []Server `json:"servers"`
	// Info are the headers the provider tells about the subscription with (traffic, its
	// end, the interval it asks for), as they were then.
	Info map[string]string `json:"info,omitempty"`
	// Format is what the list came as: "" a list of links (a list kept before formats were
	// read too), FormatXray or FormatSingBox, whose servers podkop made links of; Configs is the
	// number of the configurations of Xray JSON.
	Format  string `json:"format,omitempty"`
	Configs int    `json:"configs,omitempty"`
	// Engine is the sing-box that checked the servers (podkop.Engine: its version, the release
	// of podkop-engine, the build and the commit): the reasons are what that one could build. A
	// list kept by another, or before lists told it (""), is checked again when it is loaded
	// (Again).
	Engine string `json:"engine,omitempty"`

	// outbounds is how many outbounds of servers the configurations had, for the log
	outbounds int
}

// Outbounds is how many outbounds of servers the configurations of the list had when it was
// downloaded (0 for a list kept on flash).
func (s *Saved) Outbounds() int {
	return s.outbounds
}

// SavedList is the list to keep of what the provider sent.
func SavedList(list List) *Saved {
	return &Saved{Servers: list.Servers, Format: list.Format, Configs: list.Configs, outbounds: list.Outbounds}
}

// Verdicts are the reasons of the servers of the list by their ID (Check).
func (s *Saved) Verdicts() map[string]string {
	verdicts := make(map[string]string)
	for _, server := range s.Servers {
		if server.ID != "" {
			verdicts[server.ID] = server.Reason
		}
	}
	return verdicts
}

// Again makes a list kept by another sing-box ready to be checked by this one (Check, with
// nothing known): a server whose link was decoded is decoded again (decode, engine.DecodeLink),
// and the reason it had is forgotten; one this sing-box cannot decode takes the reason it gets
// now. A server keeps its ID and its name, so that the next download finds the same servers;
// one without an ID (a link that could not be decoded, a server of a configuration podkop made
// no link of) keeps its reason. It returns how many servers were usable before.
func (s *Saved) Again(decode Decoder) int {
	before := 0
	for index := range s.Servers {
		server := &s.Servers[index]
		if server.Usable() {
			before++
		}
		if server.ID == "" {
			continue
		}
		decoded := parseLink(server.Link, index+1, decode)
		if decoded.idBefore != "" && server.ID == decoded.idBefore {
			// kept by podkop 0.8.28 or before: the next download finds the server by its ID of now
			server.ID = decoded.ID
		}
		server.Reason, server.Notes, server.outbound = decoded.Reason, decoded.Notes, decoded.outbound
	}
	return before
}

// AddressKey is what a list keeps of the address it came from.
func AddressKey(address string) string {
	sum := sha256.Sum256([]byte(address))
	return hex.EncodeToString(sum[:16])
}

// SameServers tells whether two lists have the same servers, whatever their names and their
// order: a list that changed only so is not taken, and the configuration stays as it is.
func SameServers(left []Server, right []Server) bool {
	if len(left) != len(right) {
		return false
	}
	keys := func(servers []Server) []string {
		result := make([]string, len(servers))
		for index := range servers {
			// a link that could not be decoded has no ID: its text tells it, or for a server of a
			// configuration podkop made no link of, its name and its reason
			result[index] = identity(&servers[index])
		}
		slices.Sort(result)
		return result
	}
	return slices.Equal(keys(left), keys(right))
}

// Store keeps the lists of the subscriptions in a directory, a file a subscription, which
// only root reads: the links are secrets. It is on flash, so that a start without the
// network has the servers, and a file is written only when its list changed.
//
// The lists of settings that were not accepted yet do not take the place of those before: a list of
// another address puts the one there was aside ("<name>.old.json", a name no section has), and both,
// and the lists of subscriptions the settings no longer have, stay until Accept. Whoever takes a
// refused change back has the servers he had, and so has a router that restarts in between.
type Store struct {
	Dir string
}

func (s Store) path(name string) string {
	return filepath.Join(s.Dir, name+".json")
}

func (s Store) asidePath(name string) string {
	return s.path(name + aside)
}

// aside ends the name of a list put aside. A podkop before it removes such a file as the list of a
// subscription that is gone.
const aside = ".old"

// Load returns the list kept for a subscription of the name and the address, the one put aside
// included; none when there is none, or it came from another address.
func (s Store) Load(name string, address string) (*Saved, bool) {
	for _, path := range []string{s.path(name), s.asidePath(name)} {
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		saved := new(Saved)
		if json.Unmarshal(content, saved) == nil && saved.Address == AddressKey(address) {
			return saved, true
		}
	}
	return nil, false
}

// addressOf is the key of the address a file of the store has a list of; "" for a file that is not
// there or has none.
func addressOf(path string) string {
	content, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var saved struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(content, &saved) != nil {
		return ""
	}
	return saved.Address
}

// Save keeps the list of a subscription in place of the one there was, or beside it when that is of
// another address (Store). One put aside already is the last that was accepted: it stays, and what
// came between goes.
func (s Store) Save(name string, saved *Saved) error {
	err := os.MkdirAll(s.Dir, 0o700)
	if err != nil {
		return E.Cause(err, "make the directory of the subscriptions")
	}
	content, err := json.Marshal(saved)
	if err != nil {
		return E.Cause(err, "encode the list of ", name)
	}
	file, err := os.CreateTemp(s.Dir, "."+name+".*")
	if err != nil {
		return E.Cause(err, "write the list of ", name)
	}
	defer os.Remove(file.Name())
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		if before := addressOf(s.path(name)); before != "" && before != saved.Address {
			if _, statErr := os.Lstat(s.asidePath(name)); os.IsNotExist(statErr) {
				_ = os.Rename(s.path(name), s.asidePath(name))
			}
		}
		err = os.Rename(file.Name(), s.path(name))
	}
	if err != nil {
		return E.Cause(err, "write the list of ", name)
	}
	return nil
}

// Accept forgets what settings that were accepted have no use for: the lists of the subscriptions
// they do not have, and those put aside. addresses are the subscriptions they have, by name.
func (s Store) Accept(addresses map[string]string) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name, isList := strings.CutSuffix(entry.Name(), ".json")
		if !isList || strings.HasPrefix(name, ".") {
			continue
		}
		if addresses[name] != "" {
			continue
		}
		if of, isAside := strings.CutSuffix(name, aside); isAside && addresses[of] != "" && addressOf(s.asidePath(of)) == AddressKey(addresses[of]) &&
			addressOf(s.path(of)) != AddressKey(addresses[of]) {
			// the change that put it aside was taken back: it is the list of the subscription again
			_ = os.Rename(s.asidePath(of), s.path(of))
			continue
		}
		_ = os.Remove(filepath.Join(s.Dir, entry.Name()))
	}
}
