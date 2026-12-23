// Package notice is what podkop did not take from the settings as they are written, as data for
// the page: a domain that is none, a server this build does not have, a setting that is no value.
// The backend goes on without such a thing (one typo must not stop every rule), and tells it in
// two places: a line of the log, in words, and a Notice of the last result, which the page shows at
// the button that saves and at the rule, the source or the setting it is of, in its language.
//
// What a Notice holds is bounded and has no secret in it: people paste what the page shows. A link,
// a key, a password, the address of a DNS server or of a subscription is never put into one, and
// what a user or a provider wrote is cleaned of what looks like one on its way out (Clean).
package notice

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Notice is one thing left out or changed.
type Notice struct {
	// Code says what happened, as a word that stays the same while the texts may change.
	Code Code
	// Section is the section of the settings it is of (a rule, a source, "settings"), Field the
	// option there; FieldServers and FieldFallbacks for the rows of a rule.
	Section string
	Field   string
	// Names are the things themselves where they have names to show: a server, the first of the
	// domains, a list. Row is the place of the thing in the option from 1, 0 where that says
	// nothing.
	Names []string
	Row   int
	// Count is how many things stand behind it when they are told as one; 0 is 1.
	Count int
	// Args are what the text of the code has places for ({1}, {2}).
	Args []string
}

// The fields that are no option of the settings: the rows of a rule, which are sections of their
// own, and the treatment of a server.
const (
	FieldServers   = "servers"
	FieldFallbacks = "fallbacks"
	FieldTreatment = "treatment"
)

// SectionSettings is the section of the common settings.
const SectionSettings = "settings"

// Item is a notice as the last result carries it (api.Result.Notices): the notices of one code, one
// place and the same arguments are one.
type Item struct {
	Code Code `json:"code"`
	// Note tells that nothing of these settings was lost: it is worth knowing at its place, and is not counted where
	// the page says how much was left out.
	Note    bool   `json:"note,omitempty"`
	Section string `json:"section,omitempty"`
	Field   string `json:"field,omitempty"`
	// Names are the first few things it is about, Rows the places of the first few; Count is all of
	// them.
	Names []string `json:"names,omitempty"`
	Rows  []int    `json:"rows,omitempty"`
	Count int      `json:"count"`
	Args  []string `json:"args,omitempty"`
}

// The bounds of what a result carries. The answer is asked for every few seconds by an open page:
// with every bound reached it is some 10 KB (TestReportIsBounded).
const (
	// MaxItems is how many items a result has at most.
	MaxItems = 20
	// maxNames is how many things an item names, maxName and maxArg how long a name and an
	// argument may be, in characters.
	maxNames = 3
	maxName  = 48
	maxArg   = 120
)

// Report makes the items of a result of the notices: those of one code, place and arguments
// together, what was lost before what is only worth knowing, no more than MaxItems. When there are
// more, each code and section gives its first before any gives its second, and of those the codes
// take turns: neither a source of five hundred bad links nor thirty bad sources hide the one rule
// that goes out directly. more counts the things behind the items left out.
func Report(notices []Notice) (items []Item, more int) {
	type key struct {
		code           Code
		section, field string
		args           string
	}
	index := make(map[key]int)
	for _, one := range notices {
		args := make([]string, len(one.Args))
		for place, arg := range one.Args {
			args[place] = Clean(arg, maxArg)
			if words[args[place]] != "" && kinds[one.Code].word != place+1 {
				// a text that happens to be a word (an outbound named "gone") is not to be read as it
				args[place] = strconv.Quote(args[place])
			}
		}
		if len(args) == 0 {
			args = nil
		}
		at := key{one.Code, one.Section, one.Field, strings.Join(args, "\x00")}
		place, known := index[at]
		if !known {
			place = len(items)
			index[at] = place
			items = append(items, Item{Code: one.Code, Note: one.Code.IsNote(), Section: one.Section, Field: one.Field, Args: args})
		}
		item := &items[place]
		item.Count += max(one.Count, 1)
		for _, name := range one.Names {
			if name = Clean(name, maxName); name != "" && len(item.Names) < maxNames && !slices.Contains(item.Names, name) {
				item.Names = append(item.Names, name)
			}
		}
		if one.Row > 0 && len(item.Rows) < maxNames {
			item.Rows = append(item.Rows, one.Row)
		}
	}
	// Which of them are kept goes by turns: the turn of an item is how many of its code and section
	// came before it, then how many of its code with that turn.
	type owner struct {
		code    Code
		section string
		turn    int
	}
	seen := make(map[owner]int)
	next := func(of owner) int { seen[of]++; return seen[of] - 1 }
	turns := make([][2]int, len(items))
	order := make([]int, len(items))
	for place, item := range items {
		first := next(owner{item.Code, item.Section, -1})
		turns[place], order[place] = [2]int{first, next(owner{code: item.Code, turn: first})}, place
	}
	notesLast := func(left, right int) int {
		switch {
		case items[left].Note == items[right].Note:
			return 0
		case items[left].Note:
			return 1
		}
		return -1
	}
	slices.SortStableFunc(order, func(left, right int) int {
		return cmp.Or(notesLast(left, right), slices.Compare(turns[left][:], turns[right][:]))
	})
	if len(order) > MaxItems {
		for _, place := range order[MaxItems:] {
			more += items[place].Count
		}
		order = order[:MaxItems]
	}
	// they are told in the order they came in: what is of one source or rule stands together
	slices.SortFunc(order, func(left, right int) int { return cmp.Or(notesLast(left, right), left-right) })
	var kept []Item
	for _, place := range order {
		kept = append(kept, items[place])
	}
	return kept, more
}

// Lost counts the things that were left out or changed, the notes not among them.
func Lost(notices []Notice) int {
	lost := 0
	for _, one := range notices {
		if !one.Code.IsNote() {
			lost += max(one.Count, 1)
		}
	}
	return lost
}

// Name and Reason are the name of a thing and an argument as an item has them (Clean).
func Name(text string) string   { return Clean(text, maxName) }
func Reason(text string) string { return Clean(text, maxArg) }

var uuid = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// Clean is a text a user, a provider or sing-box wrote as it may be shown: on one line, of limit
// characters at most, and without what looks like a link, an account or a key. A word with "://"
// keeps its scheme, one with a UUID or a long mix of letters and digits is cut away; the name of a
// server ("Germany #2 @channel") stays.
func Clean(text string, limit int) string {
	words := strings.Fields(strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || character == utf8.RuneError {
			return ' '
		}
		return character
	}, text))
	for place, word := range words {
		if scheme, _, found := strings.Cut(word, "://"); found {
			if len(scheme) > 16 {
				scheme = ""
			}
			words[place] = scheme + "://…"
			continue
		}
		if at := strings.IndexByte(word, '@'); at > 0 && strings.ContainsAny(word[at:], ":/?") {
			// user:password@host:port
			words[place] = "…"
			continue
		}
		words[place] = withoutKeys(uuid.ReplaceAllString(word, "…"))
	}
	result := strings.Join(words, " ")
	if utf8.RuneCountInString(result) > limit {
		result = strings.TrimSpace(string([]rune(result)[:limit-1])) + "…"
	}
	return result
}

// A key or a token is a long run of letters and digits mixed: a key of REALITY has 43 characters, a
// password of Shadowsocks 2022 24 or 44, a short ID 16. The signs - and _ of base64url part the
// words of a name too ("lists_2026_12"): with them a run is longer, and has letters of both cases.
var (
	plainRun = regexp.MustCompile(`[0-9A-Za-z+=]{16,}`)
	urlRun   = regexp.MustCompile(`[0-9A-Za-z+/=_-]{32,}`)
)

// withoutKeys cuts what looks like a key out of a word.
func withoutKeys(word string) string {
	has := func(run string, from, to byte) bool {
		return strings.IndexFunc(run, func(character rune) bool { return character >= rune(from) && character <= rune(to) }) >= 0
	}
	word = urlRun.ReplaceAllStringFunc(word, func(run string) string {
		if has(run, '0', '9') && has(run, 'a', 'z') && has(run, 'A', 'Z') {
			return "…"
		}
		return run
	})
	return plainRun.ReplaceAllStringFunc(word, func(run string) string {
		if has(run, '0', '9') && (has(run, 'a', 'z') || has(run, 'A', 'Z')) {
			return "…"
		}
		return run
	})
}

// Text is an item in English, without its place: the log, the global check and the command line
// have it; the page has texts of its own by the code.
func (i Item) Text() string {
	text := i.Code.Text()
	names := i.Names
	if len(names) == 0 {
		for _, row := range i.Rows {
			names = append(names, "#"+strconv.Itoa(row))
		}
	}
	shown := strings.Join(names, ", ")
	if len(names) > 0 && i.Count > len(names) {
		shown += ", …"
	}
	replaced := []string{"{names}", shown, "{count}", strconv.Itoa(i.Count)}
	for place := 1; place <= maxArgs; place++ {
		arg := ""
		if place <= len(i.Args) {
			arg = i.Args[place-1]
			if word := words[arg]; word != "" {
				arg = word
			}
		}
		replaced = append(replaced, "{"+strconv.Itoa(place)+"}", arg)
	}
	return strings.Join(strings.Fields(strings.NewReplacer(replaced...).Replace(text)), " ")
}

// maxArgs is how many arguments a text has places for.
const maxArgs = 2
