package notice

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// What five hundred bad entries make of a result: the bounds of this package, and not the settings,
// say how big it is. The page asks for it every few seconds.
func TestReportIsBounded(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a long name ", 40)
	var notices []Notice
	for number := range 500 {
		notices = append(notices, Notice{Code: ServerRefused, Section: fmt.Sprintf("source%d", number), Field: "link",
			Names: []string{strconv.Itoa(number) + long, "b" + long, "c" + long, "d" + long}, Row: number + 1, Args: []string{long, long}})
	}
	items, more := Report(notices)
	require.Len(t, items, MaxItems)
	require.Equal(t, 500-MaxItems, more)
	content, err := json.Marshal(items)
	require.NoError(t, err)
	t.Logf("the biggest result of 500 notices: %d bytes", len(content))
	require.Less(t, len(content), 12<<10)

	// the usual case: one source with five hundred links that cannot be read, for two reasons
	notices = notices[:0]
	for number := range 500 {
		notices = append(notices, Notice{Code: ServerRefused, Section: "own", Field: "link", Names: []string{fmt.Sprintf("Server %d", number)}, Row: number + 1,
			Args: []string{[]string{"missing server port", "invalid uuid"}[number%2]}})
	}
	items, more = Report(notices)
	require.Zero(t, more)
	require.Equal(t, []Item{
		{Code: ServerRefused, Section: "own", Field: "link", Names: []string{"Server 0", "Server 2", "Server 4"}, Rows: []int{1, 3, 5}, Count: 250, Args: []string{"missing server port"}},
		{Code: ServerRefused, Section: "own", Field: "link", Names: []string{"Server 1", "Server 3", "Server 5"}, Rows: []int{2, 4, 6}, Count: 250, Args: []string{"invalid uuid"}},
	}, items)
	require.Equal(t, 500, Lost(notices))
}

// What was lost goes before what is only worth knowing, and a source with many reasons of its own
// does not take the places of the rest.
func TestReportOrder(t *testing.T) {
	t.Parallel()
	notices := []Notice{{Code: TLSNotVerified, Section: "own", Names: []string{"A"}, Count: 7}}
	for number := range 60 {
		notices = append(notices, Notice{Code: ServerRefused, Section: "own", Args: []string{fmt.Sprintf("reason %d", number)}})
	}
	notices = append(notices, Notice{Code: RuleLeftDirect, Section: "main", Field: FieldServers})
	items, more := Report(notices)
	require.Len(t, items, MaxItems)
	require.Equal(t, ServerRefused, items[0].Code)
	require.Equal(t, RuleLeftDirect, items[MaxItems-1].Code, "the rule that goes out directly has its place")
	require.False(t, items[MaxItems-1].Note)
	require.Equal(t, 60-(MaxItems-1)+7, more, "each thing behind the items left out is counted")
	require.Equal(t, 61, Lost(notices), "a note is no loss")

	// nor do thirty sources, each with one of its own
	notices = notices[:0]
	for number := range 30 {
		notices = append(notices, Notice{Code: ServerRefused, Section: fmt.Sprintf("source%d", number)})
	}
	items, more = Report(append(notices, Notice{Code: DomainsLeftOut, Section: "one"}, Notice{Code: DomainsLeftOut, Section: "two"}, Notice{Code: RuleLeftDirect, Section: "two"}))
	require.Equal(t, 33-MaxItems, more)
	require.Equal(t, "source16", items[MaxItems-4].Section)
	require.Equal(t, []Item{{Code: DomainsLeftOut, Section: "one", Count: 1}, {Code: DomainsLeftOut, Section: "two", Count: 1}, {Code: RuleLeftDirect, Section: "two", Count: 1}}, items[MaxItems-3:],
		"in the order they came in")

	items, more = Report([]Notice{{Code: TLSNotVerified, Section: "own", Names: []string{"A"}, Count: 7}})
	require.Zero(t, more)
	require.Equal(t, []Item{{Code: TLSNotVerified, Note: true, Section: "own", Names: []string{"A"}, Count: 7}}, items)
	items, more = Report(nil)
	require.Empty(t, items)
	require.Zero(t, more)
}

func TestItemText(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		item Item
		text string
	}{
		{Item{Code: ServerNotInBuild, Names: []string{"NL 1"}, Count: 1, Args: []string{"vmess", FullHas}}, "Left out: NL 1. This package has no protocol vmess: the package podkop-exp-full has it."},
		{Item{Code: ServerRefused, Rows: []int{2, 5}, Count: 9, Args: []string{"missing server port"}}, "Left out: #2, #5, …. sing-box does not take it: missing server port."},
		{Item{Code: RuleLeftRefused, Count: 1}, "It has no server it can use: its connections are refused."},
		{Item{Code: "new_one", Count: 1}, "new_one"},
	} {
		require.Equal(t, test.text, test.item.Text())
	}
}

// An argument is looked up in the words, so a text of a user that is one of them (an outbound named
// "gone") is told in quotes, and the word itself is not.
func TestArgNamedAsWord(t *testing.T) {
	t.Parallel()
	for code, known := range kinds {
		for word := range words {
			items, _ := Report([]Notice{{Code: code, Args: []string{word, word}}})
			for place, arg := range items[0].Args {
				if known.word == place+1 {
					require.Equal(t, word, arg, code)
				} else {
					require.Equal(t, strconv.Quote(word), arg, code)
				}
			}
		}
	}
	items, _ := Report([]Notice{{Code: ServerThroughLeftOut, Names: []string{"hop"}, Args: []string{WhyGone}}})
	require.Equal(t, `Left out: hop. It connects through "gone", which is not there.`, items[0].Text())
}

// Nothing a person would not want in a chat gets into a notice, and the names people give their
// servers stay.
func TestClean(t *testing.T) {
	t.Parallel()
	const (
		id  = "b831381d-6324-4d53-ad4f-8cda48b30811"
		key = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"
	)
	for _, test := range []struct{ text, clean string }{
		{"vless://" + id + "@a.example:443?pbk=" + key + "#NL", "vless://…"},
		{"cannot read vless://" + id + "@a.example:443: no port", "cannot read vless://… no port"},
		{"https://user:pass@sub.example/token", "https://…"},
		{"user:secret@a.example:443", "…"},
		{"invalid uuid " + id, "invalid uuid …"},
		{"public_key=" + key, "…"},
		{"short id 6ba85179e30d4fc2", "short id …"},
		{"password 8JCsPssfgS8tiRwiMlhARg==", "password …"},
		{"🇩🇪 Germany #2 @channel", "🇩🇪 Germany #2 @channel"},
		{"Франкфурт | 10 Гбит/с | t.me/name", "Франкфурт | 10 Гбит/с | t.me/name"},
		{"/etc/podkop/lists/work_2026-12-01.lst", "/etc/podkop/lists/work_2026-12-01.lst"},
		{"  two\nlines\t\x00 ", "two lines"},
		{"", ""},
	} {
		require.Equal(t, test.clean, Clean(test.text, 200), test.text)
	}
	require.Equal(t, "abcde…", Clean("abcdefghij", 6))
	require.Equal(t, "ф…", Clean("фывап", 2))
	items, _ := Report([]Notice{{Code: ServerRefused, Section: "own", Names: []string{"trojan://" + key + "@a.example:443"}, Args: []string{"invalid uuid " + id}}})
	content, err := json.Marshal(items)
	require.NoError(t, err)
	require.NotContains(t, string(content), id)
	require.NotContains(t, string(content), key)
}

// Every code and every word of an argument has its text, and a code nothing tells is no code: the
// page has a translation of each, made of the list of them.
func TestCodes(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "codes.go", nil, 0)
	require.NoError(t, err)
	named := make(map[string]string)
	wordOf := make(map[string]string)
	ast.Inspect(file, func(node ast.Node) bool {
		declared, isValue := node.(*ast.ValueSpec)
		if !isValue || len(declared.Values) != 1 {
			return true
		}
		literal, isLiteral := declared.Values[0].(*ast.BasicLit)
		if !isLiteral {
			return true
		}
		value, err := strconv.Unquote(literal.Value)
		require.NoError(t, err)
		if of, isCode := declared.Type.(*ast.Ident); isCode && of.Name == "Code" {
			named[declared.Names[0].Name] = value
		} else {
			wordOf[declared.Names[0].Name] = value
		}
		return true
	})
	require.Len(t, Codes(), len(named))
	for name, value := range named {
		require.NotEqual(t, value, Code(value).Text(), "the code %s has no text", name)
	}
	require.Len(t, Words(), len(wordOf))
	for name, value := range wordOf {
		require.NotEmpty(t, Words()[value], "the word %s has no text", name)
	}

	used := make(map[string]bool)
	err = filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, part := range strings.Split(string(content), "notice.")[1:] {
			end := strings.IndexFunc(part, func(character rune) bool {
				return !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9')
			})
			if end > 0 {
				used[part[:end]] = true
			}
		}
		return nil
	})
	require.NoError(t, err)
	for name := range named {
		require.True(t, used[name], "nothing tells the code %s", name)
	}
	for name := range wordOf {
		require.True(t, used[name], "nothing uses the word %s", name)
	}
}
