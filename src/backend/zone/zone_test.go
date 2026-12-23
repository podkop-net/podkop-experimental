package zone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Each rule is the one LuCI writes for the zone (option timezone of /etc/config/system, and of it
// /etc/TZ), and gives the times of the zone's own file: around the changes of summer time, on both
// halves of the globe, with minutes in the offset, and with a name that is a number.
func TestFromRule(t *testing.T) {
	t.Parallel()
	zones := map[string]string{
		"Europe/Moscow":       "MSK-3",
		"Europe/Berlin":       "CET-1CEST,M3.5.0,M10.5.0/3",
		"Europe/London":       "GMT0BST,M3.5.0/1,M10.5.0",
		"America/New York":    "EST5EDT,M3.2.0,M11.1.0",
		"Asia/Yekaterinburg":  "<+05>-5",
		"Asia/Kolkata":        "IST-5:30",
		"Asia/Kathmandu":      "<+0545>-5:45",
		"Australia/Sydney":    "AEST-10AEDT,M10.1.0,M4.1.0/3",
		"America/Sao Paulo":   "<-03>3",
		"Pacific/Kiritimati":  "<+14>-14",
		"Asia/Vladivostok":    "<+10>-10",
		"Pacific/Chatham":     "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
		"America/St Johns":    "NST3:30NDT,M3.2.0,M11.1.0",
		"Africa/Johannesburg": "SAST-2",
		"Europe/Kaliningrad":  "EET-2",
		"Atlantic/Azores":     "<-01>1<+00>,M3.5.0/0,M10.5.0/1",
		"America/Nuuk":        "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
		"Asia/Tokyo":          "JST-9",
		"Pacific/Pago Pago":   "SST11",
		"Antarctica/Troll":    "<+00>0<+02>-2,M3.5.0/1,M10.5.0/3",
	}
	checked := 0
	for name, rule := range zones {
		file := filepath.Join("/usr/share/zoneinfo", strings.ReplaceAll(name, " ", "_"))
		content, err := os.ReadFile(file)
		if err != nil {
			t.Logf("%s: no file of the zone here", name)
			continue
		}
		known, err := time.LoadLocationFromTZData(name, content)
		require.NoError(t, err)
		zone, err := FromRule(rule)
		require.NoError(t, err, name)
		for when := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); when.Year() < 2028; when = when.Add(17 * time.Minute) {
			if want, got := when.In(known), when.In(zone); want.Format(time.DateTime+" MST") != got.Format(time.DateTime+" MST") {
				t.Fatalf("%s (%s): %s, the file of the zone says %s", name, rule, got, want)
			}
		}
		checked++
	}
	if checked < 15 {
		t.Skipf("the files of %d zones alone are here", checked)
	}
}

func TestFromRuleOfNonsense(t *testing.T) {
	t.Parallel()
	// the reader of Go takes any text as the rule and gives UTC when it is none
	for _, rule := range []string{"nonsense", "Europe/Moscow", "MSK"} {
		zone, err := FromRule(rule)
		if err != nil {
			continue
		}
		require.Equal(t, "10:00:00", time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC).In(zone).Format(time.TimeOnly), rule)
	}
}

// What the router has decides, in the order of its C library: the rule, the file of the zone, the
// settings both are made of; and a change of it is seen at once.
func TestZoneOfTheRouter(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	files := Files{Rule: filepath.Join(root, "TZ"), Localtime: filepath.Join(root, "localtime"), Settings: filepath.Join(root, "system")}
	read := &reader{files: files}
	noon := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() string { return noon.In(read.local()).Format(time.TimeOnly) }
	write := func(path string, text string) { require.NoError(t, os.WriteFile(path, []byte(text), 0o644)) }

	require.Same(t, time.Local, read.local(), "nothing says the zone")
	write(files.Settings, "\nconfig system\n\toption hostname 'OpenWrt'\n\toption zonename 'Europe/Moscow'\n\toption timezone 'MSK-3'\n")
	require.Equal(t, "15:00:00", clock())
	write(files.Rule, "<+05>-5\n")
	require.Equal(t, "17:00:00", clock())
	require.Same(t, read.local(), read.local(), "a zone is not made again")
	write(files.Rule, "CET-1CEST,M3.5.0,M10.5.0/3\n")
	require.Equal(t, "13:00:00", clock(), "a change of the zone needs no restart")
	require.Equal(t, "14:00:00", noon.AddDate(0, -5, 0).In(Of(files)).Format(time.TimeOnly))
	write(files.Rule, "\n")
	require.Equal(t, "15:00:00", clock(), "an empty rule says nothing")
}
