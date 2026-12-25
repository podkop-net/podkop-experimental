package podkop

import (
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// opkg leaves the files it wrote in the memory of the router for up to 30 s, and a power cut within
// that time left half a program or an empty page. So the scripts that run after the files are in place
// end with a sync: past everything that brings the service and the DNS of the LAN back, and never where an
// image is built (IPKG_INSTROOT), whose sync would be one of the machine that builds it.
func TestAnInstallationEndsOnTheFlash(t *testing.T) {
	for file, define := range map[string]string{
		"../../podkop/Makefile":          "define Package/podkop-exp/postinst",
		"../../luci-app-podkop/Makefile": "define Package/$(PKG_NAME)/postinst",
	} {
		lines := scriptLines(t, file)
		begin := slices.Index(lines, define)
		if begin < 0 {
			t.Errorf("%s has no %q", file, define)
			continue
		}
		script := lines[begin+1:]
		script = script[:slices.Index(script, "endef")]
		guard := slices.IndexFunc(script, func(line string) bool { return strings.Contains(line, "IPKG_INSTROOT") })
		written, end := slices.Index(script, "sync"), slices.Index(script, "exit 0")
		if guard < 0 || written < guard || end != written+1 {
			t.Errorf("%s: the postinst does not end with a sync behind its look at IPKG_INSTROOT:\n%s", file, strings.Join(script, "\n"))
		}
	}
	installer := scriptLines(t, "../../install.sh")
	told := slices.IndexFunc(installer, func(line string) bool { return strings.Contains(line, "is installed. Clear the browser's cache") })
	installed := told
	for installed >= 0 && !strings.Contains(installer[installed], "run add ") {
		installed--
	}
	if installed < 0 || !slices.Contains(installer[installed:told], "sync") {
		t.Error("install.sh tells that podkop is installed without a sync before it")
	}
}

// opkg asks for the whole unpacked size of a package as free space, also when the package takes the
// place of itself, and goes on with the next one when it refused the first. So install.sh tells opkg not
// to ask where the flash holds what the new podkop is larger by, and installs the page in a step of its
// own, after podkop: a new page stood beside the old program.
func TestInstallerPutsPodkopInThePlaceOfItself(t *testing.T) {
	installer := scriptLines(t, "../../install.sh")
	program := slices.IndexFunc(installer, func(line string) bool { return strings.Contains(line, `run add $DOWN "$PKGF"`) })
	page := slices.IndexFunc(installer, func(line string) bool { return strings.Contains(line, `run add $DOWN "$@"`) })
	if program < 0 || page < program {
		t.Error("install.sh does not install the page after podkop, in a step of its own")
	}
	begin := slices.Index(installer, "in_place() {")
	if begin < 0 {
		t.Fatal("install.sh has no in_place")
	}
	function := installer[begin:]
	function = function[:slices.Index(function, "}")+1]
	for name, test := range map[string]struct {
		installed, free, swap string // KB, KB, the packages removed first
		want                  bool
	}{
		"the disk of the report":               {installed: "41340", free: "39169", want: true},
		"what it is larger by and the reserve": {installed: "41340", free: "2001", want: true},
		"less than that":                       {installed: "41340", free: "2000"},
		"an older release, which is smaller":   {installed: "43000", free: "1024", want: true},
		"no room for the reserve":              {installed: "43000", free: "1023"},
		"not installed":                        {free: "39169"},
		"removed before, so nothing gives way": {installed: "41340", free: "39169", swap: "podkop-exp-full"},
		"in the firmware, whose files stay":    {installed: "0", free: "39169"},
		"in the firmware, and there is room":   {installed: "0", free: "49543", want: true},
	} {
		script := "has() { [ -n '" + test.installed + "' ]; }; size_kb() { echo '" + test.installed + "'; }; free_kb() { echo " + test.free + "; }\n" +
			"WANT=podkop-exp-full UNPACKED=42190 SHARE=115 RESERVE_KB=1024 SWAP='" + test.swap + "'\n" + strings.Join(function, "\n") + "\nif in_place; then echo true; else echo false; fi\n"
		told, err := exec.Command("sh", "-c", script).CombinedOutput()
		if err != nil || strings.TrimSpace(string(told)) != strconv.FormatBool(test.want) {
			t.Errorf("%s: in_place says %s (%v), not %v", name, told, err, test.want)
		}
	}
}

// scriptLines are the lines of a file, without the blanks around them.
func scriptLines(t *testing.T, file string) []string {
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(content), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}
	return lines
}
