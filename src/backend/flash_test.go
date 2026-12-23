package podkop

import (
	"os"
	"slices"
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
	installed := slices.IndexFunc(installer, func(line string) bool { return strings.HasPrefix(line, `run add "$@"`) })
	told := slices.IndexFunc(installer, func(line string) bool { return strings.Contains(line, "is installed. Clear the browser's cache") })
	if installed < 0 || told < installed || !slices.Contains(installer[installed:told], "sync") {
		t.Error("install.sh tells that podkop is installed without a sync before it")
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
