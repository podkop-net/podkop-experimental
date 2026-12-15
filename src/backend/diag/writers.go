package diag

import (
	"os"
	"path/filepath"

	"github.com/podkop-net/podkop-experimental/src/backend/uci"
)

// dhcpWriter is a package that commits the dhcp configuration as it runs whenever that has
// changes, whoever made them: the changes podkop keeps there uncommitted too.
type dhcpWriter struct {
	// name is the package's, its init script's and its configuration's
	name string
	// section and option are its own switch in its configuration; absent, it is off, as each
	// of them reads it
	section, option string
}

// dhcpWriters are the packages found to commit dhcp when it has changes, in their sources:
//
//   - adblock-fast (1.2.4): if (uci_has_changes('dhcp')) uci('dhcp').commit('dhcp'), at its start
//     (update_config) and its stop (cleanup);
//   - adblock (openwrt/packages): f_uci, uci_commit when `uci -q changes dhcp` is not empty;
//   - pbr (openwrt/packages): uci_changes 'dhcp' && uci_commit 'dhcp', with its sets in dnsmasq.
//
// https-dns-proxy commits too; podkop's package conflicts with it.
var dhcpWriters = []dhcpWriter{
	{name: "adblock-fast", section: "config", option: "enabled"},
	{name: "adblock", section: "global", option: "adb_enabled"},
	{name: "pbr", section: "config", option: "enabled"},
}

// DHCPWriters names the packages under root that commit the dhcp configuration as they run:
// enabled at boot (a link to the init script in /etc/rc.d) and switched on in their own
// configuration. An empty root (a test's Paths) looks nowhere.
//
// podkop keeps its take-over of dnsmasq as uncommitted changes of dhcp (/tmp/.uci), so that
// flash never holds a configuration that sends the DNS of the LAN to a backend that may not run.
// Their commit writes it to flash with their own changes. podkop's stop takes it out again, but a
// router that loses power while one of them runs, and boots without podkop, has no DNS on its LAN
// (adblock-fast on a VM, 2026-12-15: lab/runs/2026-12-15-adblock-fast). podkop does nothing
// about it: the checks say so.
func DHCPWriters(root string) []string {
	found := []string{}
	if root == "" {
		return found
	}
	for _, writer := range dhcpWriters {
		links, _ := filepath.Glob(filepath.Join(root, "etc", "rc.d", "S??"+writer.name))
		if len(links) == 0 {
			continue
		}
		content, err := os.ReadFile(filepath.Join(root, "etc", "config", writer.name))
		if err != nil {
			continue
		}
		config, err := uci.Parse(content)
		if err != nil {
			continue
		}
		if !config.Section(writer.section).Bool(writer.option, false) {
			continue
		}
		found = append(found, writer.name)
	}
	return found
}
