package diag

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/netcfg"
	"github.com/podkop-net/podkop-experimental/src/backend/sockets"
)

// ownProgram is the name the backend's process has (/proc/<pid>/comm).
const ownProgram = "podkop"

// procRoot is where /proc is looked for; a test may point it elsewhere.
var procRoot = "/"

// Listeners are the sockets of the system that wait for connections or datagrams.
func Listeners() []sockets.Listener {
	listeners, _ := sockets.List(procRoot)
	return listeners
}

// BackendPorts are the lines about the programs whose sockets take the addresses the backend
// listens on: the DNS inbound and the transparent proxy inbound, each over TCP and UDP, which keeps
// sing-box from starting, and the port of the Clash API, which does not: sing-box starts without it
// and tries it again up to once a minute, and podkop's own page asks sing-box without it. What is
// lost is YACD (yacd: it is on, and the API listens on every address then), and without YACD only
// what somebody asks 127.0.0.1:9090 for by hand.
func BackendPorts(listeners []sockets.Listener, yacd bool) []string {
	var lines []string
	for _, at := range []netip.AddrPort{dataplane.DNSServer, netip.AddrPortFrom(netip.MustParseAddr(dataplane.TProxyAddress), dataplane.TProxyPort)} {
		var holders []sockets.Listener
		for _, protocol := range []string{"tcp", "udp"} {
			for _, holder := range sockets.Holding(listeners, protocol, at) {
				if holder.Program != ownProgram {
					holders = append(holders, holder)
				}
			}
		}
		if len(holders) > 0 {
			lines = append(lines, "❌ "+at.String()+" is taken: "+sockets.Describe(holders))
		}
	}
	if holders := clashAPIHolders(listeners, yacd); len(holders) > 0 {
		if yacd {
			lines = append(lines, "❌ TCP port "+strconv.Itoa(dataplane.ClashAPIPort)+" is taken: "+sockets.Describe(holders)+
				": YACD does not open; the traffic and podkop's page work without it")
		} else {
			lines = append(lines, "ℹ️ 127.0.0.1:"+strconv.Itoa(dataplane.ClashAPIPort)+" is taken: "+sockets.Describe(holders)+
				": the traffic and podkop's page work without it, YACD would not")
		}
	}
	return lines
}

// clashAPIHolders are the listeners of other programs that keep the Clash API from its port: at
// 127.0.0.1, or, with YACD, at any IPv4 address, as a listener on every address needs them all.
func clashAPIHolders(listeners []sockets.Listener, yacd bool) []sockets.Listener {
	at := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), dataplane.ClashAPIPort)
	var holders []sockets.Listener
	for _, listener := range listeners {
		if listener.Program == ownProgram || listener.Protocol != "tcp" || listener.Address.Port() != at.Port() {
			continue
		}
		if yacd && listener.Address.Addr().Is4() || len(sockets.Holding([]sockets.Listener{listener}, "tcp", at)) > 0 {
			holders = append(holders, listener)
		}
	}
	return holders
}

// MixedProxyLines tell, for each rule that is on, goes somewhere and has a mixed proxy, whether
// the proxy listens on its port and whether it asks for a login; never the login itself.
// Listen is the address the proxies listen on (the service address of the settings, or that of
// the LAN), invalid when it is not known: then a program on the port at any address is named
// for one that does not listen.
func MixedProxyLines(config *model.Config, listen netip.Addr, listeners []sockets.Listener) []string {
	var lines []string
	names := config.Names()
	for index := range config.Sections {
		section := &config.Sections[index]
		if !section.Enabled || !section.MixedProxyEnabled || config.Exit(section) == model.ExitNone {
			continue
		}
		proxy := "Mixed proxy of rule " + names.RuleText(section.Name) + " on port " + section.MixedProxyPort
		user, _, err := section.MixedProxyLogin()
		if err != nil {
			lines = append(lines, "❌ "+proxy+" is not created: its login is not valid ("+err.Error()+")")
			continue
		}
		// on the port at any address, or at the address of the proxies and every address
		var onPort []sockets.Listener
		if port, err := strconv.ParseUint(section.MixedProxyPort, 10, 16); err == nil && port != 0 {
			for _, listener := range listeners {
				if listener.Protocol == "tcp" && listener.Address.Port() == uint16(port) {
					onPort = append(onPort, listener)
				}
			}
			if listen.IsValid() {
				onPort = sockets.Holding(onPort, "tcp", netip.AddrPortFrom(listen, uint16(port)))
			}
		}
		listening := false
		var holders []sockets.Listener
		for _, listener := range onPort {
			if listener.Program == ownProgram {
				listening = true
			} else {
				holders = append(holders, listener)
			}
		}
		switch {
		case listening && user != "":
			lines = append(lines, "✅ "+proxy+", with a login")
		case listening:
			lines = append(lines, "ℹ️ "+proxy+", without a login: any device that reaches the port can use it")
		case len(holders) > 0:
			lines = append(lines, "❌ "+proxy+" does not listen: taken by "+sockets.Describe(holders))
		default:
			lines = append(lines, "❌ "+proxy+" does not listen")
		}
	}
	return lines
}

// LANDNS is who answers DNS on the addresses of an interface the LAN comes in on.
type LANDNS struct {
	Interface string
	Addresses []netip.Addr
	// Holders are the sockets on UDP port 53 of those addresses, or of every address
	Holders []sockets.Listener
	// Dnsmasq tells, when a holder is dnsmasq and its configuration could be read, the
	// servers it forwards every name to (dnsmasq.ForEveryName) and whether it reads no
	// resolv file ("no-resolv")
	Dnsmasq  bool
	Servers  []string
	NoResolv bool
}

// CheckLANDNS looks, for each interface, at who listens on UDP port 53 of its addresses (the
// link-local ones of IPv6 aside) and, for dnsmasq, where it forwards.
func CheckLANDNS(interfaces []string, listeners []sockets.Listener) []LANDNS {
	var result []LANDNS
	for _, name := range interfaces {
		check := LANDNS{Interface: name, Addresses: interfaceAddresses(name)}
		seen := make(map[string]bool)
		for _, address := range check.Addresses {
			for _, holder := range sockets.Holding(listeners, "udp", netip.AddrPortFrom(address, 53)) {
				key := strconv.Itoa(holder.PID) + " " + holder.Address.String()
				if seen[key] {
					continue
				}
				seen[key] = true
				check.Holders = append(check.Holders, holder)
				if holder.Program == "dnsmasq" && !check.Dnsmasq {
					var forwards Forwards
					forwards, check.Dnsmasq = dnsmasqForwards(holder.PID)
					check.Servers, check.NoResolv = forwards.Servers, forwards.NoResolv
				}
			}
		}
		result = append(result, check)
	}
	return result
}

// DeviceAddresses are the addresses of a device, the link-local ones aside, and whether
// there is a device of the name.
func DeviceAddresses(name string) ([]netip.Addr, bool) {
	if _, err := net.InterfaceByName(name); err != nil {
		return nil, false
	}
	return interfaceAddresses(name), true
}

func interfaceAddresses(name string) []netip.Addr {
	device, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addresses, _ := device.Addrs()
	var result []netip.Addr
	for _, address := range addresses {
		network, isNetwork := address.(*net.IPNet)
		if !isNetwork {
			continue
		}
		ip, _ := netip.AddrFromSlice(network.IP)
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() {
			continue
		}
		result = append(result, ip)
	}
	return result
}

// dnsmasqForwards reads the configuration a dnsmasq process runs with, as the process sees
// it (see CheckDnsmasq): the file of its command line (-C, --conf-file) and the files of its
// conf-dir and servers-file lines. read is false when the file is not found.
func dnsmasqForwards(pid int) (forwards Forwards, read bool) {
	file := dnsmasq.ConfFile(procRoot, pid)
	if file == "" {
		return Forwards{}, false
	}
	forwards, _, read = readForwards(processRoot(pid), file)
	if !read {
		// its root cannot be read: the file of the system
		forwards, _, read = readForwards(procRoot, file)
	}
	return forwards, read
}

// DnsmasqDomains are the lines for the names of a domain of the configurations the dnsmasq
// processes among the listeners run with, wherever they listen: on the LAN, or behind
// another resolver (AdGuardHome on port 53, dnsmasq on 54).
func DnsmasqDomains(listeners []sockets.Listener) []string {
	var result []string
	seen := make(map[int]bool)
	// each line once, in the order of the files: by a set, as a blocker's list beside them may
	// be long (a search of the lines kept so far for each was quadratic, 21 s for 200 000 lines
	// on an x86 VM)
	kept := make(map[string]bool)
	for _, listener := range listeners {
		if listener.Program != "dnsmasq" || seen[listener.PID] {
			continue
		}
		seen[listener.PID] = true
		forwards, _ := dnsmasqForwards(listener.PID)
		for _, line := range forwards.Domains {
			if !kept[line] {
				kept[line] = true
				result = append(result, line)
			}
		}
	}
	return result
}

// processRoot is the root of the file system as a process sees it.
func processRoot(pid int) string {
	return filepath.Join(procRoot, "proc", strconv.Itoa(pid), "root")
}

// Forwards is where a configuration of dnsmasq sends every name: the servers of its "server="
// lines for every name (dnsmasq.ForEveryName), and whether it reads no resolv file
// ("no-resolv"); Domains are its lines that send the names of a domain to a server of their own
// (forwardsDomain).
type Forwards struct {
	Servers  []string
	NoResolv bool
	Domains  []string
}

// readForwards reads a configuration file of dnsmasq and the files of its conf-dir and
// servers-file lines (the servers file of its settings, serversfile), each under root. It
// returns the content of the file itself too; read is false when the file is not found.
//
// A blocker may give dnsmasq a list beside them: adblock-fast's servers file of 467 000 names
// is as many lines "server=/name/" (15 MB). The global check reads the configuration four
// times with one LAN, on a router with some 100 MB free: each read of it whole, and the lines of
// its names kept, made the check run out of memory (an x86 VM of 256 MB, 2026-12-15). So the files other
// than the one of the command line are read line by line, and a line for the names of a domain
// is kept only when it sends them to a server, which a blocker's lines never do.
func readForwards(root string, file string) (forwards Forwards, content []byte, read bool) {
	content, err := os.ReadFile(filepath.Join(root, file))
	if err != nil {
		return Forwards{}, nil, false
	}
	var directories, serversFiles []string
	readLine := func(line string) {
		line = strings.TrimSpace(line)
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "no-resolv":
			forwards.NoResolv = true
		case "server", "local":
			// "server=/domain/address" is for the names of a domain only
			switch {
			case dnsmasq.ForEveryName(value):
				forwards.Servers = append(forwards.Servers, value)
			case forwardsDomain(value):
				forwards.Domains = append(forwards.Domains, value)
			}
		case "servers-file":
			serversFiles = append(serversFiles, value)
		case "conf-dir":
			directory, _, _ := strings.Cut(value, ",")
			directories = append(directories, directory)
		}
	}
	readFile := func(path string) {
		opened, err := os.Open(path)
		if err != nil {
			return
		}
		defer opened.Close()
		scanner := bufio.NewScanner(opened)
		// a line longer than 1 MB ends the read of the file
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for scanner.Scan() {
			readLine(scanner.Text())
		}
	}
	for _, line := range strings.Split(string(content), "\n") {
		readLine(line)
	}
	for _, directory := range directories {
		entries, _ := os.ReadDir(filepath.Join(root, directory))
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), "~") {
				continue
			}
			readFile(filepath.Join(root, directory, entry.Name()))
		}
	}
	// its lines are those of "server=" (and "rev-server="), read again at every SIGHUP
	for _, file := range serversFiles {
		readFile(filepath.Join(root, file))
	}
	return forwards, content, true
}

// forwardsDomain tells whether a line for the names of a domain sends them to a server of its
// own: not "/lan/" or a blocker's "/ads.example/", answered by dnsmasq itself, nor
// "/example.com/#", sent to the servers for every name (as Forwarded tells them).
func forwardsDomain(value string) bool {
	upstream := value[strings.LastIndexByte(value, '/')+1:]
	return upstream != "" && upstream != "#"
}

// DnsmasqLoaded is the configuration a dnsmasq process runs with against the one written for
// it now.
type DnsmasqLoaded struct {
	PID  int
	File string
	// Stale tells that the process runs with another content than its file has now
	Stale           bool
	Loaded, Written Forwards
}

// CheckDnsmasq compares, for each dnsmasq process in a jail, the configuration it runs with
// to the one written for it. procd starts dnsmasq in a jail of its own (ujail) where the
// file of its start is mounted, and the init script puts a new file in place of the old one
// on every start and reload: the process sees the file it was started with, and procd
// starts it again when the content changes. One it did not start again (a restart while
// procd restarted it for an interface that came up) runs with the old content for good.
// A process outside a jail reads the file of the system: what it was started with cannot be
// seen, and it is left out.
func CheckDnsmasq(listeners []sockets.Listener) []DnsmasqLoaded {
	var result []DnsmasqLoaded
	seen := make(map[int]bool)
	for _, listener := range listeners {
		if listener.Program != "dnsmasq" || seen[listener.PID] {
			continue
		}
		seen[listener.PID] = true
		if !dnsmasq.Jailed(procRoot, listener.PID) {
			continue
		}
		file := dnsmasq.ConfFile(procRoot, listener.PID)
		if file == "" {
			continue
		}
		loaded, loadedContent, readLoaded := readForwards(processRoot(listener.PID), file)
		written, writtenContent, readWritten := readForwards(procRoot, file)
		if !readLoaded || !readWritten {
			continue
		}
		result = append(result, DnsmasqLoaded{
			PID: listener.PID, File: file,
			Stale:  !bytes.Equal(loadedContent, writtenContent),
			Loaded: loaded, Written: written,
		})
	}
	return result
}

// MarkedRoute is where the kernel sends a packet marked for the transparent proxy that
// came in on an interface of the LAN.
type MarkedRoute struct {
	Interface string
	Source    netip.Addr
	Route     netcfg.Route
	Err       error
}

// CheckMarkedRoutes asks the kernel, for each interface, where a packet from a device of its
// network to an address of the FakeIP range goes once marked: the routing rule of the backend
// sends it to the router itself. The device is client where it is on that network, an
// address of the network that is not the router's otherwise.
func CheckMarkedRoutes(interfaces []string, client netip.Addr) []MarkedRoute {
	destination := dataplane.FakeIPPrefix.Addr().Next()
	var result []MarkedRoute
	for _, name := range interfaces {
		source, found := deviceOf(name, client)
		if !found {
			continue
		}
		route, err := netcfg.MarkedRoute(name, source, destination, dataplane.ProxyMark)
		result = append(result, MarkedRoute{Interface: name, Source: source, Route: route, Err: err})
	}
	return result
}

// deviceOf picks the address a device of an interface's IPv4 network has: client when it is
// on that network, else the first address of the network that is not the router's.
func deviceOf(name string, client netip.Addr) (netip.Addr, bool) {
	device, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, false
	}
	addresses, _ := device.Addrs()
	for _, address := range addresses {
		network, isNetwork := address.(*net.IPNet)
		if !isNetwork {
			continue
		}
		ip, _ := netip.AddrFromSlice(network.IP)
		ip = ip.Unmap()
		ones, _ := network.Mask.Size()
		if !ip.Is4() || ones > 30 {
			continue
		}
		prefix := netip.PrefixFrom(ip, ones).Masked()
		if client.IsValid() && prefix.Contains(client) {
			return client, true
		}
		for candidate := prefix.Addr().Next(); prefix.Contains(candidate); candidate = candidate.Next() {
			if candidate != ip {
				return candidate, true
			}
		}
	}
	return netip.Addr{}, false
}

// BridgedTraffic is netcfg.BridgedTraffic: whether br_netfilter is in the kernel, and the
// value of each switch that passes bridged packets through the IP firewall hooks.
func BridgedTraffic() (present bool, values map[string]string) {
	return netcfg.BridgedTraffic()
}
