//go:build linux

package main

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/podkop-net/podkop-experimental/src/backend"
	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/clock"
	"github.com/podkop-net/podkop-experimental/src/backend/ctl"
	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/engine/bittorrent"
	"github.com/podkop-net/podkop-experimental/src/backend/firewall"
	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	"github.com/podkop-net/podkop-experimental/src/backend/logbuf"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/netcfg"
	"github.com/podkop-net/podkop-experimental/src/backend/probe"
	"github.com/podkop-net/podkop-experimental/src/backend/subscription"
	"github.com/podkop-net/podkop-experimental/src/backend/supervisor"
	"github.com/podkop-net/podkop-experimental/src/backend/ubus"
	"github.com/podkop-net/podkop-experimental/src/backend/uci"
	"github.com/podkop-net/podkop-experimental/src/backend/yacd"
	C "github.com/sagernet/sing-box/constant"

	"github.com/spf13/cobra"
)

var commandDaemonFlagUCI string

var commandDaemon = &cobra.Command{
	Use:   "daemon",
	Short: "Run the backend: sing-box, the firewall, the routing and the DNS of the LAN, from the settings",
	Long: "Run the backend until it is told to end.\n\n" +
		"It brings the router up from the settings, with sing-box inside this process. SIGHUP\n" +
		"applies the settings again: only what differs is changed, and settings that cannot\n" +
		"be used change nothing. SIGTERM takes everything back and ends the process.\n\n" +
		"What happens is printed a line an event, \"[level] message\".",
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		// The page may run /usr/bin/podkop with any arguments (rpcd's file.exec). A backend it
		// started would be no service of procd: rpcd kills it at its exec timeout, and nothing
		// gives the router back its DNS, its firewall and its routing.
		if parentName() == "rpcd" {
			os.Stderr.WriteString("error: the backend runs as the service (/etc/init.d/podkop start), not as a command of the page\n")
			os.Exit(1)
		}
		// one backend at a time, and a way for the release command to know this one is gone
		lock, err := takeLock(lockPatience)
		if err != nil {
			os.Stderr.WriteString("error: another backend runs: " + err.Error() + "\n")
			os.Exit(1)
		}
		defer lock.Close()
		processSettings()
		// the packet traces of checks whose process was killed before it removed them
		_ = firewall.DisarmTraces()
		ctx, cancel := context.WithCancel(context.Background())
		signals := make(chan os.Signal, 4)
		signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
		reload := make(chan struct{}, 1)
		go func() {
			for received := range signals {
				if received == syscall.SIGHUP {
					// applying takes a while: one more request waits, more than one are one
					select {
					case reload <- struct{}{}:
					default:
					}
					continue
				}
				cancel()
			}
		}()
		// the log of this run, for the user interface: the backend's own lines, which also
		// go to the system log, and those of sing-box
		logs := logbuf.New(256 << 10)
		// the checks with made-up names: who reaches sing-box through FakeIP, see probe
		watcher := probe.NewWatcher()
		say := func(level string, message string) {
			os.Stdout.WriteString("[" + level + "] " + message + "\n")
			logs.Write("backend", level, message)
		}
		go probe.ServeDeadEnd(ctx, say)
		// the clock; the supervisor has it looked at before sing-box downloads lists and speaks TLS
		keeper := clockKeeper(say)
		go keeper.Loop(ctx)
		// dnsmasq running with the configuration written for it (see dnsmasq.Watch)
		dnsmasqWatch := dnsmasq.NewWatch(say)
		backend := supervisor.New(daemonOptions(say, logs, watcher, keeper, dnsmasqWatch))
		// a dnsmasq that does not run while the backend has the DNS of the LAN is started again
		dnsmasqWatch.Wanted = backend.DNSTaken
		go dnsmasqWatch.Loop(ctx)
		// the commands the backend answers itself, also for a program through the socket: the
		// tests a global check hands on (ctl.InProcess)
		served := &runningBackend{Supervisor: backend}
		direct := api.Direct{Backend: served, Log: logs}
		served.run = ctl.InProcess(ctlEnvironment(), direct, methods(backend))
		go func() {
			err := api.Serve(ctx, api.SocketPath, served, logs)
			if err != nil {
				os.Stdout.WriteString("[warn] the socket for commands is not there: " + err.Error() + "\n")
			}
		}()
		// the commands of the page answered here, with no program started for a call
		go ubus.Serve(ctx, ubus.Socket(), busObject(ctlEnvironment(), direct, backend), func(message string) {
			say("warn", message)
		})
		if err := backend.Run(ctx, reload); err != nil {
			// sing-box did not close and holds its sockets: the router is given back, and
			// a new process is the only way on
			os.Stdout.WriteString("[error] the backend ends: " + err.Error() + "\n")
			os.Exit(1)
		}
	},
}

var commandRelease = &cobra.Command{
	Use:   "release",
	Short: "Give the router back what a backend that is gone left taken",
	Long: "Give the router back what a backend left taken: the DNS of the LAN, the firewall\n" +
		"table, the routing. A backend that ends as it should does this itself; this command is\n" +
		"for the one that was killed. It waits for a running backend to end first, and does\n" +
		"nothing when there is nothing to give back.",
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		lock, err := takeLock(releasePatience)
		if err != nil {
			os.Stderr.WriteString("error: the backend still runs: " + err.Error() + "\n")
			os.Exit(1)
		}
		defer lock.Close()
		say := func(level string, message string) {
			os.Stdout.WriteString("[" + level + "] " + message + "\n")
		}
		supervisor.New(releaseOptions(say)).Release()
	},
}

// clockKeeper is the look at the clock of the running backend.
func clockKeeper(say func(level string, message string)) *clock.Keeper {
	return &clock.Keeper{
		Log:            say,
		DoH:            func() []string { return clockServers(commandDaemonFlagUCI) },
		UplinkDNS:      netcfg.UplinkDNSServers,
		UnansweredPath: clockPath,
	}
}

// daemonOptions is what the supervisor of the running backend works with; say is its log, logs the one of
// the page.
func daemonOptions(say func(level string, message string), logs *logbuf.Buffer, watcher *probe.Watcher, keeper *clock.Keeper, watch *dnsmasq.Watch) supervisor.Options {
	return supervisor.Options{
		SettingsPath: commandDaemonFlagUCI,
		System:       supervisor.Router{DNS: dnsmasq.Router{Log: say}},
		Watcher:      watcher,
		StatePath:    statePath,
		EndsPath:     endsPath,
		// what a stop is for: before a restart the DNS of the LAN stays
		StopReasonPath: stopReasonPath,
		// the dashboard of the package, served from a copy sing-box may write
		YACDBuiltinDir: yacd.BuiltinDir,
		YACDServedDir:  yacd.ServedDir,
		ConfigDir:      configDir,
		DownloadURL:    downloadURL,
		Clock:          keeper,
		Dnsmasq:        watch,
		// the lists of the subscriptions stay over a reboot: a start without the
		// network has the servers
		SubscriptionDir: dataplane.DataDir + "/subscriptions",
		// the names of the community lists of the latest release of allow-domains, over a
		// reboot too: a list the release added stays offered and taken
		CommunityListsPath: dataplane.DataDir + "/" + lists.CommunityFile,
		Device:             subscription.ReadDevice("/"),
		Version:            podkop.Version,
		SingBoxVersion:     C.Version,
		EngineBuild:        podkop.Engine(C.Version),
		Log:                say,
		EngineLog: func(level string, message string) {
			logs.Write("sing-box", level, message)
		},
		// the BitTorrent module ends the older connections of a suspect it told (the
		// suspicion by fan-out: dataplane.Fan) and keeps a device whose handshakes it
		// confirms known to the firewall, both by the firewall's own code
		EngineServices: engine.Services{BitTorrent: bittorrent.Hooks{EndOlder: firewall.EndUndecidedFlows, KeepKnown: firewall.KnowBitTorrentHost}},
	}
}

// releaseOptions is that of the release command.
func releaseOptions(say func(level string, message string)) supervisor.Options {
	return supervisor.Options{
		System:         supervisor.Router{DNS: dnsmasq.Router{Log: say}},
		StopReasonPath: stopReasonPath,
		ConfigDir:      configDir,
		Dnsmasq:        dnsmasq.NewWatch(say),
		Log:            say,
	}
}

const (
	// statePath tells what the backend is doing: the init script waits by it after a
	// start, and the next backend tells by it how this one ended.
	statePath = dataplane.RunDir + "/state"
	// endsPath counts the ends of the backend without its stop in a row.
	endsPath = dataplane.RunDir + "/ends"
	// clockPath tells the next backend that no time server answered the last look at the clock.
	clockPath = dataplane.RunDir + "/clock-unanswered"
	// stopReasonPath is where the init script tells what a stop is for (STOP_REASON).
	stopReasonPath = dataplane.RunDir + "/stop-reason"
	// configDir keeps the configuration that runs and the last one refused, for
	// show_sing_box_config.
	configDir = dataplane.RunDir
	// downloadURL is the download test of urltest groups whose section keeps the
	// default: 64 KiB through the member before a group switches to it. A server frozen
	// after ~16 KB passes the usual small test, not this one. podkop-engine set it for its
	// sing-box service; the backend writes it into the configuration itself.
	downloadURL = "https://speed.cloudflare.com/__down?bytes=65536"
	// workDir is the working directory of sing-box, where YACD is downloaded to.
	workDir = dataplane.DataDir
	// fileLimit is the number of open files the backend may have. The default of a
	// service, 4096, runs out at some 2000 proxied connections, and then DNS queries fail
	// for want of a socket.
	fileLimit = 65536
)

// processSettings sets what the process needs whatever started it: an init script
// that a package manager kept from another package would give none of it.
func processSettings() {
	var limit syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) == nil && limit.Cur < fileLimit {
		wanted := syscall.Rlimit{Cur: fileLimit, Max: max(limit.Max, fileLimit)}
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &wanted) != nil {
			// not allowed to raise the ceiling: as far as it goes
			wanted = syscall.Rlimit{Cur: limit.Max, Max: limit.Max}
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &wanted)
		}
	}
	if os.MkdirAll(workDir, 0o755) == nil {
		_ = os.Chdir(workDir)
	}
}

// clockServers are the DoH servers (host[:port][/path]) whose HTTPS answers set a clock no NTP
// server could (clock.Keeper.DoH): the DoH rows of the table "DNS servers", or, without a table, the
// server of the old options. Settings with none of them name plain DNS servers alone, which tell no
// time: the DoH server podkop had before the table is asked then (that of the old options, or their
// default), for the clock only; a router whose NTP servers do not answer would keep a wrong clock,
// and TLS and REALITY refuse what it says.
func clockServers(path string) []string {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	parsed, err := uci.Parse(content)
	if err != nil {
		return nil
	}
	config, err := model.Load(parsed)
	if err != nil {
		return nil
	}
	var servers []string
	add := func(kind string, server string) {
		if kind == "doh" && server != "" && !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	for _, upstream := range config.Settings.DNSUpstreams {
		add(upstream.Type, upstream.Server)
	}
	if len(servers) == 0 {
		add(config.Settings.DNSType, config.Settings.DNSServer)
	}
	if len(servers) == 0 {
		servers = []string{model.DefaultDNSServer}
	}
	return servers
}

// lockPath is the file a running backend holds locked.
const lockPath = "/var/run/podkop.lock"

// How long the lock of the backend is waited for.
const (
	// lockPatience is that of a backend that starts. procd starts one that did not get the lock
	// again 1 s after it ended, for good, and each start costs the processor what loading sing-box's
	// packages takes (72 ms on x86-64, lab/v0830/D, d4.py): with this wait it is one start in 6 s, as
	// few as with the 5 s procd waited before. Nothing counts such an end (Supervisor.Begin).
	lockPatience = 5 * time.Second
	// releasePatience is that of the release command, for a backend that is ending: as long as
	// the service manager gives one to end (term_timeout) and a little more.
	releasePatience = 40 * time.Second
)

// takeLock takes the lock of the backend, waiting for it as long as patience.
func takeLock(patience time.Duration) (*os.File, error) { return lockFile(lockPath, patience) }

func lockFile(path string, patience time.Duration) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(patience)
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if time.Now().After(deadline) {
			file.Close()
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func init() {
	commandDaemon.Flags().StringVar(&commandDaemonFlagUCI, "uci", "/etc/config/podkop", "The settings file")
	mainCommand.AddCommand(commandDaemon, commandRelease)
}

// parentName is the name of the process that started this one, as the kernel has it.
func parentName() string {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(content))
}

// runningBackend is the supervisor with the commands the backend answers itself, for a program
// that asks them through the socket (api.Runner).
type runningBackend struct {
	*supervisor.Supervisor
	run func(command string, params []string) (api.RunResult, bool)
}

// RunCommand is api.Runner.
func (b *runningBackend) RunCommand(command string, params []string) (api.RunResult, bool) {
	return b.run(command, params)
}
