//go:build linux

package main

import (
	"os"
	"slices"

	"github.com/podkop-net/podkop-experimental/src/backend"
	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/ctl"
	"github.com/podkop-net/podkop-experimental/src/backend/dataplane"
	"github.com/podkop-net/podkop-experimental/src/backend/diag"
	"github.com/podkop-net/podkop-experimental/src/backend/engine"
	"github.com/podkop-net/podkop-experimental/src/backend/lists"
	C "github.com/sagernet/sing-box/constant"

	"github.com/spf13/cobra"
)

// The commands of the user interface, which the shell backend had as the commands of
// /usr/bin/podkop: "podkop get_status" is "podkop ctl get_status" (see main).
var commandCtl = &cobra.Command{
	Use:                "ctl <command> [arguments]",
	Short:              "The commands of the user interface: checks, status, the log, the Clash API",
	DisableFlagParsing: true,
	Run: func(cmd *cobra.Command, args []string) {
		os.Exit(ctl.Run(ctlEnvironment(), args, os.Stdout, os.Stderr))
	},
}

// pageFeatures are ctl.PageFeatures and what the CPU of this router and the build add: the
// setting of the cipher order is shown where it changes something, the protocols of the
// outbounds of podkop-exp-full where its engine has them.
func pageFeatures() []string {
	features := slices.Clone(ctl.PageFeatures)
	if !engine.AESHardware() {
		features = append(features, ctl.FeatureCipherOrder)
	}
	if podkop.Build != "slim" {
		features = append(features, ctl.FeatureFullOutbounds)
	}
	if podkop.Naive {
		features = append(features, ctl.FeatureNaiveOutbound)
	}
	return features
}

// ctlEnvironment is where the commands find the router and the backend: the same for the
// program and for the commands the running backend answers on ubus (ctl.BusObject).
func ctlEnvironment() ctl.Environment {
	return ctl.Environment{
		Version:        podkop.Version,
		SingBoxVersion: C.Version,
		Engine:         podkop.Engine(C.Version),
		Features:       pageFeatures(),
		Socket:         api.SocketPath,
		Paths:          diag.RouterPaths,
		ConfigDir:      configDir,
		AutostartPath:  "/etc/rc.d/S99podkop",
		ServicePath:    "/etc/init.d/podkop",
		CheckLink:      engine.CheckLink,
		CheckJSON:      engine.CheckJSON,
		// the names of the community lists the backend keeps (supervisor.Options.CommunityListsPath)
		CommunityListsPath: dataplane.DataDir + "/" + lists.CommunityFile,
	}
}

func init() {
	mainCommand.AddCommand(commandCtl)
}
