//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/podkop-net/podkop-experimental/src/backend/dnsmasq/dnsmasqtest"
	"github.com/stretchr/testify/require"
)

// bootRouter is the dnsmasq of a router at boot: its settings file and what is staged on it.
type bootRouter = dnsmasqtest.Router

type nothingHeld struct{}

func (nothingHeld) Close() error { return nil }

// Before dnsmasq starts at boot it is set to ask the backend, without starting it again; not with
// dont_touch_dhcp on, not while a backend runs.
func TestBootDNS(t *testing.T) {
	directory := t.TempDir()
	settings := filepath.Join(directory, "podkop")
	free := func() (io.Closer, error) { return nothingHeld{}, nil }
	dhcp := "config dnsmasq\n\tlist server '8.8.8.8'\n\toption cachesize '1000'\n"

	require.NoError(t, os.WriteFile(settings, []byte("config settings 'settings'\n\toption dns_type 'doh'\n"), 0o644))
	router := &bootRouter{ResolvFile: true, File: dhcp}
	var output bytes.Buffer
	require.Equal(t, 0, bootDNS(&output, settings, router, free))
	require.Len(t, router.Scripts, 1)
	require.Contains(t, router.Scripts[0], "add_list dhcp.@dnsmasq[0].server='127.0.0.42'")
	require.Contains(t, router.Scripts[0], "add_list dhcp.@dnsmasq[0].podkop_server='8.8.8.8'")
	require.Zero(t, router.Applies)
	require.Contains(t, output.String(), "dnsmasq starts asking the backend")

	require.NoError(t, os.WriteFile(settings, []byte("config settings 'settings'\n\toption dont_touch_dhcp '1'\n"), 0o644))
	router = &bootRouter{ResolvFile: true, File: dhcp}
	output.Reset()
	require.Equal(t, 0, bootDNS(&output, settings, router, free))
	require.Empty(t, router.Scripts)
	require.Empty(t, output.String())

	router = &bootRouter{ResolvFile: true, File: dhcp}
	output.Reset()
	busy := func() (io.Closer, error) { return nil, errors.New("resource temporarily unavailable") }
	require.Equal(t, 0, bootDNS(&output, settings, router, busy))
	require.Empty(t, router.Scripts)
	require.Contains(t, output.String(), "a backend runs")

	output.Reset()
	require.Equal(t, 1, bootDNS(&output, filepath.Join(directory, "missing"), router, free))
	require.Contains(t, output.String(), "[error]")
}

// When podkop does not start at boot, a dnsmasq a backend left asking it is given back before
// it starts, without starting it; one that asks the router's servers is left alone.
func TestBootGiveBack(t *testing.T) {
	free := func() (io.Closer, error) { return nothingHeld{}, nil }
	taken := "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n" +
		"\tlist podkop_server '8.8.8.8'\n\toption podkop_cachesize '1000'\n\toption podkop_taken '1'\n"
	router := &bootRouter{ResolvFile: true, File: taken}
	var output bytes.Buffer
	require.Equal(t, 0, bootGiveBack(&output, router, free))
	// the take-over is in the file (a release before 0.8.25, another program's "uci commit
	// dhcp"): it is written out of the file
	require.Equal(t, 1, router.Edits)
	require.Contains(t, router.File, "list server '8.8.8.8'")
	require.NotContains(t, router.File, "podkop_taken")
	require.Empty(t, router.Staged)
	require.Zero(t, router.Applies)
	require.Contains(t, output.String(), "starts with the router's servers")

	// on a full overlay: given back staged, for this boot, and said
	router = &bootRouter{ResolvFile: true, File: taken, EditError: syscall.ENOSPC}
	output.Reset()
	require.Equal(t, 1, bootGiveBack(&output, router, free))
	require.Equal(t, taken, router.File)
	require.Contains(t, router.Scripts[0], "add_list dhcp.@dnsmasq[0].server='8.8.8.8'")
	require.Zero(t, router.Applies)
	require.Contains(t, output.String(), "until the next boot only")
	require.Contains(t, output.String(), "starts with the router's servers")

	router = &bootRouter{ResolvFile: true, File: "config dnsmasq\n\tlist server '8.8.8.8'\n"}
	output.Reset()
	require.Equal(t, 0, bootGiveBack(&output, router, free))
	require.Empty(t, router.Scripts)
	require.Empty(t, output.String())

	router = &bootRouter{ResolvFile: true, File: taken}
	busy := func() (io.Closer, error) { return nil, errors.New("resource temporarily unavailable") }
	require.Equal(t, 0, bootGiveBack(&output, router, busy))
	require.Empty(t, router.Scripts)
}
