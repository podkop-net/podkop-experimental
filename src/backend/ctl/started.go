package ctl

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"time"
)

// clockTicks is the unit of the start time in /proc/<pid>/stat (USER_HZ, 100 on Linux).
const clockTicks = 100

// processStarted is when this process started, as the kernel tells it: the start of a program of
// 28 MB read from flash is in it, which a clock read in main is not. Now when it cannot be read.
func processStarted() time.Time {
	now := time.Now()
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return now
	}
	uptime, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return now
	}
	started, ok := startedAt(stat, uptime)
	if !ok {
		return now
	}
	return now.Add(-started)
}

// startedAt is how long ago the process of stat started, by the uptime of the system: the
// starttime of stat (field 22, after the name in parentheses, which may hold spaces) in clock
// ticks since the boot.
func startedAt(stat []byte, uptime []byte) (time.Duration, bool) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(string(stat[end+1:]))
	// the fields after the name start at 3 (state)
	if len(fields) < 22-2 {
		return 0, false
	}
	ticks, err := strconv.ParseInt(fields[22-3], 10, 64)
	if err != nil {
		return 0, false
	}
	up := strings.Fields(string(uptime))
	if len(up) == 0 {
		return 0, false
	}
	seconds, err := strconv.ParseFloat(up[0], 64)
	if err != nil {
		return 0, false
	}
	ago := time.Duration(seconds*float64(time.Second)) - time.Duration(ticks)*time.Second/clockTicks
	if ago < 0 {
		return 0, true
	}
	return ago, true
}
