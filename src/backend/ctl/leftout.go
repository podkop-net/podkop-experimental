package ctl

import (
	"strconv"

	"github.com/podkop-net/podkop-experimental/src/backend/api"
	"github.com/podkop-net/podkop-experimental/src/backend/model"
	"github.com/podkop-net/podkop-experimental/src/backend/notice"
)

// leftOutLines are the notices of the last result for the global check, each with the place it is
// of: what was left out or changed first, then what is only worth knowing.
func leftOutLines(last api.Result, config *model.Config) []string {
	names := config.Names()
	var lost, notes []string
	for _, item := range last.Notices {
		place := "settings"
		switch {
		case config.Section(item.Section) != nil:
			place = "rule " + names.RuleText(item.Section)
		case config.Source(item.Section) != nil:
			place = "source " + names.SourceText(item.Section)
		}
		if item.Field != "" {
			place += " (" + item.Field + ")"
		}
		line := "\t" + place + ": " + item.Text()
		if item.Note {
			notes = append(notes, line)
		} else {
			lost = append(lost, line)
		}
	}
	var lines []string
	if len(lost) > 0 {
		lines = append(append(lines, "⚠️ Of the settings, left out or changed:"), lost...)
	}
	if len(notes) > 0 {
		lines = append(append(lines, "ℹ️ Worth knowing of the settings:"), notes...)
	}
	if last.NoticesMore > 0 {
		lines = append(lines, "\tand "+strconv.Itoa(last.NoticesMore)+" more: the first "+strconv.Itoa(notice.MaxItems)+" are shown, the log has them all")
	}
	return lines
}
