//go:build !podkop_slim || podkop_full

package engine

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tor"
)

// torRestricted is what of the options of a Tor outbound sing-box does not permit, "" for nothing and
// for the options of another one. In a file of its own: the package podkop-exp has no Tor, and is not
// to carry a part of it for this question.
func torRestricted(options any) string {
	of, isTor := options.(*option.TorOutboundOptions)
	if !isTor {
		return ""
	}
	if err := tor.Restricted(*of); err != nil {
		return err.Error()
	}
	return ""
}
