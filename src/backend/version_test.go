package podkop

import (
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEngine(t *testing.T) {
	saved := EngineRelease
	defer func() { EngineRelease = saved }()
	EngineRelease = "r16"
	// the naive outbound is told apart: the verdicts on the servers of the subscriptions are
	// checked again when the text changes, and a package that gains naive keeps the engine
	build := Build
	if Naive {
		build += ", naive"
	}
	require.Equal(t, "sing-box 1.14.3, podkop-engine r16, "+build+" (5d99dc7986cb)", Engine("1.14.3-pdk-5d99dc7986cb"))
	EngineRelease = ""
	require.Equal(t, "sing-box 1.14.3, "+build, Engine("1.14.3"))
}

// Naive is told only of a build whose engine registers the naive outbound: the slim one stubs it
// whatever with_naive_outbound says (include/podkop_full_stub.go of podkop-engine), and the page
// would offer what the engine refuses.
func TestNaiveOnlyWithTheFullOutbounds(t *testing.T) {
	require.False(t, Naive && Build == "slim", "a slim build tells naive")
}

// The release of podkop-engine the package writes into the binary (ENGINE_RELEASE of its
// Makefile) is the one go.mod names in the comment of its replace: the replace moves to the
// commit of another release with both changed.
func TestEngineReleaseOfGoMod(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	require.NoError(t, err)
	makefile, err := os.ReadFile("../../podkop/Makefile")
	if os.IsNotExist(err) {
		t.Skip("no Makefile of the package next to the backend")
	}
	require.NoError(t, err)
	named := regexp.MustCompile(`(?m)^// podkop-net/sing-box \(podkop-engine (r[0-9]+(?:-rc[0-9]+)?),`).FindSubmatch(goMod)
	require.NotNil(t, named, "go.mod names no release of podkop-engine above its replace")
	written := regexp.MustCompile(`(?m)^ENGINE_RELEASE:=(r[0-9]+(?:-rc[0-9]+)?)$`).FindSubmatch(makefile)
	require.NotNil(t, written, "the Makefile sets no ENGINE_RELEASE")
	require.Equal(t, string(named[1]), string(written[1]))
}
