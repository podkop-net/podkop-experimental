package engine

import (
	"bytes"
	"encoding/json"
	"runtime"

	"github.com/podkop-net/podkop-experimental/src/backend/model"

	"golang.org/x/sys/cpu"
)

// AESHardware tells whether this CPU does AES-GCM in hardware, by the rule the engine has
// from crypto/tls (podkop-engine r31, common/tls: hasAESGCMHardware). On a CPU without it the
// engine puts ChaCha20 first in the hellos of the browsers that do so there, and in the ciphers
// of SSH, and the page shows the setting that keeps the order of a desktop (tls_cipher_order).
func AESHardware() bool {
	return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 ||
		cpu.ARM64.HasAES && cpu.ARM64.HasPMULL ||
		runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" ||
		cpu.S390X.HasAES && cpu.S390X.HasAESCBC && cpu.S390X.HasAESCTR && (cpu.S390X.HasGHASH || cpu.S390X.HasAESGCM) ||
		runtime.GOARCH == "ppc64" || runtime.GOARCH == "ppc64le"
}

// HelloInUse is an outbound as podkop has it connect on this router, unless the user asks for AES: on a
// CPU without the AES instructions a fingerprint that has no order for one gives way to that of Chrome
// (plan, builder.standIn, which has the conditions; to judge an outbound the fingerprint is enough).
func HelloInUse(outbound []byte) []byte {
	if AESHardware() {
		return outbound
	}
	decoder := json.NewDecoder(bytes.NewReader(outbound))
	// a number stays as it is written
	decoder.UseNumber()
	var fields map[string]any
	if decoder.Decode(&fields) != nil {
		return outbound
	}
	replaced := false
	replace := func(end map[string]any) {
		tls, _ := end["tls"].(map[string]any)
		utls, _ := tls["utls"].(map[string]any)
		name, _ := utls["fingerprint"].(string)
		if instead := model.StandInFingerprint(name); instead != "" && utls["cipher_order"] == nil {
			utls["fingerprint"], replaced = instead, true
		}
	}
	replace(fields)
	if transport, _ := fields["transport"].(map[string]any); transport != nil {
		if download, _ := transport["download"].(map[string]any); download != nil {
			replace(download)
		}
	}
	if !replaced {
		return outbound
	}
	content, err := json.Marshal(fields)
	if err != nil {
		return outbound
	}
	return content
}
