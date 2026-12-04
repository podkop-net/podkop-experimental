package engine

import (
	"runtime"

	"golang.org/x/sys/cpu"
)

// AESHardware tells whether this CPU does AES-GCM in hardware, by the rule the engine has
// from crypto/tls (podkop-engine r31, common/tls: hasAESGCMHardware). On a CPU without it
// the engine sends the uTLS fingerprints chrome and edge with ChaCha20 first, as the browser
// does there, and the page shows the setting that keeps the order of a desktop
// (tls_cipher_order).
func AESHardware() bool {
	return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 ||
		cpu.ARM64.HasAES && cpu.ARM64.HasPMULL ||
		runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" ||
		cpu.S390X.HasAES && cpu.S390X.HasAESCBC && cpu.S390X.HasAESCTR && (cpu.S390X.HasGHASH || cpu.S390X.HasAESGCM) ||
		runtime.GOARCH == "ppc64" || runtime.GOARCH == "ppc64le"
}
