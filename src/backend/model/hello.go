package model

// The uTLS fingerprints whose hello asks for AES first whatever the CPU: the browsers they are of run on
// devices that all have the AES instructions. Those of chrome, edge, firefox and randomized have an
// order for a CPU without them (utls.cipher_order of podkop-engine).
var aesOnlyFingerprints = map[string]bool{"safari": true, "ios": true, "qq": true, "android": true, "360": true}

// StandInFingerprint is the fingerprint that has ChaCha20 first on a CPU without the AES instructions,
// for one that has not, and "" for the others: ChaCha20 is about twice as fast as AES there. It is that
// of Chrome, which the servers of every age are known with and the engine's search goes on from.
func StandInFingerprint(fingerprint string) string {
	if aesOnlyFingerprints[fingerprint] {
		return "chrome"
	}
	return ""
}

// KeepsHellos tells that the user asks for AES in the connections to the servers ("tls_cipher_order"):
// each connects with the fingerprint of its link on a CPU without the AES instructions too.
func (s *Settings) KeepsHellos() bool { return s.TLSCipherOrder == TLSCipherOrderAES }
