package serverid

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The packet encoding XUDP of a VMess server is no part of its identity: a decoder that writes it for
// a link that names none makes no other server of it. The identity of before is told where it was
// another one; every other outbound keeps the one it has.
func TestCanonicalPacketEncoding(t *testing.T) {
	t.Parallel()
	const plain = `{"type":"vmess","tag":"A","server":"a.example","server_port":443,"uuid":"u"}`
	const xudp = `{"type":"vmess","tag":"B","server":"a.example","server_port":443,"uuid":"u","packet_encoding":"xudp"}`
	require.Equal(t, Canonical([]byte(plain)), Canonical([]byte(xudp)))
	require.Empty(t, Before0829([]byte(plain)))
	// as podkop 0.8.28 has it: the hash of the outbound without its tag
	require.Equal(t, sum([]byte(`{"packet_encoding":"xudp","server":"a.example","server_port":443,"type":"vmess","uuid":"u"}`)), Before0829([]byte(xudp)))
	require.NotEqual(t, Canonical([]byte(xudp)), Before0829([]byte(xudp)))

	for _, other := range []string{
		`{"type":"vmess","server":"a.example","server_port":443,"uuid":"u","packet_encoding":"packetaddr"}`,
		`{"type":"vmess","server":"a.example","server_port":443,"uuid":"u","packet_encoding":""}`,
		`{"type":"vless","server":"a.example","server_port":443,"uuid":"u","packet_encoding":"xudp"}`,
		`{"type":"vless","server":"a.example","server_port":443,"uuid":"u"}`, `not JSON`,
	} {
		require.NotEqual(t, Canonical([]byte(plain)), Canonical([]byte(other)), other)
		require.Empty(t, Before0829([]byte(other)), other)
	}
}
