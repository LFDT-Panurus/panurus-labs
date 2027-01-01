/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	x509crypto "github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
)

func TestFastECDSAVerifierParity(t *testing.T) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	msg := make([]byte, 4096)
	for i := range msg {
		msg[i] = byte((i*19 + 3) & 0xff)
	}
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, sk, digest[:])
	require.NoError(t, err)

	sLow, _, err := x509crypto.ToLowS(&sk.PublicKey, new(big.Int).Set(s))
	require.NoError(t, err)
	lowSig, err := asn1.Marshal(x509crypto.ECDSASignature{R: r, S: sLow})
	require.NoError(t, err)

	sHigh := new(big.Int).Sub(sk.Params().N, sLow)
	highSig, err := asn1.Marshal(x509crypto.ECDSASignature{R: r, S: sHigh})
	require.NoError(t, err)

	ref := x509crypto.NewECDSAVerifier(&sk.PublicKey)
	fast := &fastECDSAVerifier{pk: &sk.PublicKey}

	require.NoError(t, ref.Verify(msg, lowSig))
	require.NoError(t, fast.Verify(msg, lowSig))

	// High-S must be rejected by both.
	require.Error(t, ref.Verify(msg, highSig))
	require.Error(t, fast.Verify(msg, highSig))

	// Tampered message must be rejected.
	badMsg := append([]byte(nil), msg...)
	badMsg[1024] ^= 0x01
	require.Error(t, fast.Verify(badMsg, lowSig))

	// Malformed ASN.1 must be rejected.
	require.Error(t, fast.Verify(msg, []byte{0x01, 0x02}))
}
