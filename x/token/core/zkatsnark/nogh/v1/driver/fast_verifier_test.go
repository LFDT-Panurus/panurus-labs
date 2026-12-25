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

	idemixcrypto "github.com/IBM/idemix/bccsp/schemes/dlog/crypto"
	amcl "github.com/IBM/idemix/bccsp/schemes/dlog/crypto/translator/amcl"
	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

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

func TestFastBN254NymVerifierParity(t *testing.T) {
	curve := mathlib.Curves[mathlib.BN254]
	tr := &amcl.Gurvy{C: curve}
	idmx := &idemixcrypto.Idemix{Curve: curve, Translator: tr}

	// Build a minimal valid IssuerPublicKey (HSk, HRand, Hash).
	hSk := curve.GenG1.Mul(curve.NewRandomZr(rand.Reader))
	hRand := curve.GenG1.Mul(curve.NewRandomZr(rand.Reader))
	ipkHash := sha256.Sum256([]byte("test-ipk"))
	protoIPK := &idemixcrypto.IssuerPublicKey{
		HSk:   tr.G1ToProto(hSk),
		HRand: tr.G1ToProto(hRand),
		Hash:  ipkHash[:],
	}
	rawIPK, err := proto.Marshal(protoIPK)
	require.NoError(t, err)

	decodedIPK := decodeBN254NymIssuerKey(rawIPK, mathlib.BN254)
	require.NotNil(t, decodedIPK)

	// Generate a pseudonym and sign two messages (small and 100 KB).
	sk := curve.NewRandomZr(rand.Reader)
	nymPt, rNym, err := idmx.MakeNym(sk, protoIPK, rand.Reader, tr)
	require.NoError(t, err)

	rawNym := nymPt.Bytes()
	require.Len(t, rawNym, 64)
	var nymAff bn254.G1Affine
	require.NoError(t, nymAff.X.SetBytesCanonical(rawNym[:32]))
	require.NoError(t, nymAff.Y.SetBytesCanonical(rawNym[32:64]))
	fast := &fastBN254NymVerifier{
		ipk:    decodedIPK,
		nym:    nymAff,
		nymRaw: nymAff.RawBytes(),
	}

	for _, msgLen := range []int{0, 37, 1024, 100000} {
		msg := make([]byte, msgLen)
		for i := range msg {
			msg[i] = byte((i*73 + 11) & 0xff)
		}
		nymSig, err := idmx.NewNymSignature(sk, nymPt, rNym, protoIPK, msg, rand.Reader, tr)
		require.NoError(t, err)
		rawSig, err := proto.Marshal(nymSig)
		require.NoError(t, err)

		require.NoError(t, nymSig.Ver(nymPt, protoIPK, msg, curve, tr))
		require.NoError(t, fast.Verify(msg, rawSig))

		// Tampered message must fail.
		badMsg := append([]byte(nil), msg...)
		if len(badMsg) == 0 {
			badMsg = []byte{0x01}
		} else {
			badMsg[len(badMsg)/2] ^= 0x80
		}
		require.Error(t, fast.Verify(badMsg, rawSig))

		// Tampered ProofC must fail.
		badSig := proto.Clone(nymSig).(*idemixcrypto.NymSignature)
		badSig.ProofC[31] ^= 0x01
		rawBad, err := proto.Marshal(badSig)
		require.NoError(t, err)
		require.Error(t, fast.Verify(msg, rawBad))

		// Non-canonical scalar (>= r) must fail.
		nonCanon := proto.Clone(nymSig).(*idemixcrypto.NymSignature)
		nonCanon.Nonce = make([]byte, 32)
		for i := range nonCanon.Nonce {
			nonCanon.Nonce[i] = 0xff
		}
		rawNonCanon, err := proto.Marshal(nonCanon)
		require.NoError(t, err)
		require.Error(t, fast.Verify(msg, rawNonCanon))
	}
}
