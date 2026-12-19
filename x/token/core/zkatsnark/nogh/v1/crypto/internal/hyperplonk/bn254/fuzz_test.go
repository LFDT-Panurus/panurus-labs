/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"bytes"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
)

func v7Seeds(tb testing.TB) (vkBytes, pkBytes, proofBytes []byte, vk *VerifyingKey, pub fr.Vector) {
	tb.Helper()
	spr, spec := compileNativeLookupCircuit(tb)
	pk, vk, err := SetupWithLookups(spr, spec, Johnson)
	if err != nil {
		tb.Fatal(err)
	}
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		tb.Fatal(err)
	}
	proof, err := Prove(spr, pk, w)
	if err != nil {
		tb.Fatal(err)
	}
	pubW, err := w.Public()
	if err != nil {
		tb.Fatal(err)
	}
	pub = pubW.Vector().(fr.Vector)

	var vkBuf, pkBuf bytes.Buffer
	if _, err := vk.WriteTo(&vkBuf); err != nil {
		tb.Fatal(err)
	}
	if _, err := pk.WriteTo(&pkBuf); err != nil {
		tb.Fatal(err)
	}

	return vkBuf.Bytes(), pkBuf.Bytes(), encodeProof(tb, proof), vk, pub
}

func FuzzUnmarshalProofV7(f *testing.F) {
	_, _, valid, vk, pub := v7Seeds(f)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(valid[:len(valid)/2])
	mut := append([]byte(nil), valid...)
	mut[len(mut)-1] ^= 0xff
	f.Add(mut)

	var dec ProofDecoder
	f.Fuzz(func(_ *testing.T, data []byte) {
		var p Proof
		if _, err := p.ReadFromBytes(data); err == nil {
			_ = Verify(&p, vk, pub)
		}
		var pStream Proof
		if _, err := pStream.ReadFrom(bytes.NewReader(data)); err == nil {
			_ = Verify(&pStream, vk, pub)
		}
		if dp, _, err := dec.DecodeForVerify(data); err == nil {
			_ = Verify(dp, vk, pub)
		}
		dec.Reset()
	})
}

func v8Seeds(tb testing.TB) (vkBytes, pkBytes []byte) {
	tb.Helper()
	spr, spec := compileNativeLookupCircuit(tb)
	pk, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 1})
	if err != nil {
		tb.Fatal(err)
	}
	var vkBuf, pkBuf bytes.Buffer
	if _, err := vk.WriteTo(&vkBuf); err != nil {
		tb.Fatal(err)
	}
	if _, err := pk.WriteTo(&pkBuf); err != nil {
		tb.Fatal(err)
	}

	return vkBuf.Bytes(), pkBuf.Bytes()
}

func FuzzUnmarshalVKV7(f *testing.F) {
	valid, _, _, _, _ := v7Seeds(f)
	validV8, _ := v8Seeds(f)
	f.Add(valid)
	f.Add(validV8)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(validV8[:5])
	f.Add(valid[:len(valid)-1])
	mut := append([]byte(nil), valid...)
	mut[len(mut)-1] ^= 0xff
	f.Add(mut)

	f.Fuzz(func(_ *testing.T, data []byte) {
		var vk VerifyingKey
		_, _ = vk.ReadFrom(bytes.NewReader(data))
	})
}

func FuzzUnmarshalPKV7(f *testing.F) {
	_, valid, _, _, _ := v7Seeds(f)
	_, validV8 := v8Seeds(f)
	f.Add(valid)
	f.Add(validV8)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(validV8[:5])
	f.Add(valid[:128])
	mut := append([]byte(nil), valid...)
	mut[100] ^= 0xff
	f.Add(mut)

	f.Fuzz(func(_ *testing.T, data []byte) {
		var pk ProvingKey
		_, _ = pk.ReadFrom(bytes.NewReader(data))
	})
}
