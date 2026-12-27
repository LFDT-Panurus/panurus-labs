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

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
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

func v9OctopusProofSeed(tb testing.TB) []byte {
	tb.Helper()
	origOcto := whir.OctopusProofs()
	whir.SetOctopusProofs(true)
	defer whir.SetOctopusProofs(origOcto)

	spr, spec := compileNativeLookupCircuit(tb)
	pk, _, err := SetupWithLookups(spr, spec, Johnson)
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

	return encodeProof(tb, proof)
}

func v12ProofSeed(tb testing.TB) []byte {
	tb.Helper()
	spr, spec := compileNativeLookupCircuit(tb)
	pk, _, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 2})
	if err != nil {
		tb.Fatal(err)
	}
	prevOcto := whir.OctopusProofs()
	prevBatch := BatchedStatement()
	SetOctopusProofs(true)
	SetBatchedStatement(true)
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	}()
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		tb.Fatal(err)
	}
	proof, err := Prove(spr, pk, w)
	if err != nil {
		tb.Fatal(err)
	}

	return encodeProof(tb, proof)
}

func FuzzUnmarshalProofV7(f *testing.F) {
	_, _, valid, vk, pub := v7Seeds(f)
	validV9 := v9OctopusProofSeed(f)
	validV12 := v12ProofSeed(f)
	f.Add(valid)
	f.Add(validV9)
	f.Add(validV12)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(validV9[:5])
	f.Add(validV9[:9])
	f.Add(validV12[:5])
	f.Add(validV12[:9])
	f.Add(valid[:len(valid)/2])
	f.Add(validV9[:len(validV9)/2])
	f.Add(validV12[:len(validV12)/2])
	mut := append([]byte(nil), valid...)
	mut[len(mut)-1] ^= 0xff
	f.Add(mut)
	mutV9 := append([]byte(nil), validV9...)
	mutV9[len(mutV9)-1] ^= 0xff
	f.Add(mutV9)
	mutV12 := append([]byte(nil), validV12...)
	mutV12[len(mutV12)-1] ^= 0xff
	f.Add(mutV12)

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
		if dp, _, err := dec.Decode(data); err == nil {
			_ = Verify(dp, vk, pub)
		}
		dec.Reset()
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

func v9Seeds(tb testing.TB) (vkBytes, pkBytes []byte) {
	tb.Helper()
	spr, spec := compileNativeLookupCircuit(tb)
	pk, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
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
	validV9, _ := v9Seeds(f)
	f.Add(valid)
	f.Add(validV8)
	f.Add(validV9)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(validV8[:5])
	f.Add(validV9[:5])
	f.Add(valid[:len(valid)-1])
	mut := append([]byte(nil), valid...)
	mut[len(mut)-1] ^= 0xff
	f.Add(mut)
	mutV9 := append([]byte(nil), validV9...)
	mutV9[len(mutV9)-1] ^= 0xff
	f.Add(mutV9)

	f.Fuzz(func(_ *testing.T, data []byte) {
		var vk VerifyingKey
		_, _ = vk.ReadFrom(bytes.NewReader(data))
	})
}

func FuzzUnmarshalPKV7(f *testing.F) {
	_, valid, _, _, _ := v7Seeds(f)
	_, validV8 := v8Seeds(f)
	_, validV9 := v9Seeds(f)
	f.Add(valid)
	f.Add(validV8)
	f.Add(validV9)
	f.Add([]byte{})
	f.Add(valid[:5])
	f.Add(validV8[:5])
	f.Add(validV9[:5])
	f.Add(valid[:128])
	mut := append([]byte(nil), valid...)
	mut[100] ^= 0xff
	f.Add(mut)

	f.Fuzz(func(_ *testing.T, data []byte) {
		var pk ProvingKey
		_, _ = pk.ReadFrom(bytes.NewReader(data))
	})
}
