/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/rand"
	"slices"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

func encodeProof(tb testing.TB, p *Proof) []byte {
	tb.Helper()
	var buf bytes.Buffer
	n, err := p.WriteTo(&buf)
	if err != nil || n != int64(buf.Len()) {
		tb.Fatalf("WriteTo: n=%d len=%d err=%v", n, buf.Len(), err)
	}

	return buf.Bytes()
}

func sampleProof(tb testing.TB) (fixture, *Proof, []byte) {
	tb.Helper()
	f := newLargerFixture(tb, UniqueDecoding)
	proof, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		tb.Fatal(err)
	}

	return f, proof, encodeProof(tb, proof)
}

func TestProofRoundTrip(t *testing.T) {
	f, proof, enc := sampleProof(t)
	var got Proof
	n, err := got.ReadFrom(bytes.NewReader(enc))
	if err != nil || n != int64(len(enc)) {
		t.Fatalf("ReadFrom: n=%d len=%d err=%v", n, len(enc), err)
	}
	if err := Verify(&got, f.vk, f.public); err != nil {
		t.Fatalf("decoded proof rejected: %v", err)
	}
	if !bytes.Equal(encodeProof(t, &got), enc) {
		t.Fatal("re-encoding differs")
	}
	// the encoding is the counted size plus headers and length fields
	counted := proofSize(proof)
	t.Logf("encoded %d bytes, payload counted by proofSize %d bytes, framing %.2f%%", len(enc), counted, 100*float64(len(enc)-counted)/float64(counted))
	if len(enc) < counted {
		t.Fatal("encoding smaller than its payload")
	}
	// trailing bytes are not consumed
	n, err = got.ReadFrom(bytes.NewReader(append(append([]byte(nil), enc...), 1, 2, 3)))
	if err != nil || n != int64(len(enc)) {
		t.Fatalf("with trailing bytes: n=%d err=%v", n, err)
	}
}

func TestDecodeForVerifyAndRootCache(t *testing.T) {
	f, _, enc := sampleProof(t)
	var dec ProofDecoder

	// First verify warms vk.rootCache; second hits it.
	for i := range 2 {
		p, n, err := dec.DecodeForVerify(enc)
		if err != nil || n != int64(len(enc)) {
			t.Fatalf("iter %d DecodeForVerify: n=%d len=%d err=%v", i, n, len(enc), err)
		}
		if err := Verify(p, f.vk, f.public); err != nil {
			t.Fatalf("iter %d Verify: %v", i, err)
		}
	}

	// Tampering with a Tree 0 sibling digest must still be rejected on a warm RootCache.
	p, _, err := dec.DecodeForVerify(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Opening.Rounds[0].OctopusPaths) > 0 && len(p.Opening.Rounds[0].OctopusPaths[0]) > 0 {
		p.Opening.Rounds[0].OctopusPaths[0][0][0] ^= 0xff
	} else {
		p.Opening.Rounds[0].Queries[0].Paths[0][0][0] ^= 0xff
	}
	if err := Verify(p, f.vk, f.public); err == nil {
		t.Fatal("tampered Merkle sibling was accepted on warm RootCache")
	}

	// Non-canonical scalar bytes (>= modulus) must be rejected by setBytesCanonicalStd.
	var modBytes [fr.Bytes]byte
	binary.BigEndian.PutUint64(modBytes[0:8], frMod3)
	binary.BigEndian.PutUint64(modBytes[8:16], frMod2)
	binary.BigEndian.PutUint64(modBytes[16:24], frMod1)
	binary.BigEndian.PutUint64(modBytes[24:32], frMod0)
	var elem fr.Element
	if setBytesCanonicalStd(&elem, modBytes[:]) {
		t.Fatal("modulus itself must be rejected as non-canonical")
	}
	modBytes[31]--
	if !setBytesCanonicalStd(&elem, modBytes[:]) {
		t.Fatal("modulus-1 must be accepted as canonical")
	}
}

func vkEqual(a, b *VerifyingKey) bool {
	return a.NumVars == b.NumVars &&
		a.NbPublic == b.NbPublic &&
		a.Regime == b.Regime &&
		a.EffectiveLogInvRate() == b.EffectiveLogInvRate() &&
		a.MaxFinalVars == b.MaxFinalVars &&
		a.LookupTableVars == b.LookupTableVars &&
		a.Circuit == b.Circuit &&
		a.Root == b.Root &&
		a.Digest == b.Digest &&
		slices.Equal(a.CommitmentConstraintIndexes, b.CommitmentConstraintIndexes)
}

func TestKeyRoundTrip(t *testing.T) {
	f := newLargerFixture(t, Johnson)
	var vkBuf, pkBuf bytes.Buffer
	if _, err := f.vk.WriteTo(&vkBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pk.WriteTo(&pkBuf); err != nil {
		t.Fatal(err)
	}
	var vk VerifyingKey
	if n, err := vk.ReadFrom(bytes.NewReader(vkBuf.Bytes())); err != nil || n != int64(vkBuf.Len()) {
		t.Fatalf("vk: n=%d err=%v", n, err)
	}
	if !vkEqual(&vk, f.vk) {
		t.Fatal("decoded verifying key differs")
	}
	var pk ProvingKey
	if n, err := pk.ReadFrom(bytes.NewReader(pkBuf.Bytes())); err != nil || n != int64(pkBuf.Len()) {
		t.Fatalf("pk: n=%d err=%v", n, err)
	}
	if !vkEqual(pk.Vk, f.vk) {
		t.Fatal("verifying key inside the decoded proving key differs")
	}
	// a proof made with the decoded proving key verifies under the decoded verifying key
	proof, err := proveWires(&pk, f.public, f.w)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(proof, &vk, f.public); err != nil {
		t.Fatal(err)
	}
	t.Logf("verifying key %d bytes, proving key %d bytes", vkBuf.Len(), pkBuf.Len())
}

func TestKeyDecodingRejects(t *testing.T) {
	f := newFixture(t, UniqueDecoding)
	var vkBuf, pkBuf bytes.Buffer
	if _, err := f.vk.WriteTo(&vkBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pk.WriteTo(&pkBuf); err != nil {
		t.Fatal(err)
	}
	vkEnc, pkEnc := vkBuf.Bytes(), pkBuf.Bytes()
	mod := func(b []byte, i int, v byte) []byte {
		c := append([]byte(nil), b...)
		c[i] = v

		return c
	}
	bad := map[string][]byte{
		"vk: wrong magic":             mod(vkEnc, 0, 'x'),
		"vk: wrong version":           mod(vkEnc, 4, versionV9+1),
		"vk: too many rows":           mod(vkEnc, 8, MaxLogSize+1),
		"vk: unknown regime":          mod(vkEnc, 16, 3),
		"vk: truncated":               vkEnc[:len(vkEnc)-1],
		"vk: too many publics":        mod(vkEnc, 10, 1), // 65536 + … public inputs for 512 rows
		"pk: a table value changed":   mod(pkEnc, len(vkEnc)+40, pkEnc[len(vkEnc)+40]^1),
		"pk: commitment root changed": mod(pkEnc, len(vkEnc)-1, pkEnc[len(vkEnc)-1]^1),
		"pk: truncated":               pkEnc[:len(pkEnc)-1],
	}
	for name, enc := range bad {
		var err error
		if name[:2] == "vk" {
			_, err = new(VerifyingKey).ReadFrom(bytes.NewReader(enc))
		} else {
			_, err = new(ProvingKey).ReadFrom(bytes.NewReader(enc))
		}
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// a changed circuit hash changes the digest: proofs no longer verify
	var vk VerifyingKey
	if _, err := vk.ReadFrom(bytes.NewReader(mod(vkEnc, 20, vkEnc[20]^1))); err != nil {
		t.Fatal(err)
	}
	proof, _ := proveWires(f.pk, f.public, f.w)
	if Verify(proof, &vk, f.public) == nil {
		t.Fatal("proof verified under a key with another circuit hash")
	}
}

// Every strict prefix of a proof fails to decode.
func TestProofTruncation(t *testing.T) {
	_, _, enc := sampleProof(t)
	rng := rand.New(rand.NewSource(1))
	cuts := []int{0, 1, 4, 5, 6, len(enc) - 1, len(enc) - 32, len(enc) - 33}
	for range 300 {
		cuts = append(cuts, rng.Intn(len(enc)))
	}
	for _, c := range cuts {
		if _, err := new(Proof).ReadFrom(bytes.NewReader(enc[:c])); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("prefix of %d bytes: got %v", c, err)
		}
	}
}

// A proof with one bit flipped either fails to decode or fails to verify,
// and never panics. Flips are spread over the whole encoding, and every byte
// of the first 2 KiB (headers, PIOP messages, values) is covered.
func TestProofBitFlips(t *testing.T) {
	f, _, enc := sampleProof(t)
	rng := rand.New(rand.NewSource(2))
	var positions []int
	for i := 0; i < 2048 && i < len(enc); i++ {
		positions = append(positions, i)
	}
	for range 1500 {
		positions = append(positions, rng.Intn(len(enc)))
	}
	decoded, rejectedByDecoder := 0, 0
	for _, pos := range positions {
		mut := append([]byte(nil), enc...)
		mut[pos] ^= 1 << uint(rng.Intn(8))
		var p Proof
		if _, err := p.ReadFrom(bytes.NewReader(mut)); err != nil {
			rejectedByDecoder++

			continue
		}
		decoded++
		if err := Verify(&p, f.vk, f.public); err == nil {
			t.Fatalf("bit flip at byte %d accepted", pos)
		}
	}
	t.Logf("%d flips: %d rejected by the decoder, %d decoded and rejected by Verify", len(positions), rejectedByDecoder, decoded)
}

// Non-canonical field elements are rejected: each value has one encoding.
func TestNonCanonicalElement(t *testing.T) {
	_, _, enc := sampleProof(t)
	mut := append([]byte(nil), enc...)
	// the first field element is WOOD, after magic, version and the w root
	copy(mut[5+32:], bytes.Repeat([]byte{0xff}, fr.Bytes))
	if _, err := new(Proof).ReadFrom(bytes.NewReader(mut)); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("got %v", err)
	}
}

// A few bytes must not make the decoder allocate much: every length is
// bounded and data is read before the next allocation.
func TestHugeLengthsAreRejected(t *testing.T) {
	_, _, enc := sampleProof(t)
	// the first length field is the number of gate sumcheck rounds
	off := 5 + 32 + 32
	mut := append([]byte(nil), enc[:off+4]...)
	copy(mut[off:], []byte{0xff, 0xff, 0xff, 0xff})
	if _, err := new(Proof).ReadFrom(bytes.NewReader(mut)); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("got %v", err)
	}
}

// FuzzProofReadFrom: decoding and verifying arbitrary bytes never panics and
// never accepts anything but the genuine proof.
func FuzzProofReadFrom(f *testing.F) {
	// Proofs are randomized. The fuzzing engine runs this function in several
	// processes, which must all hold the same genuine proof, so the prover's
	// randomness comes from a fixed stream here.
	rnd.Reader = &stream{}
	fx := newFixture(f, UniqueDecoding)
	proof, err := proveWires(fx.pk, fx.public, fx.w)
	if err != nil {
		f.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		f.Fatal(err)
	}
	genuine := buf.Bytes()
	f.Add(genuine)
	f.Add(genuine[:len(genuine)/2])
	f.Add([]byte("ghpP\x05"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Proof
		if _, err := p.ReadFrom(bytes.NewReader(data)); err != nil {
			return
		}
		if Verify(&p, fx.vk, fx.public) == nil {
			var again bytes.Buffer
			if _, err := p.WriteTo(&again); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again.Bytes(), genuine) {
				t.Fatal("a proof other than the genuine one was accepted")
			}
		}
	})
}

// FuzzProofDecoderNoPanic fuzzes ReadFromBytes, ProofDecoder.Decode, and
// ProofDecoder.DecodeForVerify (including arena reuse across calls) against
// untrusted byte slices.
func FuzzProofDecoderNoPanic(f *testing.F) {
	rnd.Reader = &stream{}
	fx := newFixture(f, UniqueDecoding)
	proof, err := proveWires(fx.pk, fx.public, fx.w)
	if err != nil {
		f.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		f.Fatal(err)
	}
	genuine := buf.Bytes()

	f.Add(genuine)
	f.Add([]byte{})
	f.Add(genuine[:len(genuine)/2])
	f.Add([]byte("ghpP\x05"))
	f.Add([]byte("ghpP\x05\xff\xff\xff\xff"))

	var dec ProofDecoder
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Proof
		if _, err := p.ReadFromBytes(data); err == nil {
			_ = Verify(&p, fx.vk, fx.public)
		}
		if dp, _, err := dec.Decode(data); err == nil {
			_ = Verify(dp, fx.vk, fx.public)
		}
		if vp, _, err := dec.DecodeForVerify(data); err == nil {
			_ = Verify(vp, fx.vk, fx.public)
		}
		dec.Reset()
	})
}

// stream is a deterministic source of bytes: sha256 in counter mode.
type stream struct {
	ctr uint64
	buf []byte
}

func (s *stream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.ctr)
		s.ctr++
		h := sha256.Sum256(c[:])
		s.buf = append(s.buf, h[:]...)
	}
	copy(p, s.buf[:len(p)])
	s.buf = s.buf[len(p):]

	return len(p), nil
}

func TestBSB22MarshalRoundTrip(t *testing.T) {
	prevOcto := OctopusProofs()
	prevBatch := BatchedStatement()
	SetOctopusProofs(false)
	SetBatchedStatement(false)
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	}()

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &logDerivLookupCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	w, err := frontend.NewWitness(&logDerivLookupCircuit{Idx: 5, Val: 28}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	// Verify D == 0 still emits version 5.
	f0 := newFixture(t, UniqueDecoding)
	var v5VK bytes.Buffer
	if _, err := f0.vk.WriteTo(&v5VK); err != nil {
		t.Fatal(err)
	}
	if v5VK.Bytes()[4] != version {
		t.Fatalf("D==0 VK version = %d, want %d", v5VK.Bytes()[4], version)
	}
	p0, err := proveWires(f0.pk, f0.public, f0.w)
	if err != nil {
		t.Fatal(err)
	}
	v5Proof := encodeProof(t, p0)
	if v5Proof[4] != version {
		t.Fatalf("D==0 Proof version = %d, want %d", v5Proof[4], version)
	}

	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run(regime.String(), func(t *testing.T) {
			pk, vk, err := Setup(spr, regime)
			if err != nil {
				t.Fatal(err)
			}
			var vkBuf, pkBuf bytes.Buffer
			if _, err := vk.WriteTo(&vkBuf); err != nil {
				t.Fatal(err)
			}
			if vkBuf.Bytes()[4] != versionV6 {
				t.Fatalf("D>0 VK version = %d, want %d", vkBuf.Bytes()[4], versionV6)
			}
			if _, err := pk.WriteTo(&pkBuf); err != nil {
				t.Fatal(err)
			}
			if pkBuf.Bytes()[4] != versionV6 {
				t.Fatalf("D>0 PK version = %d, want %d", pkBuf.Bytes()[4], versionV6)
			}

			var vkDec VerifyingKey
			if n, err := vkDec.ReadFrom(bytes.NewReader(vkBuf.Bytes())); err != nil || n != int64(vkBuf.Len()) {
				t.Fatalf("vk.ReadFrom: n=%d err=%v", n, err)
			}
			if !vkEqual(&vkDec, vk) {
				t.Fatal("decoded v6 verifying key differs")
			}

			var pkDec ProvingKey
			if n, err := pkDec.ReadFrom(bytes.NewReader(pkBuf.Bytes())); err != nil || n != int64(pkBuf.Len()) {
				t.Fatalf("pk.ReadFrom: n=%d err=%v", n, err)
			}
			if !vkEqual(pkDec.Vk, vk) {
				t.Fatal("verifying key inside decoded v6 proving key differs")
			}

			proof, err := Prove(spr, &pkDec, w)
			if err != nil {
				t.Fatal(err)
			}
			enc := encodeProof(t, proof)
			if enc[4] != versionV6 {
				t.Fatalf("D>0 Proof version = %d, want %d", enc[4], versionV6)
			}

			// ReadFrom round-trip.
			var pRead Proof
			if n, err := pRead.ReadFrom(bytes.NewReader(enc)); err != nil || n != int64(len(enc)) {
				t.Fatalf("ReadFrom: n=%d len=%d err=%v", n, len(enc), err)
			}
			if err := Verify(&pRead, &vkDec, public); err != nil {
				t.Fatalf("ReadFrom proof rejected: %v", err)
			}
			if !bytes.Equal(encodeProof(t, &pRead), enc) {
				t.Fatal("v6 proof re-encoding differs")
			}

			// ReadFromBytes round-trip.
			var pBytes Proof
			if n, err := pBytes.ReadFromBytes(enc); err != nil || n != int64(len(enc)) {
				t.Fatalf("ReadFromBytes: n=%d len=%d err=%v", n, len(enc), err)
			}
			if err := Verify(&pBytes, &vkDec, public); err != nil {
				t.Fatalf("ReadFromBytes proof rejected: %v", err)
			}

			// ProofDecoder Decode + DecodeForVerify + Reset + alternating v5/v6 reuse.
			var dec ProofDecoder
			for i := range 2 {
				dp, n, err := dec.Decode(enc)
				if err != nil || n != int64(len(enc)) {
					t.Fatalf("iter %d Decode: n=%d err=%v", i, n, err)
				}
				if err := Verify(dp, &vkDec, public); err != nil {
					t.Fatalf("iter %d Decode Verify: %v", i, err)
				}
				vp, n, err := dec.DecodeForVerify(enc)
				if err != nil || n != int64(len(enc)) {
					t.Fatalf("iter %d DecodeForVerify: n=%d err=%v", i, n, err)
				}
				if err := Verify(vp, &vkDec, public); err != nil {
					t.Fatalf("iter %d DecodeForVerify Verify: %v", i, err)
				}
				// Reuse decoder for v5 proof right after v6 proof.
				vp5, _, err := dec.DecodeForVerify(v5Proof)
				if err != nil {
					t.Fatalf("iter %d v5 DecodeForVerify after v6: %v", i, err)
				}
				if err := Verify(vp5, f0.vk, f0.public); err != nil {
					t.Fatalf("iter %d v5 Verify after v6: %v", i, err)
				}
				dec.Reset()
			}
		})
	}

	// Malformed v6 inputs must be rejected cleanly.
	t.Run("malformed v6", func(t *testing.T) {
		pk, vk, err := Setup(spr, UniqueDecoding)
		if err != nil {
			t.Fatal(err)
		}
		var vkBuf bytes.Buffer
		_, _ = vk.WriteTo(&vkBuf)
		vkEnc := vkBuf.Bytes()

		// v6 VK with 0 commitments.
		zeroCommVK := append([]byte(nil), vkEnc...)
		// Offset of numComms: 5 (header) + 12 (3*u32) + 32 (Circuit) + 32 (Root) = 81.
		binary.BigEndian.PutUint32(zeroCommVK[81:85], 0)
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(zeroCommVK)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v6 VK with 0 commitments: got %v", err)
		}

		// v6 VK with > MaxCommitments.
		tooManyVK := append([]byte(nil), vkEnc...)
		binary.BigEndian.PutUint32(tooManyVK[81:85], piop.MaxCommitments+1)
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(tooManyVK)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v6 VK with too many commitments: got %v", err)
		}

		// v6 VK with out-of-range CommitmentConstraintIndex.
		oobVK := append([]byte(nil), vkEnc...)
		binary.BigEndian.PutUint32(oobVK[85:89], uint32(1<<vk.NumVars))
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(oobVK)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v6 VK with out-of-range commitment index: got %v", err)
		}

		// v6 Proof with 0 commitments or > MaxCommitments.
		proof, err := Prove(spr, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		pEnc := encodeProof(t, proof)

		zeroCommProof := append([]byte(nil), pEnc...)
		binary.BigEndian.PutUint32(zeroCommProof[5:9], 0)
		if _, err := new(Proof).ReadFromBytes(zeroCommProof); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("v6 Proof with 0 commitments: got %v", err)
		}

		tooManyProof := append([]byte(nil), pEnc...)
		binary.BigEndian.PutUint32(tooManyProof[5:9], piop.MaxCommitments+1)
		if _, err := new(Proof).ReadFromBytes(tooManyProof); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("v6 Proof with too many commitments: got %v", err)
		}

		// Truncated v6 proof.
		if _, err := new(Proof).ReadFromBytes(pEnc[:12]); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("truncated v6 Proof: got %v", err)
		}
	})
}

func TestNativeLookupV7Marshal(t *testing.T) {
	prevOcto := OctopusProofs()
	prevBatch := BatchedStatement()
	SetOctopusProofs(false)
	SetBatchedStatement(false)
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	}()

	spr, spec := compileNativeLookupCircuit(t)
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run(regime.String(), func(t *testing.T) {
			pk, vk, err := SetupWithLookups(spr, spec, regime)
			if err != nil {
				t.Fatal(err)
			}

			// VerifyingKey v7 round-trip.
			var vkBuf bytes.Buffer
			n, err := vk.WriteTo(&vkBuf)
			if err != nil || n != int64(vkBuf.Len()) {
				t.Fatalf("VK WriteTo: n=%d len=%d err=%v", n, vkBuf.Len(), err)
			}
			vkEnc := vkBuf.Bytes()
			if vkEnc[4] != versionV7 {
				t.Fatalf("VK version byte = %d, want %d", vkEnc[4], versionV7)
			}
			var gotVK VerifyingKey
			if n, err := gotVK.ReadFrom(bytes.NewReader(vkEnc)); err != nil || n != int64(len(vkEnc)) {
				t.Fatalf("VK ReadFrom: n=%d len=%d err=%v", n, len(vkEnc), err)
			}
			if !vkEqual(vk, &gotVK) {
				t.Fatal("decoded v7 VK differs from original")
			}

			// ProvingKey v7 round-trip + proving with decoded PK.
			var pkBuf bytes.Buffer
			n, err = pk.WriteTo(&pkBuf)
			if err != nil || n != int64(pkBuf.Len()) {
				t.Fatalf("PK WriteTo: n=%d len=%d err=%v", n, pkBuf.Len(), err)
			}
			pkEnc := pkBuf.Bytes()
			if pkEnc[4] != versionV7 {
				t.Fatalf("PK version byte = %d, want %d", pkEnc[4], versionV7)
			}
			var gotPK ProvingKey
			if n, err := gotPK.ReadFrom(bytes.NewReader(pkEnc)); err != nil || n != int64(len(pkEnc)) {
				t.Fatalf("PK ReadFrom: n=%d len=%d err=%v", n, len(pkEnc), err)
			}
			if !vkEqual(pk.Vk, gotPK.Vk) {
				t.Fatal("decoded v7 PK.Vk differs from original")
			}

			// Prove using deserialized PK and verify against deserialized VK.
			proof, err := Prove(spr, &gotPK, w)
			if err != nil {
				t.Fatalf("Prove with decoded v7 PK: %v", err)
			}
			if err := Verify(proof, &gotVK, public); err != nil {
				t.Fatalf("Verify with decoded v7 VK: %v", err)
			}

			// Proof v7 round-trip (ReadFrom, ReadFromBytes, ProofDecoder.Decode, DecodeForVerify).
			pEnc := encodeProof(t, proof)
			if pEnc[4] != versionV7 {
				t.Fatalf("Proof version byte = %d, want %d", pEnc[4], versionV7)
			}

			var gotProof Proof
			if n, err := gotProof.ReadFrom(bytes.NewReader(pEnc)); err != nil || n != int64(len(pEnc)) {
				t.Fatalf("Proof ReadFrom: n=%d len=%d err=%v", n, len(pEnc), err)
			}
			if err := Verify(&gotProof, &gotVK, public); err != nil {
				t.Fatalf("Verify decoded v7 proof (ReadFrom): %v", err)
			}
			if !bytes.Equal(encodeProof(t, &gotProof), pEnc) {
				t.Fatal("v7 proof re-encoding differs")
			}

			var gotProofBytes Proof
			if n, err := gotProofBytes.ReadFromBytes(pEnc); err != nil || n != int64(len(pEnc)) {
				t.Fatalf("Proof ReadFromBytes: n=%d len=%d err=%v", n, len(pEnc), err)
			}
			if err := Verify(&gotProofBytes, &gotVK, public); err != nil {
				t.Fatalf("Verify decoded v7 proof (ReadFromBytes): %v", err)
			}

			var dec ProofDecoder
			for i := range 2 {
				dp, n, err := dec.DecodeForVerify(pEnc)
				if err != nil || n != int64(len(pEnc)) {
					t.Fatalf("iter %d DecodeForVerify: n=%d len=%d err=%v", i, n, len(pEnc), err)
				}
				if err := Verify(dp, &gotVK, public); err != nil {
					t.Fatalf("iter %d Verify DecodeForVerify: %v", i, err)
				}
			}
			dec.Reset()
		})
	}

	// Malformed v7 inputs must be rejected cleanly.
	t.Run("malformed v7", func(t *testing.T) {
		pk, vk, err := SetupWithLookups(spr, spec, Johnson)
		if err != nil {
			t.Fatal(err)
		}
		var vkBuf bytes.Buffer
		_, _ = vk.WriteTo(&vkBuf)
		vkEnc := vkBuf.Bytes()

		// v7 VK with LookupTableVars == 0.
		badVK0 := append([]byte(nil), vkEnc...)
		// Offset of LookupTableVars: 5 (header) + 12 (3*u32) + 32 (Circuit) + 32 (Root) = 81.
		binary.BigEndian.PutUint32(badVK0[81:85], 0)
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(badVK0)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v7 VK with LookupTableVars=0: got %v", err)
		}

		// v7 VK with LookupTableVars > NumVars-2.
		badVKHi := append([]byte(nil), vkEnc...)
		binary.BigEndian.PutUint32(badVKHi[81:85], uint32(vk.NumVars-1)) //nolint:gosec // NumVars >= 3
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(badVKHi)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v7 VK with LookupTableVars=NumVars-1: got %v", err)
		}

		// v7 VK with LookupTableVars too small for CBIP pad.
		badVKSmall := append([]byte(nil), vkEnc...)
		binary.BigEndian.PutUint32(badVKSmall[81:85], 1)
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(badVKSmall)); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v7 VK with LookupTableVars=1: got %v", err)
		}

		// Truncated v7 proof.
		proof, err := Prove(spr, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		pEnc := encodeProof(t, proof)
		if _, err := new(Proof).ReadFromBytes(pEnc[:len(pEnc)/2]); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("truncated v7 Proof: got %v", err)
		}
	})
}

func TestVerifyingKeyRejectsSmallNumVarsForCBIPPad(t *testing.T) {
	for _, numVars := range []uint32{0, 1, 5, 7} {
		var buf bytes.Buffer
		buf.Write(magicVK[:])
		buf.WriteByte(version) // v5
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], numVars)
		binary.BigEndian.PutUint32(hdr[4:8], 0)
		binary.BigEndian.PutUint32(hdr[8:12], uint32(Johnson))
		buf.Write(hdr[:])
		buf.Write(make([]byte, 32))
		buf.Write(make([]byte, 32))

		if _, err := new(VerifyingKey).ReadFrom(&buf); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("v5 VK with NumVars=%d: expected ErrInvalidKey, got %v", numVars, err)
		}
	}
}

func TestNilKeyGuards(t *testing.T) {
	p := &Proof{PIOP: &piop.Proof{WCommit: make([]byte, 32)}}
	if err := Verify(p, nil, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Verify with nil VK: expected ErrInvalidKey, got %v", err)
	}
	var nilPK *ProvingKey
	if _, err := nilPK.WriteTo(&bytes.Buffer{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil PK WriteTo: expected ErrInvalidKey, got %v", err)
	}
	var nilVK *VerifyingKey
	if _, err := nilVK.WriteTo(&bytes.Buffer{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil VK WriteTo: expected ErrInvalidKey, got %v", err)
	}
	var nilProof *Proof
	if _, err := nilProof.WriteTo(&bytes.Buffer{}); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("nil Proof WriteTo: expected ErrInvalidProof, got %v", err)
	}
	if _, err := (&ProvingKey{}).WriteTo(&bytes.Buffer{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty PK WriteTo: expected ErrInvalidKey, got %v", err)
	}
	if err := Verify(p, &VerifyingKey{NumVars: 10, LookupTableVars: -1}, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Verify with negative LookupTableVars: expected ErrInvalidKey, got %v", err)
	}
	if err := Verify(p, &VerifyingKey{NumVars: 10, LookupTableVars: 9}, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Verify with LookupTableVars > NumVars-2: expected ErrInvalidKey, got %v", err)
	}
	if err := Verify(p, &VerifyingKey{NumVars: 10}, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Verify with unset Digest: expected ErrInvalidKey, got %v", err)
	}
	if got, want := piop.PadSizeWithLookups(10, -1), piop.PadSize(10); got != want {
		t.Fatalf("PadSizeWithLookups(10, -1) = %d, want %d", got, want)
	}
}

type lookupTamperCircuit struct {
	X   frontend.Variable `gnark:",public"`
	Y   frontend.Variable
	Col *nativelookup.Collector `gnark:"-"`
}

func (c *lookupTamperCircuit) Define(api frontend.API) error {
	ySq := api.Mul(c.Y, c.Y)
	api.AssertIsDifferent(ySq, 999)
	tbl := c.Col.RegisterTable("double", []uint64{0, 2, 4, 6})
	out := tbl.Lookup(api, c.Y)
	api.AssertIsEqual(out, c.X)

	return nil
}

func TestTamperedProvingKeyLookupSrcRejected(t *testing.T) {
	col := nativelookup.NewCollector()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &lookupTamperCircuit{Col: col})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	spec, err := col.Spec()
	if err != nil {
		t.Fatal(err)
	}
	pk, _, err := SetupWithLookups(spr, spec, UniqueDecoding)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := pk.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	off := len(raw) - 16
	origKCol := binary.BigEndian.Uint32(raw[off : off+4])
	binary.BigEndian.PutUint32(raw[off:off+4], (origKCol+1)%3)

	var pk2 ProvingKey
	if _, err := pk2.ReadFrom(bytes.NewReader(raw)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ReadFrom to reject tampered LookupSrc with ErrInvalidKey, got %v", err)
	}
}

func TestMaxFinalVarsV9MarshalRejects(t *testing.T) {
	prevOcto := OctopusProofs()
	prevBatch := BatchedStatement()
	SetOctopusProofs(false)
	SetBatchedStatement(false)
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	}()

	spr, spec := compileNativeLookupCircuit(t)
	_, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := vk.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	enc := buf.Bytes()
	if enc[4] != versionV9 {
		t.Fatalf("expected versionV9 (%d), got %d", versionV9, enc[4])
	}

	// Layout of v9 VK header:
	// [0:5] magic + ver
	// [5:9] NumVars, [9:13] NbPublic, [13:17] Regime, [17:21] LogInvRate, [21:25] MaxFinalVars
	cases := map[string]func([]byte){
		"MaxFinalVars=0":      func(b []byte) { binary.BigEndian.PutUint32(b[21:25], 0) },
		"MaxFinalVars=9":      func(b []byte) { binary.BigEndian.PutUint32(b[21:25], 9) },
		"LogInvRate=0":        func(b []byte) { binary.BigEndian.PutUint32(b[17:21], 0) },
		"LogInvRate=4":        func(b []byte) { binary.BigEndian.PutUint32(b[17:21], 4) },
		"truncated v9 header": func(b []byte) {},
	}
	for name, mutate := range cases {
		mut := append([]byte(nil), enc...)
		if name == "truncated v9 header" {
			mut = mut[:23]
		} else {
			mutate(mut)
		}
		if _, err := new(VerifyingKey).ReadFrom(bytes.NewReader(mut)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("v9 %s: expected ErrInvalidKey, got %v", name, err)
		}
	}
}

func TestOctopusV9MarshalRoundTrip(t *testing.T) {
	origOcto := whir.OctopusProofs()
	origBatch := BatchedStatement()
	SetBatchedStatement(false)
	defer func() {
		whir.SetOctopusProofs(origOcto)
		SetBatchedStatement(origBatch)
	}()

	// 1. Plain proofs across all 3 regimes.
	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run("plain/"+regime.String(), func(t *testing.T) {
			f := newLargerFixture(t, regime)

			whir.SetOctopusProofs(false)
			pPlain, err := proveWires(f.pk, f.public, f.w)
			if err != nil {
				t.Fatal(err)
			}
			encPlain := encodeProof(t, pPlain)
			if encPlain[4] != version {
				t.Fatalf("non-Octopus plain proof version = %d, want %d", encPlain[4], version)
			}

			whir.SetOctopusProofs(true)
			pOcto, err := proveWires(f.pk, f.public, f.w)
			if err != nil {
				t.Fatal(err)
			}
			encOcto := encodeProof(t, pOcto)
			if encOcto[4] != versionV9 {
				t.Fatalf("Octopus plain proof version = %d, want %d", encOcto[4], versionV9)
			}
			if len(encOcto) >= len(encPlain) {
				t.Fatalf("expected v9 Octopus proof (%d B) < plain v5 proof (%d B)", len(encOcto), len(encPlain))
			}
			t.Logf("%s: plain=%d B, v9_octopus=%d B (saved %d B / %.1f%%)",
				regime, len(encPlain), len(encOcto), len(encPlain)-len(encOcto),
				100*float64(len(encPlain)-len(encOcto))/float64(len(encPlain)))

			// ReadFrom round-trip + re-encode byte-for-byte equality.
			var pRead Proof
			if n, err := pRead.ReadFrom(bytes.NewReader(encOcto)); err != nil || n != int64(len(encOcto)) {
				t.Fatalf("ReadFrom: n=%d len=%d err=%v", n, len(encOcto), err)
			}
			if err := Verify(&pRead, f.vk, f.public); err != nil {
				t.Fatalf("Verify(ReadFrom): %v", err)
			}
			if !bytes.Equal(encodeProof(t, &pRead), encOcto) {
				t.Fatal("v9 re-encoding differs")
			}

			// ReadFromBytes round-trip.
			var pBytes Proof
			if n, err := pBytes.ReadFromBytes(encOcto); err != nil || n != int64(len(encOcto)) {
				t.Fatalf("ReadFromBytes: n=%d len=%d err=%v", n, len(encOcto), err)
			}
			if err := Verify(&pBytes, f.vk, f.public); err != nil {
				t.Fatalf("Verify(ReadFromBytes): %v", err)
			}

			// ProofDecoder Decode + DecodeForVerify (cold & warm RootCache) + alternating v5/v9 reuse.
			var dec ProofDecoder
			for i := range 2 {
				dp, n, err := dec.Decode(encOcto)
				if err != nil || n != int64(len(encOcto)) {
					t.Fatalf("iter %d Decode: n=%d err=%v", i, n, err)
				}
				if err := Verify(dp, f.vk, f.public); err != nil {
					t.Fatalf("iter %d Decode Verify: %v", i, err)
				}
				vp, n, err := dec.DecodeForVerify(encOcto)
				if err != nil || n != int64(len(encOcto)) {
					t.Fatalf("iter %d DecodeForVerify: n=%d err=%v", i, n, err)
				}
				if err := Verify(vp, f.vk, f.public); err != nil {
					t.Fatalf("iter %d DecodeForVerify Verify: %v", i, err)
				}
				vp5, _, err := dec.DecodeForVerify(encPlain)
				if err != nil {
					t.Fatalf("iter %d v5 DecodeForVerify after v9: %v", i, err)
				}
				if err := Verify(vp5, f.vk, f.public); err != nil {
					t.Fatalf("iter %d v5 Verify after v9: %v", i, err)
				}
				dec.Reset()
			}

			// Tamper checks on decoded v9 proof against warm vk.rootCache (must fail with ErrOpening).
			for _, tc := range []struct {
				name   string
				mutate func(*Proof)
			}{
				{
					name: "tampered Octopus digest",
					mutate: func(p *Proof) {
						co := p.Opening.Rounds[0].OctopusPaths[0]
						co[len(co)-1][0] ^= 0x01
					},
				},
				{
					name: "truncated Octopus path",
					mutate: func(p *Proof) {
						co := p.Opening.Rounds[0].OctopusPaths[0]
						p.Opening.Rounds[0].OctopusPaths[0] = co[:len(co)-1]
					},
				},
				{
					name: "trailing Octopus digest",
					mutate: func(p *Proof) {
						p.Opening.Rounds[0].OctopusPaths[0] = append(p.Opening.Rounds[0].OctopusPaths[0], whir.Digest{0x55})
					},
				},
			} {
				vp, _, err := dec.DecodeForVerify(encOcto)
				if err != nil {
					t.Fatal(err)
				}
				tc.mutate(vp)
				if err := Verify(vp, f.vk, f.public); !errors.Is(err, whir.ErrMerkle) {
					t.Fatalf("%s: expected whir.ErrMerkle, got %v", tc.name, err)
				}
			}
		})
	}

	// 2. Native lookup v9 Octopus proof round-trip.
	t.Run("lookup/v9", func(t *testing.T) {
		spr, spec := compileNativeLookupCircuit(t)
		w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		pw, _ := w.Public()
		public := pw.Vector().(fr.Vector)
		pk, vk, err := SetupWithLookups(spr, spec, Johnson)
		if err != nil {
			t.Fatal(err)
		}
		whir.SetOctopusProofs(true)
		proof, err := Prove(spr, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		enc := encodeProof(t, proof)
		if enc[4] != versionV9 {
			t.Fatalf("lookup Octopus proof version = %d, want %d", enc[4], versionV9)
		}
		var dec ProofDecoder
		for range 2 {
			vp, n, err := dec.DecodeForVerify(enc)
			if err != nil || n != int64(len(enc)) {
				t.Fatalf("DecodeForVerify: n=%d err=%v", n, err)
			}
			if err := Verify(vp, vk, public); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		}
	})

	// 3. BSB22 commitment v9 Octopus proof round-trip.
	t.Run("bsb22/v9", func(t *testing.T) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &logDerivLookupCircuit{})
		if err != nil {
			t.Fatal(err)
		}
		spr := ccs.(*cs.SparseR1CS)
		w, err := frontend.NewWitness(&logDerivLookupCircuit{Idx: 5, Val: 28}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		pw, _ := w.Public()
		public := pw.Vector().(fr.Vector)
		pk, vk, err := Setup(spr, Johnson)
		if err != nil {
			t.Fatal(err)
		}
		whir.SetOctopusProofs(true)
		proof, err := Prove(spr, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		enc := encodeProof(t, proof)
		if enc[4] != versionV9 {
			t.Fatalf("bsb22 Octopus proof version = %d, want %d", enc[4], versionV9)
		}
		var got Proof
		if n, err := got.ReadFrom(bytes.NewReader(enc)); err != nil || n != int64(len(enc)) {
			t.Fatalf("ReadFrom: n=%d err=%v", n, err)
		}
		if err := Verify(&got, vk, public); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})

	// 4. Malformed v9 inputs rejected cleanly without OOM or panic.
	t.Run("malformed/v9", func(t *testing.T) {
		badMode := append(append([]byte(nil), magicProof[:]...), versionV9, 0, 0, 0, 3)
		if _, err := new(Proof).ReadFromBytes(badMode); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("bad mode: expected ErrInvalidProof, got %v", err)
		}
		if _, err := new(Proof).ReadFrom(bytes.NewReader(badMode)); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("bad mode stream: expected ErrInvalidProof, got %v", err)
		}
		truncHdr := append(append([]byte(nil), magicProof[:]...), versionV9, 0, 0)
		if _, err := new(Proof).ReadFromBytes(truncHdr); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("truncated v9 header: expected ErrInvalidProof, got %v", err)
		}
	})
}

func TestReaderU32RejectsNegativeMax(t *testing.T) {
	r := &reader{src: []byte{0, 0, 0, 0}}
	_ = r.u32(-1)
	if r.err == nil {
		t.Fatal("expected reader.u32(-1) to fail instead of wrapping max to MaxUint64")
	}
}

func TestVerifyRejectsImpossibleLookupQueryVars(t *testing.T) {
	vkUnpacked := &VerifyingKey{
		NumVars:         8,
		LookupTableVars: 4,
		LookupQueryVars: 1,
	}
	vkUnpacked.Digest = vkUnpacked.digest()
	if err := Verify(&Proof{PIOP: &piop.Proof{WCommit: make([]byte, 32)}, Opening: &whir.Proof{}}, vkUnpacked, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("unpacked kQ=1: got %v, want ErrInvalidKey", err)
	}

	vkPaired := &VerifyingKey{
		NumVars:         8,
		LookupTableVars: 4,
		LookupQueryVars: 2,
		PairedGate:      true,
	}
	vkPaired.Digest = vkPaired.digest()
	if err := Verify(&Proof{PIOP: &piop.Proof{WCommit: make([]byte, 32)}, Opening: &whir.Proof{}}, vkPaired, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("paired kQ=2: got %v, want ErrInvalidKey", err)
	}
}

func TestVersionV12_RoundTripFlagsAndDecoderReuse(t *testing.T) {
	prevOcto := whir.OctopusProofs()
	prevBatch := BatchedStatement()
	t.Cleanup(func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	})

	// 1. Plain circuit: v12 (with and without Octopus) + alternating v12/v5 ProofDecoder reuse.
	fx := newLargerFixture(t, Johnson)

	SetOctopusProofs(false)
	SetBatchedStatement(false)
	pLegacy, err := proveWires(fx.pk, fx.public, fx.w)
	if err != nil {
		t.Fatal(err)
	}
	encLegacy := encodeProof(t, pLegacy)

	var dec ProofDecoder
	for _, octo := range []bool{false, true} {
		SetOctopusProofs(octo)
		SetBatchedStatement(true)
		pV12, err := proveWires(fx.pk, fx.public, fx.w)
		if err != nil {
			t.Fatalf("proveWires v12 octo=%v: %v", octo, err)
		}
		encV12 := encodeProof(t, pV12)
		if encV12[4] != versionV12 {
			t.Fatalf("octo=%v: version byte = %d, want %d", octo, encV12[4], versionV12)
		}

		// Decode v12 then legacy through the SAME ProofDecoder to verify BatchedStatement reset.
		dp12, _, err := dec.DecodeForVerify(encV12)
		if err != nil {
			t.Fatalf("DecodeForVerify v12 octo=%v: %v", octo, err)
		}
		if !dp12.Opening.BatchedStatement {
			t.Fatalf("octo=%v: expected dp12.Opening.BatchedStatement=true", octo)
		}
		if err := Verify(dp12, fx.vk, fx.public); err != nil {
			t.Fatalf("Verify v12 octo=%v: %v", octo, err)
		}

		// Cross-transcript tamper: flipping BatchedStatement on the v12 proof must fail Verify.
		bad := *dp12
		badOpening := *dp12.Opening
		badOpening.BatchedStatement = false
		bad.Opening = &badOpening
		if err := Verify(&bad, fx.vk, fx.public); err == nil {
			t.Fatalf("octo=%v: tampered BatchedStatement=false accepted", octo)
		}

		// Now decode legacy through the SAME ProofDecoder to verify BatchedStatement reset.
		dpLeg, _, err := dec.DecodeForVerify(encLegacy)
		if err != nil {
			t.Fatalf("DecodeForVerify legacy after v12: %v", err)
		}
		if dpLeg.Opening.BatchedStatement {
			t.Fatal("stale BatchedStatement=true leaked across ProofDecoder reuse")
		}
		if err := Verify(dpLeg, fx.vk, fx.public); err != nil {
			t.Fatalf("Verify legacy after v12: %v", err)
		}
	}

	// 2. Native lookup circuit (v12 with lookup mode 2 + Octopus).
	sprLu, specLu := compileNativeLookupCircuit(t)
	pkLu, vkLu, err := SetupWithOptions(sprLu, specLu, SetupOptions{Regime: Johnson, LogInvRate: 2})
	if err != nil {
		t.Fatal(err)
	}
	wLu, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pubLu, err := wLu.Public()
	if err != nil {
		t.Fatal(err)
	}
	SetOctopusProofs(true)
	SetBatchedStatement(true)
	pLuV12, err := Prove(sprLu, pkLu, wLu)
	if err != nil {
		t.Fatal(err)
	}
	encLuV12 := encodeProof(t, pLuV12)
	if encLuV12[4] != versionV12 {
		t.Fatalf("lookup v12 version = %d, want %d", encLuV12[4], versionV12)
	}
	var gotLu Proof
	if _, err := gotLu.ReadFrom(bytes.NewReader(encLuV12)); err != nil {
		t.Fatalf("ReadFrom lookup v12: %v", err)
	}
	if err := Verify(&gotLu, vkLu, pubLu.Vector().(fr.Vector)); err != nil {
		t.Fatalf("Verify lookup v12: %v", err)
	}

	// 3. Malformed v12 headers must be rejected with ErrInvalidProof.
	badCases := []struct {
		name  string
		flags byte
	}{
		{"missing_batched_bit", 0},
		{"invalid_mode_3", 16 | 3},
		{"paired_without_lookup_mode_0", 16 | 8},
		{"paired_without_lookup_mode_1", 16 | 8 | 1},
		{"unknown_flag_bit_5", 32 | 16},
	}
	for _, bc := range badCases {
		raw := append(append([]byte(nil), magicProof[:]...), versionV12, 0, 0, 0, bc.flags)
		if _, err := new(Proof).ReadFromBytes(raw); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s: expected ErrInvalidProof, got %v", bc.name, err)
		}
		if _, _, err := dec.Decode(raw); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s (decoder): expected ErrInvalidProof, got %v", bc.name, err)
		}
	}
}

func TestProofV13LocalVK(t *testing.T) {
	prevOcto := OctopusProofs()
	prevBatched := BatchedStatement()
	prevLocal := LocalVKProofs()
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatched)
		SetLocalVKProofs(prevLocal)
	}()

	SetOctopusProofs(true)
	SetBatchedStatement(true)

	f := newLargerFixture(t, UniqueDecoding)

	// 1. Non-pinned proving key emits v12 even when LocalVKProofs is true.
	SetLocalVKProofs(true)
	pUnpinned, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		t.Fatal(err)
	}
	encV12 := encodeProof(t, pUnpinned)
	if encV12[4] != versionV12 {
		t.Fatalf("unpinned pk emitted version %d, want %d", encV12[4], versionV12)
	}

	// 2. Pinned proving key emits v13 (significantly smaller than v12).
	f.pk.SetPinnedLocalVK(true)
	defer f.pk.SetPinnedLocalVK(false)
	pV13, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		t.Fatal(err)
	}
	encV13 := encodeProof(t, pV13)
	if encV13[4] != versionV13 {
		t.Fatalf("pinned pk emitted version %d, want %d", encV13[4], versionV13)
	}
	if len(encV13) >= len(encV12) {
		t.Fatalf("v13 proof (%d B) should be smaller than v12 proof (%d B)", len(encV13), len(encV12))
	}
	t.Logf("v12=%d B, v13=%d B (saved %.1f%%)", len(encV12), len(encV13), 100*float64(len(encV12)-len(encV13))/float64(len(encV12)))

	// 3. Verifier WITHOUT LocalTree0 must reject v13.
	if err := Verify(pV13, f.vk, f.public); err == nil {
		t.Fatal("v13 proof was accepted by vk without LocalTree0")
	}

	// 4. Attach LocalTree0 and verify via BOTH ReadFrom (Montgomery) and DecodeForVerify (StdLeaves).
	if err := AttachLocalTree0(f.pk, f.vk); err != nil {
		t.Fatalf("AttachLocalTree0: %v", err)
	}
	if !f.vk.HasLocalTree0() {
		t.Fatal("HasLocalTree0 should be true after AttachLocalTree0")
	}
	var gotMont Proof
	if _, err := gotMont.ReadFromBytes(encV13); err != nil {
		t.Fatalf("ReadFromBytes v13: %v", err)
	}
	if err := Verify(&gotMont, f.vk, f.public); err != nil {
		t.Fatalf("Verify v13 (ReadFromBytes/Montgomery): %v", err)
	}
	var dec ProofDecoder
	gotStd, n, err := dec.DecodeForVerify(encV13)
	if err != nil || n != int64(len(encV13)) {
		t.Fatalf("DecodeForVerify v13: n=%d len=%d err=%v", n, len(encV13), err)
	}
	if err := Verify(gotStd, f.vk, f.public); err != nil {
		t.Fatalf("Verify v13 (DecodeForVerify/StdLeaves): %v", err)
	}

	// 5. v12 proof still verifies on a vk that has LocalTree0 attached, and
	// alternating v13 -> v12 -> v13 on the same ProofDecoder without Reset() works.
	gotV12, _, err := dec.DecodeForVerify(encV12)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(gotV12, f.vk, f.public); err != nil {
		t.Fatalf("Verify v12 with LocalTree0 attached: %v", err)
	}
	gotV13Again, _, err := dec.DecodeForVerify(encV13)
	if err != nil {
		t.Fatalf("DecodeForVerify v13 after v12: %v", err)
	}
	if err := Verify(gotV13Again, f.vk, f.public); err != nil {
		t.Fatalf("Verify v13 after v12 on reused ProofDecoder: %v", err)
	}

	// 5b. v13 round-trip with NativeLookups + PairedGate (flags 32|16|8|4|2 = 62)
	// and AttachLocalTree0 root-mismatch / nil-key error checks.
	sprLu, specLu := compileNativeLookupCircuit(t)
	pkLu, vkLu, err := SetupWithOptions(sprLu, specLu, SetupOptions{Regime: Johnson, LogInvRate: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := AttachLocalTree0(nil, vkLu); err == nil {
		t.Fatal("AttachLocalTree0(nil, vk) must fail")
	}
	if err := AttachLocalTree0(f.pk, vkLu); err == nil {
		t.Fatal("AttachLocalTree0 with mismatched pk/vk root must fail")
	}
	if err := AttachLocalTree0(pkLu, vkLu); err != nil {
		t.Fatalf("AttachLocalTree0 lookup: %v", err)
	}
	pkLu.SetPinnedLocalVK(true)
	wLu, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pubLu, err := wLu.Public()
	if err != nil {
		t.Fatal(err)
	}
	pLuV13, err := Prove(sprLu, pkLu, wLu)
	if err != nil {
		t.Fatal(err)
	}
	encLuV13 := encodeProof(t, pLuV13)
	if encLuV13[4] != versionV13 {
		t.Fatalf("lookup v13 version = %d, want %d", encLuV13[4], versionV13)
	}
	gotLuV13, _, err := dec.DecodeForVerify(encLuV13)
	if err != nil {
		t.Fatalf("DecodeForVerify lookup v13: %v", err)
	}
	if err := Verify(gotLuV13, vkLu, pubLu.Vector().(fr.Vector)); err != nil {
		t.Fatalf("Verify lookup v13: %v", err)
	}

	// 6. Proof-stripping / version malleability check: stripping tree 0 from a
	// v12 proof and flipping OmitTree0=true must fail transcript verification.
	var stripped Proof
	if _, err := stripped.ReadFromBytes(encV12); err != nil {
		t.Fatal(err)
	}
	stripped.Opening.OmitTree0 = true
	if len(stripped.Opening.Rounds) > 0 {
		for j := range stripped.Opening.Rounds[0].Queries {
			stripped.Opening.Rounds[0].Queries[j].Leaves[0] = nil
			stripped.Opening.Rounds[0].Queries[j].Salts[0] = nil
		}
		stripped.Opening.Rounds[0].OctopusPaths[0] = nil
	} else {
		for j := range stripped.Opening.FinalQueries {
			stripped.Opening.FinalQueries[j].Leaves[0] = nil
			stripped.Opening.FinalQueries[j].Salts[0] = nil
		}
		stripped.Opening.FinalOctopusPaths[0] = nil
	}
	if err := Verify(&stripped, f.vk, f.public); err == nil {
		t.Fatal("stripped v12->v13 proof was accepted (malleability)")
	}

	// 7. Malformed v13 headers must be rejected with ErrInvalidProof.
	badV13 := []struct {
		name  string
		flags byte
	}{
		{"missing_omit_bit", 16 | 4},
		{"missing_octopus_bit", 32 | 16},
		{"missing_batched_bit", 32 | 4},
		{"invalid_mode_3", 32 | 16 | 4 | 3},
		{"paired_without_lookup", 32 | 16 | 8 | 4},
		{"unknown_flag_bit_6", 64 | 32 | 16 | 4},
	}
	for _, bc := range badV13 {
		raw := append(append([]byte(nil), magicProof[:]...), versionV13, 0, 0, 0, bc.flags)
		if _, err := new(Proof).ReadFromBytes(raw); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s: expected ErrInvalidProof, got %v", bc.name, err)
		}
		if _, _, err := dec.DecodeForVerify(raw); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s (decoder): expected ErrInvalidProof, got %v", bc.name, err)
		}
	}
}
