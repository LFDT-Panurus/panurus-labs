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
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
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
	p.Opening.Rounds[0].Queries[0].Paths[0][0][0] ^= 0xff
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
	if vk != *f.vk {
		t.Fatal("decoded verifying key differs")
	}
	var pk ProvingKey
	if n, err := pk.ReadFrom(bytes.NewReader(pkBuf.Bytes())); err != nil || n != int64(pkBuf.Len()) {
		t.Fatalf("pk: n=%d err=%v", n, err)
	}
	if *pk.Vk != *f.vk {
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
		"vk: wrong version":           mod(vkEnc, 4, 9),
		"vk: too many rows":           mod(vkEnc, 8, MaxLogSize+1),
		"vk: unknown regime":          mod(vkEnc, 16, 2),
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
