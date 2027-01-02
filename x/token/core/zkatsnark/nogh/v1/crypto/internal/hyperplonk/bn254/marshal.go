/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"encoding/binary"
	"io"
	"math"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// Binary encodings of keys and proofs.
//
// Rules of the format:
//
//   - Every object starts with a 4-byte magic and a version byte.
//   - Integers are 4-byte big-endian. Field elements are 32-byte big-endian
//     and must be canonical (below the modulus): each value has one encoding.
//   - Every variable-length part is preceded by its length, and every length
//     is checked against a fixed bound before anything is allocated, so a
//     short malicious input cannot make the decoder allocate much. Memory
//     use follows the amount of data actually present.
//   - Decoding checks the shape only. Whether a proof is valid is decided by
//     Verify, which checks every length again against the verifying key.

// MaxLogSize bounds log₂ of the number of rows accepted when decoding a key.
// Decoding a proving key recomputes the commitment, which encodes two
// polynomials of 2^(MaxLogSize+3) values at rate 1/8: about 1 GB at 17.
const MaxLogSize = 17

const (
	version    = 5
	versionV6  = 6
	versionV7  = 7
	versionV8  = 8
	versionV9  = 9
	versionV10 = 10
	versionV11 = 11
	versionV12 = 12
	versionV13 = 13
)

var (
	magicVK    = [4]byte{'g', 'h', 'p', 'V'}
	magicPK    = [4]byte{'g', 'h', 'p', 'K'}
	magicProof = [4]byte{'g', 'h', 'p', 'P'}
)

// ErrInvalidKey is returned (wrapped) when a decoded key is inconsistent.
var ErrInvalidKey = errors.New("hyperplonk: invalid key encoding")

// Bounds on the variable-length parts of a proof. They exceed what any
// supported size produces (PLAN.md, D7: k = 4, at most 26 variables).
const (
	maxRounds  = 32   // sumcheck rounds in one message group
	maxDegree  = 8    // values per sumcheck round
	maxPolys   = 16   // rows of the evaluation table
	maxPoints  = 64   // columns of the evaluation table (forms)
	maxIter    = 32   // WHIR iterations
	maxQueries = 1024 // openings per oracle
	maxTrees   = 8    // commitments opened per query
	maxLeaf    = 1024 // field elements per leaf
	maxPath    = 64   // digests per Merkle path
	maxFinal   = 256  // values of the final polynomial
	readChunk  = 1 << 12
)

type writer struct {
	w    io.Writer
	n    int64
	err  error
	buf  [4096]byte
	nBuf int
}

func (w *writer) flush() {
	if w.err != nil || w.nBuf == 0 {
		return
	}
	k, err := w.w.Write(w.buf[:w.nBuf])
	w.n += int64(k)
	w.nBuf = 0
	if err != nil {
		w.err = err
	}
}

func (w *writer) bytes(b []byte) {
	if w.err != nil || len(b) == 0 {
		return
	}
	if w.nBuf+len(b) <= len(w.buf) {
		w.nBuf += copy(w.buf[w.nBuf:], b)

		return
	}
	w.flush()
	if w.err != nil {
		return
	}
	if len(b) < len(w.buf) {
		w.nBuf = copy(w.buf[:], b)

		return
	}
	k, err := w.w.Write(b)
	w.n += int64(k)
	w.err = err
}

func (w *writer) u32(v int) {
	if w.err != nil {
		return
	}
	if v < 0 || v > math.MaxUint32 {
		w.err = errors.Errorf("hyperplonk: length %d does not fit in 32 bits", v)

		return
	}
	if w.nBuf+4 > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	binary.BigEndian.PutUint32(w.buf[w.nBuf:w.nBuf+4], uint32(v))
	w.nBuf += 4
}

func (w *writer) elem(e *fr.Element) {
	if w.err != nil {
		return
	}
	if w.nBuf+fr.Bytes > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	b := e.Bytes()
	copy(w.buf[w.nBuf:w.nBuf+fr.Bytes], b[:])
	w.nBuf += fr.Bytes
}

func (w *writer) elems(es []fr.Element) {
	w.u32(len(es))
	for i := range es {
		w.elem(&es[i])
	}
}

func (w *writer) elemStd(e *fr.Element) {
	if w.err != nil {
		return
	}
	if w.nBuf+fr.Bytes > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	dst := w.buf[w.nBuf : w.nBuf+fr.Bytes]
	binary.BigEndian.PutUint64(dst[0:8], e[3])
	binary.BigEndian.PutUint64(dst[8:16], e[2])
	binary.BigEndian.PutUint64(dst[16:24], e[1])
	binary.BigEndian.PutUint64(dst[24:32], e[0])
	w.nBuf += fr.Bytes
}

func (w *writer) elemsStd(es []fr.Element) {
	w.u32(len(es))
	for i := range es {
		w.elemStd(&es[i])
	}
}

func (w *writer) rounds(rs [][]fr.Element) {
	w.u32(len(rs))
	for _, r := range rs {
		w.elems(r)
	}
}

type proofArena struct {
	elems      []fr.Element
	elemSlices [][]fr.Element
	digests    []whir.Digest
	digestRows [][]whir.Digest
	salts      []byte
	saltRows   [][]byte
	queries    []whir.Query
}

func (a *proofArena) reset() {
	clear(a.elemSlices)
	clear(a.digestRows)
	clear(a.saltRows)
	clear(a.queries)
	a.elems = a.elems[:0]
	a.elemSlices = a.elemSlices[:0]
	a.digests = a.digests[:0]
	a.digestRows = a.digestRows[:0]
	a.salts = a.salts[:0]
	a.saltRows = a.saltRows[:0]
	a.queries = a.queries[:0]
}

// Reset clears pointer-bearing arena slices so a pooled ProofDecoder does not
// retain references to decoded proof slices between calls.
func (d *ProofDecoder) Reset() {
	d.arena.reset()
	d.piop.BCommits = nil
	d.piop.BOOD = nil
	d.piop.QcpEvals = nil
	d.piop.BEvals = nil
	d.piop.PairedGateEvals = nil
	d.piop.Lookup = nil
	clear(d.lookup.QueryLayers)
	d.lookup.QueryLayers = d.lookup.QueryLayers[:0]
	clear(d.lookup.TableLayers)
	d.lookup.TableLayers = d.lookup.TableLayers[:0]
	clear(d.piop.Layers)
	d.piop.Layers = d.piop.Layers[:0]
	clear(d.proof.Values)
	d.proof.Values = d.proof.Values[:0]
	clear(d.opening.Rounds)
	d.opening.Rounds = d.opening.Rounds[:0]
	d.opening.BatchedStatement = false
	d.opening.OmitTree0 = false
	d.opening.FinalOctopusPaths = nil
}

// ApproxCapBytes returns an approximate byte capacity currently retained by
// the decoder's reusable arenas, allowing pool callers to drop oversized
// decoders.
func (d *ProofDecoder) ApproxCapBytes() int {
	const (
		sliceHdrBytes = 24
		queryBytes    = 80 // 3 slice headers (72 B) + bool + padding
	)

	return cap(d.arena.elems)*fr.Bytes +
		cap(d.arena.digests)*len(whir.Digest{}) +
		cap(d.arena.salts) +
		(cap(d.arena.elemSlices)+cap(d.arena.digestRows)+cap(d.arena.saltRows))*sliceHdrBytes +
		cap(d.arena.queries)*queryBytes
}

func (a *proofArena) allocElems(n, maxCap int) []fr.Element {
	if n == 0 {
		return nil
	}
	if cap(a.elems)-len(a.elems) < n {
		need := len(a.elems) + n
		newCap := max(need, min(max(cap(a.elems)*2, 1024), max(need, maxCap)))
		a.elems = make([]fr.Element, 0, newCap)
	}
	start := len(a.elems)
	a.elems = a.elems[:start+n]

	return a.elems[start : start+n : start+n]
}

func (a *proofArena) allocElemSlices(n int) [][]fr.Element {
	if n == 0 {
		return nil
	}
	if cap(a.elemSlices)-len(a.elemSlices) < n {
		a.elemSlices = make([][]fr.Element, 0, max(n, max(cap(a.elemSlices)*2, 256)))
	}
	start := len(a.elemSlices)
	a.elemSlices = a.elemSlices[:start+n]

	return a.elemSlices[start : start+n : start+n]
}

func (a *proofArena) allocDigests(n, maxCap int) []whir.Digest {
	if n == 0 {
		return nil
	}
	if cap(a.digests)-len(a.digests) < n {
		need := len(a.digests) + n
		newCap := max(need, min(max(cap(a.digests)*2, 512), max(need, maxCap)))
		a.digests = make([]whir.Digest, 0, newCap)
	}
	start := len(a.digests)
	a.digests = a.digests[:start+n]

	return a.digests[start : start+n : start+n]
}

func (a *proofArena) allocDigestRows(n int) [][]whir.Digest {
	if n == 0 {
		return nil
	}
	if cap(a.digestRows)-len(a.digestRows) < n {
		a.digestRows = make([][]whir.Digest, 0, max(n, max(cap(a.digestRows)*2, 256)))
	}
	start := len(a.digestRows)
	a.digestRows = a.digestRows[:start+n]

	return a.digestRows[start : start+n : start+n]
}

func (a *proofArena) allocSalts(n, maxCap int) []byte {
	if n == 0 {
		return nil
	}
	if cap(a.salts)-len(a.salts) < n {
		need := len(a.salts) + n
		newCap := max(need, min(max(cap(a.salts)*2, 1024), max(need, maxCap)))
		a.salts = make([]byte, 0, newCap)
	}
	start := len(a.salts)
	a.salts = a.salts[:start+n]

	return a.salts[start : start+n : start+n]
}

func (a *proofArena) allocSaltRows(n int) [][]byte {
	if n == 0 {
		return nil
	}
	if cap(a.saltRows)-len(a.saltRows) < n {
		a.saltRows = make([][]byte, 0, max(n, max(cap(a.saltRows)*2, 256)))
	}
	start := len(a.saltRows)
	a.saltRows = a.saltRows[:start+n]

	return a.saltRows[start : start+n : start+n]
}

func (a *proofArena) allocQueries(n int) []whir.Query {
	if n == 0 {
		return nil
	}
	if cap(a.queries)-len(a.queries) < n {
		a.queries = make([]whir.Query, 0, max(n, max(cap(a.queries)*2, 256)))
	}
	start := len(a.queries)
	a.queries = a.queries[:start+n]

	return a.queries[start : start+n : start+n]
}

// ProofDecoder decodes serialized Proofs reusing internal backing slices across
// calls. A ProofDecoder is not safe for concurrent use, and the returned *Proof
// shares memory with the decoder until the next Decode call.
type ProofDecoder struct {
	proof           Proof
	piop            piop.Proof
	lookup          piop.LookupProof
	opening         whir.Proof
	wCommit         [len(whir.Digest{})]byte
	bCommits        [piop.MaxCommitments][len(whir.Digest{})]byte
	bCommitSlices   [piop.MaxCommitments][]byte
	bOOD            [piop.MaxCommitments]fr.Element
	qcpEvals        [piop.MaxCommitments]fr.Element
	bEvals          [piop.MaxCommitments]fr.Element
	pairedGateEvals [8]fr.Element
	arena           proofArena
}

const (
	// BN254 scalar field modulus r in little-endian 64-bit limbs.
	frMod0 = 0x43e1f593f0000001
	frMod1 = 0x2833e84879b97091
	frMod2 = 0xb85045b68181585d
	frMod3 = 0x30644e72e131a029
)

// setBytesCanonicalStd parses a 32-byte big-endian canonical BN254 scalar into
// dst in standard (non-Montgomery) form, skipping the toMont multiplication.
// Returns false if the value is >= modulus.
func setBytesCanonicalStd(dst *fr.Element, b []byte) bool {
	e3 := binary.BigEndian.Uint64(b[0:8])
	e2 := binary.BigEndian.Uint64(b[8:16])
	e1 := binary.BigEndian.Uint64(b[16:24])
	e0 := binary.BigEndian.Uint64(b[24:32])
	if e3 >= frMod3 {
		if e3 > frMod3 || e2 > frMod2 || (e2 == frMod2 && (e1 > frMod1 || (e1 == frMod1 && e0 >= frMod0))) {
			return false
		}
	}
	dst[0], dst[1], dst[2], dst[3] = e0, e1, e2, e3

	return true
}

type reader struct {
	r         io.Reader
	src       []byte // non-nil when decoding directly from a byte slice
	pos       int
	n         int64
	err       error
	buf       [fr.Bytes]byte
	arena     *proofArena
	stdLeaves bool // decode query leaves in standard (non-Montgomery) form
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = errors.Errorf(format, args...)
	}
}

func (r *reader) bytes(b []byte) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		if len(r.src)-r.pos < len(b) {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		copy(b, r.src[r.pos:r.pos+len(b)])
		r.pos += len(b)
		r.n += int64(len(b))

		return
	}
	k, err := io.ReadFull(r.r, b)
	r.n += int64(k)
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		r.err = err
	}
}

// u32 reads an integer and fails if it exceeds max.
func (r *reader) u32(max int) int {
	if r.err != nil {
		return 0
	}
	var v uint32
	if r.src != nil {
		if len(r.src)-r.pos < 4 {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return 0
		}
		v = binary.BigEndian.Uint32(r.src[r.pos : r.pos+4])
		r.pos += 4
		r.n += 4
	} else {
		r.bytes(r.buf[:4])
		if r.err != nil {
			return 0
		}
		v = binary.BigEndian.Uint32(r.buf[:4])
	}
	if max < 0 || uint64(v) > uint64(max) {
		r.fail("length %d exceeds the bound %d", v, max)

		return 0
	}

	return int(v)
}

func (r *reader) elem(e *fr.Element) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		if len(r.src)-r.pos < fr.Bytes {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		b := r.src[r.pos : r.pos+fr.Bytes]
		r.pos += fr.Bytes
		r.n += fr.Bytes
		if err := e.SetBytesCanonical(b); err != nil {
			r.fail("non-canonical field element")
		}

		return
	}
	r.bytes(r.buf[:])
	if r.err != nil {
		return
	}
	if err := e.SetBytesCanonical(r.buf[:]); err != nil {
		r.fail("non-canonical field element")
	}
}

// elemsIntoStd decodes len(dst) canonical field elements in standard
// (non-Montgomery) form directly from r.src.
func (r *reader) elemsIntoStd(dst []fr.Element) {
	if r.err != nil {
		return
	}
	need := len(dst) * fr.Bytes
	if len(r.src)-r.pos < need {
		r.n += int64(len(r.src) - r.pos)
		r.pos = len(r.src)
		r.err = io.ErrUnexpectedEOF

		return
	}
	b := r.src[r.pos : r.pos+need]
	for i := range dst {
		if !setBytesCanonicalStd(&dst[i], b[i*fr.Bytes:(i+1)*fr.Bytes]) {
			r.pos += (i + 1) * fr.Bytes
			r.n += int64((i + 1) * fr.Bytes)
			r.fail("non-canonical field element")

			return
		}
	}
	r.pos += need
	r.n += int64(need)
}

// elemsInto decodes n field elements directly into dst (which must have len >= n).
func (r *reader) elemsInto(dst []fr.Element) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		need := len(dst) * fr.Bytes
		if len(r.src)-r.pos < need {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		b := r.src[r.pos : r.pos+need]
		for i := range dst {
			if err := dst[i].SetBytesCanonical(b[i*fr.Bytes : (i+1)*fr.Bytes]); err != nil {
				r.pos += (i + 1) * fr.Bytes
				r.n += int64((i + 1) * fr.Bytes)
				r.fail("non-canonical field element")

				return
			}
		}
		r.pos += need
		r.n += int64(need)

		return
	}
	for i := range dst {
		r.elem(&dst[i])
		if r.err != nil {
			return
		}
	}
}

// elemsN reads n field elements, growing the slice in bounded steps.
func (r *reader) elemsN(n int) []fr.Element {
	if r.err != nil {
		return nil
	}
	if r.src != nil {
		need := n * fr.Bytes
		if len(r.src)-r.pos < need {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return nil
		}
		var out []fr.Element
		if r.arena != nil {
			out = r.arena.allocElems(n, len(r.src)/fr.Bytes)
		} else {
			out = make([]fr.Element, n)
		}
		r.elemsInto(out)
		if r.err != nil {
			return nil
		}

		return out
	}
	out := make([]fr.Element, 0, min(n, readChunk))
	for len(out) < n && r.err == nil {
		var e fr.Element
		r.elem(&e)
		out = append(out, e)
	}
	if r.err != nil {
		return nil
	}

	return out
}

func (r *reader) elems(max int) []fr.Element { return r.elemsN(r.u32(max)) }

func (r *reader) rounds() [][]fr.Element {
	n := r.u32(maxRounds)
	if r.err != nil || n == 0 {
		return nil
	}
	var out [][]fr.Element
	if r.arena != nil {
		out = r.arena.allocElemSlices(n)[:0]
	} else {
		out = make([][]fr.Element, 0, n)
	}
	for i := 0; i < n && r.err == nil; i++ {
		out = append(out, r.elems(maxDegree))
	}

	return out
}

func (r *reader) header(magic [4]byte) byte {
	r.bytes(r.buf[:5])
	if r.err == nil && ([4]byte(r.buf[:4]) != magic || (r.buf[4] != version && r.buf[4] != versionV6 && r.buf[4] != versionV7 && r.buf[4] != versionV9 && r.buf[4] != versionV11 && r.buf[4] != versionV12 && r.buf[4] != versionV13)) {
		r.fail("wrong magic or version")

		return 0
	}

	return r.buf[4]
}

func (r *reader) headerKey(magic [4]byte) byte {
	r.bytes(r.buf[:5])
	if r.err == nil && ([4]byte(r.buf[:4]) != magic || (r.buf[4] != version && r.buf[4] != versionV6 && r.buf[4] != versionV7 && r.buf[4] != versionV8 && r.buf[4] != versionV9 && r.buf[4] != versionV10 && r.buf[4] != versionV11)) {
		r.fail("wrong magic or version")

		return 0
	}

	return r.buf[4]
}

// ---------------------------------------------------------------------------
// VerifyingKey

func (vk *VerifyingKey) write(w *writer, ver byte) {
	w.u32(vk.NumVars)
	w.u32(vk.NbPublic)
	w.u32(int(vk.Regime))
	if ver == versionV8 || ver == versionV9 || ver == versionV10 || ver == versionV11 {
		w.u32(vk.EffectiveLogInvRate())
	}
	if ver == versionV9 || ver == versionV10 || ver == versionV11 {
		w.u32(vk.MaxFinalVars)
	}
	w.bytes(vk.Circuit[:])
	w.bytes(vk.Root[:])
	switch ver {
	case versionV6:
		w.u32(len(vk.CommitmentConstraintIndexes))
		for _, ci := range vk.CommitmentConstraintIndexes {
			w.u32(ci)
		}
	case versionV7:
		w.u32(vk.LookupTableVars)
	case versionV8, versionV9, versionV10, versionV11:
		switch {
		case vk.LookupTableVars > 0:
			w.u32(2)
			w.u32(vk.LookupTableVars)
			if ver == versionV10 || ver == versionV11 {
				w.u32(vk.EffectiveLookupQueryVars())
			}
		case len(vk.CommitmentConstraintIndexes) > 0:
			w.u32(1)
			w.u32(len(vk.CommitmentConstraintIndexes))
			for _, ci := range vk.CommitmentConstraintIndexes {
				w.u32(ci)
			}
		default:
			w.u32(0)
		}
	}
}

func (vk *VerifyingKey) read(r *reader, ver byte) {
	vk.NumVars = r.u32(MaxLogSize)
	vk.NbPublic = r.u32(1 << MaxLogSize)
	vk.Regime = Regime(r.u32(int(Capacity)))
	vk.PairedGate = ver == versionV11
	if ver == versionV8 || ver == versionV9 || ver == versionV10 || ver == versionV11 {
		vk.LogInvRate = r.u32(MaxLogInvRate)
		if r.err == nil && vk.LogInvRate < MinLogInvRate {
			r.fail("v%d LogInvRate out of range [%d, %d]", ver, MinLogInvRate, MaxLogInvRate)
		}
		if r.err == nil && ver == versionV8 && vk.LogInvRate == DefaultLogInvRate {
			r.fail("v8 verifying key must not use default LogInvRate %d", DefaultLogInvRate)
		}
	} else {
		vk.LogInvRate = DefaultLogInvRate
	}
	if ver == versionV9 || ver == versionV10 || ver == versionV11 {
		vk.MaxFinalVars = r.u32(whir.MaxFinalVars)
		if r.err == nil && ver == versionV9 && vk.MaxFinalVars < 1 {
			r.fail("v9 MaxFinalVars out of range [1, %d]", whir.MaxFinalVars)
		}
	} else {
		vk.MaxFinalVars = 0
	}
	r.bytes(vk.Circuit[:])
	r.bytes(vk.Root[:])
	if r.err == nil && vk.NbPublic > 1<<vk.NumVars {
		r.fail("more public inputs than rows")
	}
	readComms := ver == versionV6
	readLookups := ver == versionV7
	if (ver == versionV8 || ver == versionV9 || ver == versionV10 || ver == versionV11) && r.err == nil {
		mode := r.u32(2)
		readComms = mode == 1
		readLookups = mode == 2
	}
	if readComms && r.err == nil {
		numComms := r.u32(piop.MaxCommitments)
		if r.err == nil && numComms == 0 {
			r.fail("verifying key with commitments must have at least one commitment")
		}
		if r.err == nil {
			n := 1 << vk.NumVars
			vk.CommitmentConstraintIndexes = make([]int, numComms)
			for i := range numComms {
				ci := r.u32(n - 1)
				if r.err != nil {
					break
				}
				if vk.NbPublic+ci >= n {
					r.fail("commitment constraint index out of range")

					break
				}
				vk.CommitmentConstraintIndexes[i] = ci
			}
		}
	}
	if readLookups && r.err == nil {
		vk.LookupTableVars = r.u32(MaxLogSize)
		if r.err == nil && (vk.LookupTableVars < 1 || vk.LookupTableVars > vk.NumVars-2) {
			r.fail("LookupTableVars out of range [1, NumVars-2]")
		}
		if (ver == versionV10 || ver == versionV11) && r.err == nil {
			vk.LookupQueryVars = r.u32(MaxLogSize)
			if r.err == nil && ver == versionV10 && (vk.LookupQueryVars < 2 || vk.LookupQueryVars >= vk.NumVars) {
				r.fail("v10 LookupQueryVars out of range [2, NumVars-1]")
			}
			if r.err == nil && ver == versionV11 && (vk.LookupQueryVars < 3 || vk.LookupQueryVars > vk.NumVars) {
				r.fail("v11 LookupQueryVars out of range [3, NumVars]")
			}
		} else {
			vk.LookupQueryVars = vk.NumVars
		}
		if r.err == nil && piop.PadSizeWithLookupsAndQuery(vk.NumVars, vk.LookupTableVars, vk.EffectiveLookupQueryVars()) > 1<<vk.LookupTableVars {
			r.fail("lookup table too small for CBIP pad")
		}
	} else if r.err == nil {
		if ver == versionV10 || ver == versionV11 {
			r.fail("v%d verifying key must enable native lookups", ver)
		}
		if r.err == nil && (vk.NumVars < 1 || (1<<vk.NumVars) < piop.PadSize(vk.NumVars)+piop.MinHidingSlots) {
			r.fail("NumVars %d too small for CBIP pad", vk.NumVars)
		}
	}
	vk.Digest = vk.digest() // derived, never read from the stream
}

// WriteTo writes the binary encoding of the verifying key.
func (vk *VerifyingKey) WriteTo(out io.Writer) (int64, error) {
	if vk == nil {
		return 0, ErrInvalidKey
	}
	if len(vk.CommitmentConstraintIndexes) > piop.MaxCommitments {
		return 0, ErrCommitmentsUnsupported
	}
	if vk.LookupTableVars > 0 && len(vk.CommitmentConstraintIndexes) > 0 {
		return 0, ErrLookupsAndCommitmentsUnsupported
	}
	rate := vk.EffectiveLogInvRate()
	if rate < MinLogInvRate || rate > MaxLogInvRate {
		return 0, ErrInvalidLogInvRate
	}
	if vk.MaxFinalVars < 0 || vk.MaxFinalVars > whir.MaxFinalVars {
		return 0, ErrInvalidMaxFinalVars
	}
	subQuery := vk.LookupTableVars > 0 && vk.LookupQueryVars > 0 && vk.LookupQueryVars < vk.NumVars
	ver := byte(version)
	switch {
	case vk.PairedGate:
		ver = versionV11
	case subQuery:
		ver = versionV10
	case vk.MaxFinalVars > 0:
		ver = versionV9
	case rate != DefaultLogInvRate:
		ver = versionV8
	case vk.LookupTableVars > 0:
		ver = versionV7
	case len(vk.CommitmentConstraintIndexes) > 0:
		ver = versionV6
	}
	w := &writer{w: out}
	w.bytes(append(magicVK[:], ver))
	vk.write(w, ver)
	w.flush()

	return w.n, w.err
}

// ReadFrom decodes a verifying key, overwriting *vk on success.
func (vk *VerifyingKey) ReadFrom(in io.Reader) (int64, error) {
	r := &reader{r: in}
	var v VerifyingKey
	ver := r.headerKey(magicVK)
	v.read(r, ver)
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	*vk = v

	return r.n, nil
}

// ---------------------------------------------------------------------------
// ProvingKey

// WriteTo writes the binary encoding of the proving key: the verifying key
// and the preprocessed tables. The commitment is not stored.
func (pk *ProvingKey) WriteTo(out io.Writer) (int64, error) {
	if pk == nil || pk.Vk == nil || pk.index == nil {
		return 0, ErrInvalidKey
	}
	if len(pk.Vk.CommitmentConstraintIndexes) > piop.MaxCommitments ||
		len(pk.index.Qcp) != len(pk.Vk.CommitmentConstraintIndexes) {
		return 0, ErrInvalidKey
	}
	if pk.Vk.LookupTableVars > 0 && len(pk.Vk.CommitmentConstraintIndexes) > 0 {
		return 0, ErrLookupsAndCommitmentsUnsupported
	}
	idx := pk.index
	if pk.Vk.LookupTableVars != idx.LookupTableVars {
		return 0, ErrInvalidKey
	}
	rate := pk.Vk.EffectiveLogInvRate()
	if rate < MinLogInvRate || rate > MaxLogInvRate {
		return 0, ErrInvalidLogInvRate
	}
	if pk.Vk.MaxFinalVars < 0 || pk.Vk.MaxFinalVars > whir.MaxFinalVars {
		return 0, ErrInvalidMaxFinalVars
	}
	hasLookups := pk.Vk.LookupTableVars > 0
	hasComms := len(pk.Vk.CommitmentConstraintIndexes) > 0
	if hasLookups {
		n := 1 << idx.NumVars
		nT := 1 << idx.LookupTableVars
		if idx.NbLookupQueries == 0 ||
			len(idx.QLuSel) != n || len(idx.QLuTID) != n ||
			len(idx.TableID) != nT || len(idx.TableKey) != nT || len(idx.TableVal) != nT {
			return 0, ErrInvalidKey
		}
		if idx.PairedGate {
			if len(idx.QLA) != n || len(idx.QRB) != n || len(idx.QOC) != n || len(idx.QD) != n ||
				len(idx.SlotVar) != 4*n || len(idx.LookupRows) != idx.NbLookupQueries {
				return 0, ErrInvalidKey
			}
		} else if len(idx.LookupSrc) != idx.NbLookupQueries {
			return 0, ErrInvalidKey
		}
	}
	subQuery := pk.Vk.LookupTableVars > 0 && pk.Vk.LookupQueryVars > 0 && pk.Vk.LookupQueryVars < pk.Vk.NumVars
	ver := byte(version)
	switch {
	case pk.Vk.PairedGate:
		ver = versionV11
	case subQuery:
		ver = versionV10
	case pk.Vk.MaxFinalVars > 0:
		ver = versionV9
	case rate != DefaultLogInvRate:
		ver = versionV8
	case hasLookups:
		ver = versionV7
	case hasComms:
		ver = versionV6
	}
	w := &writer{w: out}
	w.bytes(append(magicPK[:], ver))
	pk.Vk.write(w, ver)
	w.u32(idx.Used)
	for _, t := range []polynomial.MultiLin{idx.QL, idx.QR, idx.QM, idx.QO, idx.QC, idx.Sigma} {
		for i := range t {
			w.elem(&t[i])
		}
	}
	if hasComms {
		for _, t := range idx.Qcp {
			for i := range t {
				w.elem(&t[i])
			}
		}
	}
	if hasLookups {
		if ver == versionV10 || ver == versionV11 {
			w.u32(idx.SCSUsed())
		}
		w.u32(idx.NbLookupQueries)
		for _, t := range []polynomial.MultiLin{idx.QLuSel, idx.QLuTID, idx.TableID, idx.TableKey, idx.TableVal} {
			for i := range t {
				w.elem(&t[i])
			}
		}
		if ver == versionV11 {
			for _, t := range []polynomial.MultiLin{idx.QLA, idx.QRB, idx.QOC, idx.QD} {
				for i := range t {
					w.elem(&t[i])
				}
			}
			w.u32(idx.NbOrigWires)
			for _, sv := range idx.SlotVar {
				w.u32(int(sv + 1)) // 0 encodes -1 (unwired)
			}
			w.u32(len(idx.SynthOps))
			for i := range idx.SynthOps {
				op := &idx.SynthOps[i]
				w.u32(int(op.Dst))
				w.u32(len(op.Srcs))
				for k := range op.Srcs {
					w.u32(int(op.Srcs[k]))
					w.elem(&op.Coefs[k])
				}
			}
			for _, lr := range idx.LookupRows {
				w.u32(int(lr))
			}
		} else {
			for _, src := range idx.LookupSrc {
				w.u32(int(src[0] >> 30))
				w.u32(int(src[0] & 0x3fffffff))
				w.u32(int(src[1] >> 30))
				w.u32(int(src[1] & 0x3fffffff))
			}
		}
	}
	w.flush()

	return w.n, w.err
}

// ReadFrom decodes a proving key, overwriting *pk on success. The tables are
// checked against the circuit hash of the embedded verifying key, and the
// commitment is recomputed and checked against its root.
func (pk *ProvingKey) ReadFrom(in io.Reader) (int64, error) {
	r := &reader{r: in}
	vk := &VerifyingKey{}
	ver := r.headerKey(magicPK)
	vk.read(r, ver)
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	n := 1 << vk.NumVars
	hasLookups := vk.LookupTableVars > 0
	hasComms := len(vk.CommitmentConstraintIndexes) > 0
	idx := &piop.Index{NumVars: vk.NumVars, NbPublic: vk.NbPublic}
	idx.Used = r.u32(n)
	minRand := piop.MinRandomRows
	if ver == versionV11 {
		minRand = piop.MinPairedRandomRows
	} else if hasLookups {
		minRand = piop.MinLookupRandomRows
	}
	if r.err == nil && (idx.Used < vk.NbPublic || n-idx.Used < minRand) {
		r.fail("row counts are inconsistent")
	}
	for _, t := range []*polynomial.MultiLin{&idx.QL, &idx.QR, &idx.QM, &idx.QO, &idx.QC} {
		*t = r.elemsN(n)
	}
	idx.Sigma = r.elemsN(4 * n)
	if hasComms && r.err == nil {
		idx.CommitmentIndexes = append([]int(nil), vk.CommitmentConstraintIndexes...)
		for _, ci := range idx.CommitmentIndexes {
			if vk.NbPublic+ci >= idx.Used {
				r.fail("commitment constraint index exceeds used rows")

				break
			}
		}
		if r.err == nil {
			idx.Qcp = make([]polynomial.MultiLin, len(idx.CommitmentIndexes))
			for d := range idx.Qcp {
				idx.Qcp[d] = r.elemsN(n)
			}
		}
	}
	if hasLookups && r.err == nil {
		var scsUsed, nbQueries int
		switch ver {
		case versionV11:
			scsUsed = r.u32(2 << MaxLogSize)
			nbQueries = r.u32(n)
			if r.err == nil && nbQueries == 0 {
				r.fail("v11 proving key must have at least one lookup query")
			}
		case versionV10:
			qOff := n - (1 << vk.LookupQueryVars)
			scsUsed = r.u32(qOff)
			nbQueries = r.u32((1 << vk.LookupQueryVars) - piop.MinLookupRandomRows)
			if r.err == nil && (scsUsed < vk.NbPublic || scsUsed == 0) {
				r.fail("v10 proving key has invalid scsUsed %d", scsUsed)
			}
			if r.err == nil && nbQueries == 0 {
				r.fail("v10 proving key must have at least one lookup query")
			}
			if r.err == nil && idx.Used != qOff+nbQueries {
				r.fail("v10 proving key Used=%d does not match qOff+nbQueries=%d", idx.Used, qOff+nbQueries)
			}
		default:
			nbQueries = r.u32(idx.Used - vk.NbPublic)
			if r.err == nil && nbQueries == 0 {
				r.fail("v7 proving key must have at least one lookup query")
			}
			scsUsed = idx.Used - nbQueries
			if r.err == nil && scsUsed == 0 {
				r.fail("v7 proving key must have at least one SCS or public row")
			}
		}
		if r.err == nil {
			idx.LookupTableVars = vk.LookupTableVars
			idx.LookupQueryVars = vk.EffectiveLookupQueryVars()
			idx.PairedGate = vk.PairedGate
			idx.NbSCSRows = scsUsed
			idx.NbLookupQueries = nbQueries
			nT := 1 << vk.LookupTableVars
			idx.QLuSel = r.elemsN(n)
			idx.QLuTID = r.elemsN(n)
			idx.TableID = r.elemsN(nT)
			idx.TableKey = r.elemsN(nT)
			idx.TableVal = r.elemsN(nT)
			if ver == versionV11 && r.err == nil {
				idx.QLA = r.elemsN(n)
				idx.QRB = r.elemsN(n)
				idx.QOC = r.elemsN(n)
				idx.QD = r.elemsN(n)
				maxWire := 2 << MaxLogSize
				idx.NbOrigWires = r.u32(maxWire)
				if r.err == nil && idx.NbOrigWires < vk.NbPublic {
					r.fail("v11 NbOrigWires %d < NbPublic %d", idx.NbOrigWires, vk.NbPublic)
				}
				slotVar := make([]int32, 4*n)
				for i := 0; i < 4*n && r.err == nil; i++ {
					slotVar[i] = int32(r.u32(maxWire)) - 1 //nolint:gosec // bounded by maxWire
				}
				idx.SlotVar = slotVar
				nbOps := r.u32(4 * n)
				totalWires := idx.NbOrigWires + nbOps
				if r.err == nil && nbOps > 0 {
					ops := make([]piop.SynthLinearOp, nbOps)
					for i := 0; i < nbOps && r.err == nil; i++ {
						expectedDst := idx.NbOrigWires + i
						dst := r.u32(totalWires)
						if r.err == nil && dst != expectedDst {
							r.fail("v11 synth op %d dst %d != expected %d", i, dst, expectedDst)

							break
						}
						nbSrc := r.u32(16)
						if r.err == nil && nbSrc > 0 && expectedDst == 0 {
							r.fail("v11 synth op %d has %d sources with expectedDst=0", i, nbSrc)

							break
						}
						srcs := make([]int32, nbSrc)
						coefs := make([]fr.Element, nbSrc)
						for k := 0; k < nbSrc && r.err == nil; k++ {
							src := r.u32(expectedDst - 1)
							srcs[k] = int32(src) //nolint:gosec // bounded by expectedDst-1
							r.elem(&coefs[k])
						}
						ops[i] = piop.SynthLinearOp{Dst: int32(dst), Srcs: srcs, Coefs: coefs} //nolint:gosec // bounded by totalWires
					}
					idx.SynthOps = ops
					idx.InitSynthLevels()
				}
				if r.err == nil {
					for i, v := range slotVar {
						if int(v) >= totalWires {
							r.fail("v11 slotVar[%d]=%d out of range [0, %d)", i, v, totalWires)

							break
						}
					}
				}
				luRows := make([]int32, nbQueries)
				qOff := n - (1 << idx.EffectiveLookupQueryVars())
				for i := 0; i < nbQueries && r.err == nil; i++ {
					row := r.u32(n - 1)
					if r.err == nil && row < qOff {
						r.fail("v11 lookup row %d below query suffix offset %d", row, qOff)

						break
					}
					luRows[i] = int32(row) //nolint:gosec // bounded by n-1
				}
				idx.LookupRows = luRows
			} else if r.err == nil {
				idx.LookupSrc = make([][2]uint32, nbQueries)
				for i := 0; i < nbQueries && r.err == nil; i++ {
					kCol := r.u32(2)
					kRow := r.u32(scsUsed - 1)
					vCol := r.u32(2)
					vRow := r.u32(scsUsed - 1)
					idx.LookupSrc[i] = [2]uint32{
						(uint32(kCol) << 30) | uint32(kRow), //nolint:gosec // bounded by 2 and scsUsed-1 < n
						(uint32(vCol) << 30) | uint32(vRow), //nolint:gosec // bounded by 2 and scsUsed-1 < n
					}
				}
			}
			if r.err == nil {
				if err := idx.InitLookupTables(); err != nil {
					r.fail("%v", err)
				}
			}
		}
	}
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	if idx.ComputeDigest() != vk.Circuit {
		return r.n, errors.Errorf("%w: tables do not match the circuit hash", ErrInvalidKey)
	}
	p := &ProvingKey{Vk: vk, index: idx, prunedSolver: new(prunedSolverCache)}
	if err := p.commit(); err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if p.committed.Root != vk.Root {
		return r.n, errors.Errorf("%w: tables do not match the commitment", ErrInvalidKey)
	}
	idx.Digest = vk.Digest
	pk.DisableMaskPool()
	*pk = *p

	return r.n, nil
}

// ---------------------------------------------------------------------------
// Proof

func writeQueries(w *writer, qs []whir.Query) {
	w.u32(len(qs))
	for _, q := range qs {
		w.u32(len(q.Leaves))
		for t := range q.Leaves {
			if q.StdLeaves {
				w.elemsStd(q.Leaves[t])
			} else {
				w.elems(q.Leaves[t])
			}
			w.u32(len(q.Paths[t]))
			for i := range q.Paths[t] {
				w.bytes(q.Paths[t][i][:])
			}
			w.u32(len(q.Salts[t]))
			w.bytes(q.Salts[t])
		}
	}
}

func readQueries(r *reader) []whir.Query {
	n := r.u32(maxQueries)
	if r.err != nil || n == 0 {
		return nil
	}
	initCap := min(n, 64)
	if r.src != nil {
		initCap = min(n, (len(r.src)-r.pos)/4)
	}
	var qs []whir.Query
	if r.arena != nil && initCap == n {
		qs = r.arena.allocQueries(n)[:0]
	} else {
		qs = make([]whir.Query, 0, initCap)
	}
	arena := r.arena
	if arena == nil {
		arena = &proofArena{}
	}
	for i := 0; i < n && r.err == nil; i++ {
		trees := r.u32(maxTrees)
		if r.err != nil {
			break
		}
		q := whir.Query{
			Leaves: arena.allocElemSlices(trees),
			Paths:  arena.allocDigestRows(trees),
			Salts:  arena.allocSaltRows(trees),
		}
		if r.arena != nil && r.src != nil {
			q.StdLeaves = r.stdLeaves
			if r.stdLeaves {
				q.RawLeaves = arena.allocSaltRows(trees)
			}
		}
		for t := 0; t < trees && r.err == nil; t++ {
			leafLen := r.u32(maxLeaf)
			if r.err != nil {
				break
			}
			if r.src != nil && len(r.src)-r.pos < leafLen*fr.Bytes {
				r.n += int64(len(r.src) - r.pos)
				r.pos = len(r.src)
				r.err = io.ErrUnexpectedEOF

				break
			}
			maxElems := leafLen
			if r.src != nil {
				maxElems = len(r.src) / fr.Bytes
			}
			leaf := arena.allocElems(leafLen, maxElems)
			rawStart := r.pos
			if q.StdLeaves {
				r.elemsIntoStd(leaf)
				if r.err == nil && q.RawLeaves != nil {
					q.RawLeaves[t] = r.src[rawStart:r.pos]
				}
			} else {
				r.elemsInto(leaf)
			}
			q.Leaves[t] = leaf

			depth := r.u32(maxPath)
			if r.err != nil {
				break
			}
			const digestBytes = len(whir.Digest{})
			if r.src != nil && len(r.src)-r.pos < depth*digestBytes {
				r.n += int64(len(r.src) - r.pos)
				r.pos = len(r.src)
				r.err = io.ErrUnexpectedEOF

				break
			}
			maxDigests := depth
			if r.src != nil {
				maxDigests = len(r.src) / digestBytes
			}
			path := arena.allocDigests(depth, maxDigests)
			if r.src != nil {
				need := depth * digestBytes
				src := r.src[r.pos : r.pos+need]
				for j := range path {
					copy(path[j][:], src[j*digestBytes:(j+1)*digestBytes])
				}
				r.pos += need
				r.n += int64(need)
			} else {
				for j := range path {
					r.bytes(path[j][:])
				}
			}
			q.Paths[t] = path

			saltLen := r.u32(whir.SaltSize)
			if saltLen > 0 && r.err == nil {
				if r.src != nil && len(r.src)-r.pos < saltLen {
					r.n += int64(len(r.src) - r.pos)
					r.pos = len(r.src)
					r.err = io.ErrUnexpectedEOF

					break
				}
				maxSalts := saltLen
				if r.src != nil {
					maxSalts = len(r.src)
				}
				salt := arena.allocSalts(saltLen, maxSalts)
				r.bytes(salt)
				q.Salts[t] = salt
			} else {
				q.Salts[t] = nil
			}
		}
		qs = append(qs, q)
	}

	return qs
}

const maxOctopusDigests = maxPath * maxQueries

func validateOctopusRound(qs []whir.Query, octopusPaths [][]whir.Digest, omitTree0 bool) bool {
	if octopusPaths == nil {
		return false
	}
	nbTrees := len(octopusPaths)
	if nbTrees > maxTrees {
		return false
	}
	if omitTree0 {
		if nbTrees < 2 || len(octopusPaths[0]) != 0 {
			return false
		}
	}
	if len(qs) == 0 {
		return true
	}
	if len(qs[0].Leaves) != nbTrees || len(qs[0].Salts) != nbTrees {
		return false
	}
	if omitTree0 && (len(qs[0].Leaves[0]) != 0 || len(qs[0].Salts[0]) != 0) {
		return false
	}
	for _, q := range qs {
		if len(q.Leaves) != nbTrees || len(q.Salts) != nbTrees {
			return false
		}
		for _, p := range q.Paths {
			if len(p) != 0 {
				return false
			}
		}
		for t := range nbTrees {
			if len(q.Leaves[t]) != len(qs[0].Leaves[t]) || len(q.Salts[t]) != len(qs[0].Salts[t]) {
				return false
			}
		}
	}

	return true
}

// writeQueriesOctopus writes a round's queries and Octopus co-paths in compact
// v9 format: fixed per-tree leaf/salt lengths are emitted once per round
// instead of repeating u32 prefixes for every query, tree, leaf, path, and salt.
func writeQueriesOctopus(w *writer, qs []whir.Query, octopusPaths [][]whir.Digest) {
	nbQueries := len(qs)
	nbTrees := len(octopusPaths)
	w.u32(nbQueries)
	w.u32(nbTrees)
	if nbQueries > 0 && nbTrees > 0 {
		for t := range nbTrees {
			w.u32(len(qs[0].Leaves[t]))
			w.u32(len(qs[0].Salts[t]))
		}
		for _, q := range qs {
			for t := range nbTrees {
				leaf := q.Leaves[t]
				if q.StdLeaves {
					for i := range leaf {
						w.elemStd(&leaf[i])
					}
				} else {
					for i := range leaf {
						w.elem(&leaf[i])
					}
				}
				w.bytes(q.Salts[t])
			}
		}
	}
	for t := range nbTrees {
		co := octopusPaths[t]
		w.u32(len(co))
		for i := range co {
			w.bytes(co[i][:])
		}
	}
}

func readQueriesOctopus(r *reader, omitTree0 bool) ([]whir.Query, [][]whir.Digest) {
	nbQueries := r.u32(maxQueries)
	nbTrees := r.u32(maxTrees)
	if r.err != nil {
		return nil, nil
	}
	if omitTree0 && nbTrees < 2 {
		r.fail("v13 omit-tree0 octopus queries require at least 2 trees, got %d", nbTrees)

		return nil, nil
	}

	var leafLens [maxTrees]int
	var saltLens [maxTrees]int
	totalLeafElemsPerQuery := 0
	totalSaltBytesPerQuery := 0
	if nbQueries > 0 {
		if nbTrees == 0 {
			r.fail("octopus queries require at least one tree")

			return nil, nil
		}
		for t := range nbTrees {
			leafLens[t] = r.u32(maxLeaf)
			saltLens[t] = r.u32(whir.SaltSize)
			if r.err != nil {
				return nil, nil
			}
			if omitTree0 && t == 0 {
				if leafLens[0] != 0 || saltLens[0] != 0 {
					r.fail("v13 omit-tree0 must have empty tree 0 leaf/salt lengths, got (%d, %d)", leafLens[0], saltLens[0])

					return nil, nil
				}

				continue
			}
			if leafLens[t] == 0 {
				r.fail("octopus leaf length must be positive")

				return nil, nil
			}
			if saltLens[t] != 0 && saltLens[t] != whir.SaltSize {
				r.fail("invalid octopus salt length %d", saltLens[t])

				return nil, nil
			}
			totalLeafElemsPerQuery += leafLens[t]
			totalSaltBytesPerQuery += saltLens[t]
		}
	}

	arena := r.arena
	if arena == nil {
		arena = &proofArena{}
	}

	var qs []whir.Query
	if nbQueries > 0 {
		perQueryBytes := totalLeafElemsPerQuery*fr.Bytes + totalSaltBytesPerQuery
		if r.src != nil && len(r.src)-r.pos < nbQueries*perQueryBytes {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return nil, nil
		}
		if r.arena != nil && r.src != nil {
			qs = r.arena.allocQueries(nbQueries)[:0]
		} else {
			initCap := min(nbQueries, 64)
			if r.src != nil {
				initCap = nbQueries
			}
			qs = make([]whir.Query, 0, initCap)
		}
		for i := 0; i < nbQueries && r.err == nil; i++ {
			q := whir.Query{
				Leaves: arena.allocElemSlices(nbTrees),
				Salts:  arena.allocSaltRows(nbTrees),
			}
			if r.arena != nil && r.src != nil {
				q.StdLeaves = r.stdLeaves
				if r.stdLeaves {
					q.RawLeaves = arena.allocSaltRows(nbTrees)
				}
			}
			for t := 0; t < nbTrees && r.err == nil; t++ {
				leafLen := leafLens[t]
				if leafLen == 0 {
					q.Leaves[t] = nil
					q.Salts[t] = nil
					if q.RawLeaves != nil {
						q.RawLeaves[t] = nil
					}

					continue
				}
				maxElems := leafLen
				if r.src != nil {
					maxElems = len(r.src) / fr.Bytes
				}
				leaf := arena.allocElems(leafLen, maxElems)
				rawStart := r.pos
				if q.StdLeaves {
					r.elemsIntoStd(leaf)
					if r.err == nil && q.RawLeaves != nil {
						q.RawLeaves[t] = r.src[rawStart:r.pos]
					}
				} else {
					r.elemsInto(leaf)
				}
				q.Leaves[t] = leaf

				saltLen := saltLens[t]
				if saltLen > 0 && r.err == nil {
					maxSalts := saltLen
					if r.src != nil {
						maxSalts = len(r.src)
					}
					salt := arena.allocSalts(saltLen, maxSalts)
					r.bytes(salt)
					q.Salts[t] = salt
				} else {
					q.Salts[t] = nil
				}
			}
			qs = append(qs, q)
		}
		if r.err != nil {
			return nil, nil
		}
	}

	const digestBytes = len(whir.Digest{})
	var octo [][]whir.Digest
	if nbTrees == 0 {
		octo = [][]whir.Digest{}
	} else {
		octo = arena.allocDigestRows(nbTrees)
	}
	for t := 0; t < nbTrees && r.err == nil; t++ {
		nDig := r.u32(maxOctopusDigests)
		if r.err != nil {
			return nil, nil
		}
		if omitTree0 && t == 0 && nDig != 0 {
			r.fail("v13 omit-tree0 must have 0 tree 0 octopus digests, got %d", nDig)

			return nil, nil
		}
		if r.src != nil {
			need := nDig * digestBytes
			if len(r.src)-r.pos < need {
				r.n += int64(len(r.src) - r.pos)
				r.pos = len(r.src)
				r.err = io.ErrUnexpectedEOF

				return nil, nil
			}
			digs := arena.allocDigests(nDig, len(r.src)/digestBytes)
			src := r.src[r.pos : r.pos+need]
			for j := range digs {
				copy(digs[j][:], src[j*digestBytes:(j+1)*digestBytes])
			}
			r.pos += need
			r.n += int64(need)
			octo[t] = digs
		} else {
			digs := make([]whir.Digest, 0, min(nDig, readChunk))
			for len(digs) < nDig && r.err == nil {
				var d whir.Digest
				r.bytes(d[:])
				digs = append(digs, d)
			}
			if r.err != nil {
				return nil, nil
			}
			octo[t] = digs
		}
	}

	return qs, octo
}

// WriteTo writes the binary encoding of the proof.
func (proof *Proof) WriteTo(out io.Writer) (int64, error) {
	if proof == nil || proof.PIOP == nil || proof.Opening == nil || len(proof.PIOP.WCommit) != len(whir.Digest{}) {
		return 0, ErrInvalidProof
	}
	p := proof.PIOP
	numComms := len(p.BCommits)
	if numComms > piop.MaxCommitments || len(p.BOOD) != numComms ||
		len(p.QcpEvals) != numComms || len(p.BEvals) != numComms {
		return 0, ErrInvalidProof
	}
	for d := range numComms {
		if len(p.BCommits[d]) != len(whir.Digest{}) {
			return 0, ErrInvalidProof
		}
	}
	hasOctopus := proof.Opening.FinalOctopusPaths != nil
	for _, rp := range proof.Opening.Rounds {
		if rp.OctopusPaths != nil {
			hasOctopus = true

			break
		}
	}
	hasOmitTree0 := proof.Opening.OmitTree0
	if hasOmitTree0 && (!hasOctopus || !proof.Opening.BatchedStatement) {
		return 0, ErrInvalidProof
	}
	if hasOctopus {
		for i, rp := range proof.Opening.Rounds {
			if !validateOctopusRound(rp.Queries, rp.OctopusPaths, hasOmitTree0 && i == 0) {
				return 0, ErrInvalidProof
			}
		}
		if !validateOctopusRound(proof.Opening.FinalQueries, proof.Opening.FinalOctopusPaths, hasOmitTree0 && len(proof.Opening.Rounds) == 0) {
			return 0, ErrInvalidProof
		}
	} else {
		for _, o := range proof.Opening.Rounds {
			for _, q := range o.Queries {
				if len(q.Leaves) != len(q.Paths) || len(q.Leaves) != len(q.Salts) {
					return 0, ErrInvalidProof
				}
			}
		}
		for _, q := range proof.Opening.FinalQueries {
			if len(q.Leaves) != len(q.Paths) || len(q.Leaves) != len(q.Salts) {
				return 0, ErrInvalidProof
			}
		}
	}
	if p.Lookup != nil && numComms > 0 {
		return 0, ErrInvalidProof
	}
	hasComms := numComms > 0
	hasLookups := p.Lookup != nil
	hasPaired := p.PairedGateEvals != nil
	if hasPaired && !hasLookups {
		return 0, ErrInvalidProof
	}
	hasBatchedStmt := proof.Opening.BatchedStatement
	ver := byte(version)
	switch {
	case hasOmitTree0:
		ver = versionV13
	case hasBatchedStmt:
		ver = versionV12
	case hasPaired:
		ver = versionV11
	case hasOctopus:
		ver = versionV9
	case hasLookups:
		ver = versionV7
	case hasComms:
		ver = versionV6
	}
	w := &writer{w: out}
	w.bytes(append(magicProof[:], ver))
	switch ver {
	case versionV13:
		flags := 16 | 32 // bit 4: batched statement, bit 5: omit tree 0 (local VK)
		if hasLookups {
			flags |= 2
		} else if hasComms {
			flags |= 1
		}
		if hasOctopus {
			flags |= 4
		}
		if hasPaired {
			flags |= 8
		}
		w.u32(flags)
	case versionV12:
		flags := 16 // bit 4: batched statement binding
		if hasLookups {
			flags |= 2
		} else if hasComms {
			flags |= 1
		}
		if hasOctopus {
			flags |= 4
		}
		if hasPaired {
			flags |= 8
		}
		w.u32(flags)
	case versionV11:
		flags := 0
		if hasLookups {
			flags |= 2
		} else if hasComms {
			flags |= 1
		}
		if hasOctopus {
			flags |= 4
		}
		w.u32(flags)
	case versionV9:
		switch {
		case hasLookups:
			w.u32(2)
		case hasComms:
			w.u32(1)
		default:
			w.u32(0)
		}
	}

	if hasComms {
		w.u32(numComms)
		for d := range numComms {
			w.bytes(p.BCommits[d])
		}
		for d := range numComms {
			w.elem(&p.BOOD[d])
		}
	}
	w.bytes(p.WCommit)
	w.elem(&p.WOOD)
	w.rounds(p.Gate)
	for i := range p.GateEvals {
		w.elem(&p.GateEvals[i])
	}
	if hasPaired {
		for i := range p.PairedGateEvals {
			w.elem(&p.PairedGateEvals[i])
		}
	}
	if hasComms {
		for d := range numComms {
			w.elem(&p.QcpEvals[d])
		}
		for d := range numComms {
			w.elem(&p.BEvals[d])
		}
	}
	w.elem(&p.Roots[0])
	w.elem(&p.Roots[1])
	w.u32(len(p.Layers))
	for _, l := range p.Layers {
		w.rounds(l.Rounds)
		for i := range l.Vals {
			w.elem(&l.Vals[i])
		}
	}
	w.elem(&p.WAt)
	w.elem(&p.SigmaAt)
	if hasLookups {
		lp := p.Lookup
		for i := range lp.Roots {
			w.elem(&lp.Roots[i])
		}
		w.u32(len(lp.QueryLayers))
		for _, l := range lp.QueryLayers {
			w.rounds(l.Rounds)
			for i := range l.Vals {
				w.elem(&l.Vals[i])
			}
		}
		w.u32(len(lp.TableLayers))
		for _, l := range lp.TableLayers {
			w.rounds(l.Rounds)
			for i := range l.Vals {
				w.elem(&l.Vals[i])
			}
		}
		for i := range lp.QueryEvals {
			w.elem(&lp.QueryEvals[i])
		}
		for i := range lp.TableEvals {
			w.elem(&lp.TableEvals[i])
		}
		w.elem(&lp.MaskedM)
	}
	w.elems(p.Lin.Quotient)
	w.elem(&p.Lin.V)

	w.u32(len(proof.Values))
	for _, row := range proof.Values {
		w.elems(row)
	}

	o := proof.Opening
	w.bytes(o.MaskRoot[:])
	w.elems(o.MaskValues)
	w.elems(o.MaskOOD)
	w.rounds(o.Initial)
	w.u32(len(o.Rounds))
	for _, rp := range o.Rounds {
		w.bytes(rp.Root[:])
		w.elem(&rp.OOD)
		if hasOctopus {
			writeQueriesOctopus(w, rp.Queries, rp.OctopusPaths)
		} else {
			writeQueries(w, rp.Queries)
		}
		w.rounds(rp.Sumcheck)
	}
	w.elems(o.Final)
	if hasOctopus {
		writeQueriesOctopus(w, o.FinalQueries, o.FinalOctopusPaths)
	} else {
		writeQueries(w, o.FinalQueries)
	}
	w.flush()

	return w.n, w.err
}

// Decode decodes a proof from raw into memory owned by the decoder.
func (d *ProofDecoder) Decode(raw []byte) (*Proof, int64, error) {
	return d.decode(raw, false)
}

// DecodeForVerify decodes a proof from raw for immediate verification by
// Verify, skipping Montgomery conversion on WHIR query leaves (while still
// enforcing canonicality). The returned *Proof shares backing memory with d
// until the next Decode/DecodeForVerify/Reset call.
func (d *ProofDecoder) DecodeForVerify(raw []byte) (*Proof, int64, error) {
	return d.decode(raw, true)
}

func (d *ProofDecoder) decode(raw []byte, stdLeaves bool) (*Proof, int64, error) {
	if raw == nil {
		raw = []byte{}
	}
	d.arena.reset()
	d.piop.BCommits = nil
	d.piop.BOOD = nil
	d.piop.QcpEvals = nil
	d.piop.BEvals = nil
	d.piop.PairedGateEvals = nil
	d.piop.Lookup = nil
	d.lookup.QueryLayers = d.lookup.QueryLayers[:0]
	d.lookup.TableLayers = d.lookup.TableLayers[:0]
	d.piop.Layers = d.piop.Layers[:0]
	d.piop.WCommit = d.wCommit[:]
	d.proof.Values = d.proof.Values[:0]
	d.opening.Rounds = d.opening.Rounds[:0]
	d.opening.FinalOctopusPaths = nil
	d.opening.BatchedStatement = false
	d.opening.OmitTree0 = false
	d.proof.PIOP = &d.piop
	d.proof.Opening = &d.opening

	r := &reader{src: raw, arena: &d.arena, stdLeaves: stdLeaves}
	n, err := d.proof.readInto(r, &d.piop, &d.opening, d)
	if err != nil {
		return nil, n, err
	}

	return &d.proof, n, nil
}

// ReadFrom decodes a proof, overwriting *proof on success.
func (proof *Proof) ReadFrom(in io.Reader) (int64, error) {
	p := &piop.Proof{WCommit: make([]byte, len(whir.Digest{}))}
	o := &whir.Proof{}
	var res Proof
	n, err := res.readInto(&reader{r: in}, p, o, nil)
	if err != nil {
		return n, err
	}
	*proof = res

	return n, nil
}

// ReadFromBytes decodes a proof directly from a byte slice, overwriting *proof
// on success and returning the number of bytes consumed.
func (proof *Proof) ReadFromBytes(raw []byte) (int64, error) {
	if raw == nil {
		raw = []byte{}
	}
	p := &piop.Proof{WCommit: make([]byte, len(whir.Digest{}))}
	o := &whir.Proof{}
	var res Proof
	n, err := res.readInto(&reader{src: raw}, p, o, nil)
	if err != nil {
		return n, err
	}
	*proof = res

	return n, nil
}

func (proof *Proof) readInto(r *reader, p *piop.Proof, o *whir.Proof, dec *ProofDecoder) (int64, error) {
	ver := r.header(magicProof)

	isV13 := ver == versionV13
	isV12 := ver == versionV12
	isOctopus := ver == versionV9
	hasPaired := ver == versionV11
	hasComms := ver == versionV6
	hasLookups := ver == versionV7
	batchedStmt := false
	omitTree0 := false
	if isV13 && r.err == nil {
		flags := r.u32(63)
		mode := flags & 3
		if r.err == nil && mode == 3 {
			r.fail("v13 proof has invalid mode 3")
		}
		if r.err == nil && (flags&4) == 0 {
			r.fail("v13 proof must set octopus flag (bit 2)")
		}
		if r.err == nil && (flags&16) == 0 {
			r.fail("v13 proof must set batched statement flag (bit 4)")
		}
		if r.err == nil && (flags&32) == 0 {
			r.fail("v13 proof must set omit-tree0 flag (bit 5)")
		}
		hasComms = mode == 1
		hasLookups = mode == 2
		isOctopus = true
		hasPaired = (flags & 8) != 0
		if r.err == nil && hasPaired && mode != 2 {
			r.fail("v13 proof with PairedGate must have lookup mode 2, got %d", mode)
		}
		batchedStmt = true
		omitTree0 = true
	} else if isV12 && r.err == nil {
		flags := r.u32(31)
		mode := flags & 3
		if r.err == nil && mode == 3 {
			r.fail("v12 proof has invalid mode 3")
		}
		if r.err == nil && (flags&16) == 0 {
			r.fail("v12 proof must set batched statement flag (bit 4)")
		}
		hasComms = mode == 1
		hasLookups = mode == 2
		isOctopus = (flags & 4) != 0
		hasPaired = (flags & 8) != 0
		if r.err == nil && hasPaired && mode != 2 {
			r.fail("v12 proof with PairedGate must have lookup mode 2, got %d", mode)
		}
		batchedStmt = true
	} else if hasPaired && r.err == nil {
		flags := r.u32(7)
		mode := flags & 3
		if r.err == nil && mode != 2 {
			r.fail("v11 proof must have lookup mode 2, got %d", mode)
		}
		hasComms = false
		hasLookups = mode == 2
		isOctopus = (flags & 4) != 0
	} else if isOctopus && r.err == nil {
		mode := r.u32(2)
		hasComms = mode == 1
		hasLookups = mode == 2
	}
	o.BatchedStatement = batchedStmt

	numComms := 0
	if hasComms && r.err == nil {
		numComms = r.u32(piop.MaxCommitments)
		if r.err == nil && numComms == 0 {
			r.fail("v%d proof with commitments must have at least one commitment", ver)
		}
		if r.err == nil {
			if dec != nil {
				p.BCommits = dec.bCommitSlices[:numComms]
				for i := range numComms {
					p.BCommits[i] = dec.bCommits[i][:]
				}
				p.BOOD = dec.bOOD[:numComms]
			} else {
				p.BCommits = make([][]byte, numComms)
				for i := range numComms {
					p.BCommits[i] = make([]byte, len(whir.Digest{}))
				}
				p.BOOD = make([]fr.Element, numComms)
			}
			for i := range numComms {
				r.bytes(p.BCommits[i])
			}
			for i := range numComms {
				r.elem(&p.BOOD[i])
			}
		}
	} else {
		p.BCommits = nil
		p.BOOD = nil
		p.QcpEvals = nil
		p.BEvals = nil
	}

	r.bytes(p.WCommit)
	r.elem(&p.WOOD)
	p.Gate = r.rounds()
	for i := range p.GateEvals {
		r.elem(&p.GateEvals[i])
	}
	if hasPaired && r.err == nil {
		if dec != nil {
			p.PairedGateEvals = &dec.pairedGateEvals
		} else {
			p.PairedGateEvals = new([8]fr.Element)
		}
		for i := range p.PairedGateEvals {
			r.elem(&p.PairedGateEvals[i])
		}
	} else {
		p.PairedGateEvals = nil
	}
	if hasComms && r.err == nil {
		if dec != nil {
			p.QcpEvals = dec.qcpEvals[:numComms]
			p.BEvals = dec.bEvals[:numComms]
		} else {
			p.QcpEvals = make([]fr.Element, numComms)
			p.BEvals = make([]fr.Element, numComms)
		}
		for i := range numComms {
			r.elem(&p.QcpEvals[i])
		}
		for i := range numComms {
			r.elem(&p.BEvals[i])
		}
	}
	r.elem(&p.Roots[0])
	r.elem(&p.Roots[1])
	layers := r.u32(maxRounds)
	if r.err == nil {
		if cap(p.Layers) < layers {
			p.Layers = make([]piop.Layer, layers)
		} else {
			p.Layers = p.Layers[:layers]
		}
		for i := 0; i < layers && r.err == nil; i++ {
			l := &p.Layers[i]
			l.Rounds = r.rounds()
			for j := range l.Vals {
				r.elem(&l.Vals[j])
			}
		}
	}
	r.elem(&p.WAt)
	r.elem(&p.SigmaAt)
	if hasLookups && r.err == nil {
		var lp *piop.LookupProof
		if dec != nil {
			lp = &dec.lookup
		} else {
			lp = &piop.LookupProof{}
		}
		for i := range lp.Roots {
			r.elem(&lp.Roots[i])
		}
		qLayers := r.u32(maxRounds)
		if r.err == nil && qLayers == 0 {
			r.fail("v%d proof with lookups must have at least one query layer", ver)
		}
		if r.err == nil {
			if cap(lp.QueryLayers) < qLayers {
				lp.QueryLayers = make([]piop.LookupLayer, qLayers)
			} else {
				lp.QueryLayers = lp.QueryLayers[:qLayers]
			}
			for i := 0; i < qLayers && r.err == nil; i++ {
				l := &lp.QueryLayers[i]
				l.Rounds = r.rounds()
				for j := range l.Vals {
					r.elem(&l.Vals[j])
				}
			}
		}
		tLayers := r.u32(maxRounds)
		if r.err == nil && tLayers == 0 {
			r.fail("v%d proof with lookups must have at least one table layer", ver)
		}
		if r.err == nil {
			if cap(lp.TableLayers) < tLayers {
				lp.TableLayers = make([]piop.LookupLayer, tLayers)
			} else {
				lp.TableLayers = lp.TableLayers[:tLayers]
			}
			for i := 0; i < tLayers && r.err == nil; i++ {
				l := &lp.TableLayers[i]
				l.Rounds = r.rounds()
				for j := range l.Vals {
					r.elem(&l.Vals[j])
				}
			}
		}
		for i := range lp.QueryEvals {
			r.elem(&lp.QueryEvals[i])
		}
		for i := range lp.TableEvals {
			r.elem(&lp.TableEvals[i])
		}
		r.elem(&lp.MaskedM)
		p.Lookup = lp
	} else {
		p.Lookup = nil
	}
	maxLin := 2 * maxRounds
	if hasLookups {
		maxLin = 8 * maxRounds
	}
	p.Lin.Quotient = r.elems(maxLin)
	r.elem(&p.Lin.V)

	proof.PIOP = p
	proof.Opening = o
	rows := r.u32(maxPolys)
	proof.Values = proof.Values[:0]
	for i := 0; i < rows && r.err == nil; i++ {
		proof.Values = append(proof.Values, r.elems(maxPoints))
	}

	r.bytes(o.MaskRoot[:])
	o.MaskValues = r.elems(maxPoints + 1)
	o.MaskOOD = r.elems(maxPolys)
	o.Initial = r.rounds()
	iters := r.u32(maxIter)
	if r.err == nil {
		if cap(o.Rounds) < iters {
			o.Rounds = make([]whir.RoundProof, iters)
		} else {
			o.Rounds = o.Rounds[:iters]
		}
		for i := 0; i < iters && r.err == nil; i++ {
			rp := &o.Rounds[i]
			r.bytes(rp.Root[:])
			r.elem(&rp.OOD)
			if isOctopus {
				rp.Queries, rp.OctopusPaths = readQueriesOctopus(r, omitTree0 && i == 0)
			} else {
				rp.Queries = readQueries(r)
				rp.OctopusPaths = nil
			}
			rp.Sumcheck = r.rounds()
		}
	}
	o.Final = r.elems(maxFinal)
	o.OmitTree0 = omitTree0
	if isOctopus {
		o.FinalQueries, o.FinalOctopusPaths = readQueriesOctopus(r, omitTree0 && iters == 0)
	} else {
		o.FinalQueries = readQueries(r)
		o.FinalOctopusPaths = nil
	}

	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidProof, r.err)
	}

	return r.n, nil
}
